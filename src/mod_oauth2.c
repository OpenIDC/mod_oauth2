/***************************************************************************
 *
 * Copyright (C) 2018-2024 - ZmartZone Holding BV
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

#include "mod_oauth2.h"

#include <oauth2/apache.h>
#include <oauth2/cfg.h>
#include <oauth2/jose.h>
#include <oauth2/mem.h>
#include <oauth2/oauth2.h>
#include <oauth2/proto.h>
#include <oauth2/util.h>

#include <httpd.h>

#include <http_config.h>
#include <http_core.h>
#include <http_log.h>
#include <http_request.h>

#include <apr_strings.h>

OAUTH2_APACHE_LOG(oauth2)

// TODO: move the type into liboauth and use the Apache macro's (as in mod_sts)?
typedef struct oauth2_cfg_dir_t {
	oauth2_cfg_source_token_t *source_token;
	oauth2_cfg_token_verify_t *verify;
	// identifies what the verifiers in "verify" were configured with: two
	// locations with the same value verify a token in the same way
	char *verify_id;
	oauth2_cfg_target_pass_t *target_pass;
} oauth2_cfg_dir_t;

static apr_status_t oauth2_cfg_dir_cleanup(void *data)
{
	oauth2_cfg_dir_t *cfg = (oauth2_cfg_dir_t *)data;
	oauth2_cfg_source_token_free(NULL, cfg->source_token);
	if (cfg->verify)
		oauth2_cfg_token_verify_free(NULL, cfg->verify);
	if (cfg->verify_id)
		oauth2_mem_free(cfg->verify_id);
	oauth2_cfg_target_pass_free(NULL, cfg->target_pass);
	oauth2_mem_free(cfg);
	return APR_SUCCESS;
}

static void *oauth2_cfg_dir_create(apr_pool_t *pool, char *path)
{
	oauth2_cfg_dir_t *cfg = oauth2_mem_alloc(sizeof(oauth2_cfg_dir_t));
	cfg->source_token = oauth2_cfg_source_token_init(NULL);
	cfg->verify = NULL;
	cfg->verify_id = NULL;
	cfg->target_pass = oauth2_cfg_target_pass_init(NULL);
	apr_pool_cleanup_register(pool, cfg, oauth2_cfg_dir_cleanup,
				  oauth2_cfg_dir_cleanup);
	return cfg;
}

static void *oauth2_cfg_dir_merge(apr_pool_t *pool, void *b, void *a)
{
	oauth2_cfg_dir_t *cfg = oauth2_cfg_dir_create(pool, NULL);
	oauth2_cfg_dir_t *base = b;
	oauth2_cfg_dir_t *add = a;
	oauth2_cfg_source_token_merge(NULL, cfg->source_token,
				      base->source_token, add->source_token);
	cfg->verify = add->verify
			  ? oauth2_cfg_token_verify_clone(NULL, add->verify)
			  : oauth2_cfg_token_verify_clone(NULL, base->verify);
	cfg->verify_id =
	    oauth2_strdup(add->verify ? add->verify_id : base->verify_id);
	oauth2_cfg_target_pass_merge(NULL, cfg->target_pass, base->target_pass,
				     add->target_pass);
	return cfg;
}

/*
 * OAuth2TokenVerify: add the verifier and fold what it was configured with
 * into the digest that identifies the verifiers of this location; each
 * argument is preceded by its length so that different directives never
 * serialize to the same string
 */
static char *oauth2_cfg_dir_token_verify_add(oauth2_log_t *log,
					     oauth2_cfg_dir_t *cfg,
					     const char *type,
					     const char *value,
					     const char *options)
{
	const char *args[] = {type, value, options};
	char *rv = NULL, *src = NULL;
	size_t i = 0;

	rv = oauth2_cfg_token_verify_add_options(log, &cfg->verify, type, value,
						 options);
	if (rv != NULL)
		goto end;

	src = oauth2_strdup(cfg->verify_id);
	for (i = 0; i < sizeof(args) / sizeof(args[0]); i++) {
		src = oauth2_intadd(src, NULL, NULL,
				    args[i] ? (int)strlen(args[i]) : -1);
		src = oauth2_stradd(src, ":", args[i], NULL);
	}

	// without a digest the location is never taken to verify like another
	if (cfg->verify_id)
		oauth2_mem_free(cfg->verify_id);
	cfg->verify_id = NULL;
	if (src != NULL)
		oauth2_jose_hash2s(log, OAUTH2_JOSE_OPENSSL_ALG_SHA256, src,
				   &cfg->verify_id);

end:

	if (src)
		oauth2_mem_free(src);

	return rv;
}

#define OAUTH2_REQUEST_STATE_KEY_CLAIMS "C"
#define OAUTH2_REQUEST_STATE_KEY_ACCEPTED "A"

#define OAUTH2_REQUEST_STATE_ACCEPTED_TOKEN "token"
#define OAUTH2_REQUEST_STATE_ACCEPTED_VERIFIER "verifier"

/*
 * what was accepted for the request of the client: the token it presented and
 * the configuration of the verifiers that accepted it
 */
static void oauth2_request_state_set_accepted(oauth2_apache_request_ctx_t *ctx,
					      const char *token,
					      const char *verify_id)
{
	json_t *json = json_object();
	json_object_set_new(json, OAUTH2_REQUEST_STATE_ACCEPTED_TOKEN,
			    json_string(token));
	if (verify_id != NULL)
		json_object_set_new(json,
				    OAUTH2_REQUEST_STATE_ACCEPTED_VERIFIER,
				    json_string(verify_id));
	oauth2_apache_request_state_set_json(
	    ctx, OAUTH2_REQUEST_STATE_KEY_ACCEPTED, json);
	json_decref(json);
}

static bool oauth2_request_state_get_accepted(oauth2_apache_request_ctx_t *ctx,
					      char **token, char **verify_id)
{
	json_t *json = NULL;

	oauth2_apache_request_state_get_json(
	    ctx, OAUTH2_REQUEST_STATE_KEY_ACCEPTED, &json);
	if (json == NULL)
		return false;

	*token = oauth2_strdup(json_string_value(
	    json_object_get(json, OAUTH2_REQUEST_STATE_ACCEPTED_TOKEN)));
	*verify_id = oauth2_strdup(json_string_value(
	    json_object_get(json, OAUTH2_REQUEST_STATE_ACCEPTED_VERIFIER)));
	json_decref(json);

	return (*token != NULL);
}

static int oauth2_request_handler(request_rec *r, oauth2_cfg_dir_t *cfg,
				  oauth2_apache_request_ctx_t *ctx,
				  bool error_if_no_token_found)
{
	int rv = DECLINED;
	json_t *json_token = NULL;
	char *source_token = NULL, *accepted_by = NULL, *user = NULL;
	bool accepted = false, same_verifier = false;
	oauth2_http_status_code_t status_code = 0;

	oauth2_debug(ctx->log, "enter");

	/*
	 * liboauth2 keeps a single context for the request of the client, so
	 * in a sub-request or after an internal redirect - e.g. the one that
	 * serves a DirectoryIndex - ctx->r is the request that was handled
	 * before rather than r, and the token is no longer in it when it was
	 * stripped, which is the default. When a token was accepted for it,
	 * continue with that token: its result stands when the verifiers of
	 * this location are configured exactly as the ones that accepted it,
	 * otherwise it is verified against the verifiers of this location.
	 * The user of the previous request is never taken over as such.
	 */
	accepted =
	    oauth2_request_state_get_accepted(ctx, &source_token, &accepted_by);
	same_verifier = accepted && (cfg->verify_id != NULL) &&
			(accepted_by != NULL) &&
			(strcmp(cfg->verify_id, accepted_by) == 0);

	if (accepted == false) {

		oauth2_apache_scrub_headers(ctx, cfg->target_pass);

		source_token = oauth2_get_source_token(
		    ctx->log, cfg->source_token, ctx->request,
		    &oauth2_apache_server_callback_funcs, ctx->r);
		if (source_token == NULL) {
			if (error_if_no_token_found) {
				rv = oauth2_apache_return_www_authenticate(
				    cfg->source_token, ctx, HTTP_UNAUTHORIZED,
				    OAUTH2_ERROR_INVALID_REQUEST,
				    "No bearer token found in the request.");
			}
			goto end;
		}
	}

	if (same_verifier)
		oauth2_apache_request_state_get_json(
		    ctx, OAUTH2_REQUEST_STATE_KEY_CLAIMS, &json_token);

	if ((json_token == NULL) &&
	    (oauth2_token_verify(ctx->log, ctx->request, cfg->verify,
				 source_token, &json_token,
				 &status_code) == false)) {
		// a server error is relayed as-is; anything else results in a
		// 401 with a WWW-Authenticate header, including a status code
		// that was left unset (0) by an older liboauth2, since
		// returning that to Apache would signal OK without a user
		// being set, which results in a 500 (AH00027)
		if ((status_code >= 500) && (status_code < 600)) {
			rv = status_code;
		} else {
			rv = oauth2_apache_return_www_authenticate(
			    cfg->source_token, ctx,
			    ((status_code >= 400) && (status_code < 500))
				? status_code
				: HTTP_UNAUTHORIZED,
			    OAUTH2_ERROR_INVALID_TOKEN,
			    "Token could not be verified.");
		}
		goto end;
	}

	user = ctx->r->user;
	if (oauth2_apache_set_request_user(cfg->target_pass, ctx, json_token) ==
	    false) {
		rv = oauth2_apache_return_www_authenticate(
		    cfg->source_token, ctx, HTTP_UNAUTHORIZED,
		    OAUTH2_ERROR_INVALID_TOKEN,
		    "Could not determine remote user.");
		goto end;
	}
	if (r != ctx->r) {
		// the user was set on the request that the context belongs to
		r->user = ctx->r->user;
		ctx->r->user = user;
	}

	if (same_verifier == false) {
		// the first time for this request, or a token that was accepted
		// by differently configured verifiers before: what is passed on
		// is what the verifiers of this location make of it
		if (accepted)
			oauth2_apache_scrub_headers(ctx, cfg->target_pass);
		oauth2_apache_request_state_set_json(
		    ctx, OAUTH2_REQUEST_STATE_KEY_CLAIMS, json_token);
		oauth2_request_state_set_accepted(ctx, source_token,
						  cfg->verify_id);
		oauth2_apache_target_pass(ctx, cfg->target_pass, source_token,
					  json_token);
	}

	rv = OK;

end:

	if (source_token)
		oauth2_mem_free(source_token);
	if (accepted_by)
		oauth2_mem_free(accepted_by);
	if (json_token)
		json_decref(json_token);

	oauth2_debug(ctx->log, "leave");

	return rv;
}

static int oauth2_check_user_id_handler(request_rec *r)
{
	oauth2_cfg_dir_t *cfg = NULL;
	oauth2_apache_request_ctx_t *ctx = NULL;

	if (ap_auth_type(r) == NULL)
		return DECLINED;

	// NB: r->user is not recycled from r->main or r->prev for non-initial
	// requests: whatever set it there - another module, an anonymous
	// "pass" mode, a location with other verifiers - says nothing about
	// this location; oauth2_request_handler decides what a token that was
	// accepted for the request before is worth here

	cfg = ap_get_module_config(r->per_dir_config, &oauth2_module);
	ctx = OAUTH2_APACHE_REQUEST_CTX(r, oauth2);

	oauth2_debug(ctx->log,
		     "incoming request: \"%s?%s\" ap_is_initial_req=%d",
		     r->parsed_uri.path, r->args, ap_is_initial_req(r));

	if (strcasecmp((const char *)ap_auth_type(r), OAUTH2_AUTH_TYPE) == 0)
		return oauth2_request_handler(r, cfg, ctx, true);

	if (strcasecmp((const char *)ap_auth_type(r),
		       OAUTH2_AUTH_TYPE_OPENIDC) == 0)
		return oauth2_request_handler(r, cfg, ctx, false);

	return DECLINED;
}

#define OAUTH2_BEARER_SCOPE_ERROR "OAUTH2_BEARER_SCOPE_ERROR"

static authz_status
oauth2_authz_checker(request_rec *r, const char *require_args,
		     const void *parsed_require_args,
		     oauth2_apache_authz_match_claim_fn_type match_claim_fn)
{
	json_t *claims = NULL;
	oauth2_cfg_dir_t *cfg = NULL;
	oauth2_apache_request_ctx_t *ctx = NULL;
	authz_status rc = AUTHZ_DENIED_NO_USER;
	const char *value = NULL;

	cfg = ap_get_module_config(r->per_dir_config, &oauth2_module);
	ctx = OAUTH2_APACHE_REQUEST_CTX(r, oauth2);

	oauth2_debug(ctx->log, "enter");

	if (r->user != NULL && strlen(r->user) == 0)
		r->user = NULL;

	oauth2_apache_request_state_get_json(
	    ctx, OAUTH2_REQUEST_STATE_KEY_CLAIMS, &claims);

	rc = oauth2_apache_authorize(ctx, claims, require_args, match_claim_fn);
	if (claims)
		json_decref(claims);

	if ((rc == AUTHZ_DENIED) && ap_auth_type(r)) {
		oauth2_apache_return_www_authenticate(
		    cfg->source_token, ctx, HTTP_UNAUTHORIZED,
		    OAUTH2_ERROR_INSUFFICIENT_SCOPE,
		    "Different scope(s) or other claims required.");
		value = apr_table_get(r->err_headers_out,
				      OAUTH2_HTTP_HDR_WWW_AUTHENTICATE);
		apr_table_unset(r->err_headers_out,
				OAUTH2_HTTP_HDR_WWW_AUTHENTICATE);
		if (r->main)
			apr_table_unset(r->main->err_headers_out,
					OAUTH2_HTTP_HDR_WWW_AUTHENTICATE);
		oauth2_debug(ctx->log,
			     "setting environment variable %s to \"%s\" for "
			     "usage in mod_headers",
			     OAUTH2_BEARER_SCOPE_ERROR, value);
		apr_table_set(r->subprocess_env, OAUTH2_BEARER_SCOPE_ERROR,
			      value);
	}

	oauth2_debug(ctx->log, "leave");

	return rc;
}

static authz_status oauth2_authz_checker_claim(request_rec *r,
					       const char *require_args,
					       const void *parsed_require_args)
{
	return oauth2_authz_checker(r, require_args, parsed_require_args,
				    oauth2_apache_authz_match_claim);
}

static const authz_provider oauth2_authz_claim_provider = {
    &oauth2_authz_checker_claim, NULL};

#define OAUTH2_REQUIRE_OAUTH2_CLAIM "oauth2_claim"

OAUTH2_APACHE_HANDLERS(oauth2)

static void oauth2_register_hooks(apr_pool_t *p)
{
	ap_hook_post_config(OAUTH2_APACHE_POST_CONFIG(oauth2), NULL, NULL,
			    APR_HOOK_MIDDLE);

	static const char *const aszPre[] = {"mod_ssl.c", NULL};
	static const char *const aszSucc[] = {"mod_auth_openidc.c", NULL};
	ap_hook_check_authn(oauth2_check_user_id_handler, aszPre, aszSucc,
			    APR_HOOK_MIDDLE, AP_AUTH_INTERNAL_PER_CONF);

	ap_register_auth_provider(
	    p, AUTHZ_PROVIDER_GROUP, OAUTH2_REQUIRE_OAUTH2_CLAIM, "0",
	    &oauth2_authz_claim_provider, AP_AUTH_INTERNAL_PER_CONF);

	// TODO: register content handler for "special" stuff like returning the
	// JWKs that
	//       the peer may use to encrypt the token and the private key
	//       material that we use to sign e.g. client authentication
	//       assertions
	// ap_hook_handler(oauth2_content_handler, NULL, NULL, APR_HOOK_MIDDLE);
}

OAUTH2_APACHE_CMD_ARGS1(oauth2, oauth2_cfg_dir_t, passphrase,
			oauth2_crypto_passphrase_set, NULL)
OAUTH2_APACHE_CMD_ARGS2(oauth2, oauth2_cfg_dir_t, cache, oauth2_cfg_set_cache,
			NULL)
OAUTH2_APACHE_CMD_ARGS3(oauth2, oauth2_cfg_dir_t, token_verify,
			oauth2_cfg_dir_token_verify_add, cfg)
OAUTH2_APACHE_CMD_ARGS2(oauth2, oauth2_cfg_dir_t, accept_token_in,
			oauth2_cfg_source_token_set_accept_in,
			cfg->source_token)
OAUTH2_APACHE_CMD_ARGS1(oauth2, oauth2_cfg_dir_t, target_pass,
			oauth2_cfg_set_target_pass_options, cfg->target_pass)

// clang-format off

static const command_rec OAUTH2_APACHE_COMMANDS(oauth2)[] = {

	OAUTH2_APACHE_CMD_ARGS(oauth2, 1,
		"OAuth2CryptoPassphrase",
		passphrase,
		"Set crypto passphrase."),

	OAUTH2_APACHE_CMD_ARGS(oauth2, 23,
		"OAuth2TokenVerify",
		token_verify,
		"Set token verification method and options."),

	OAUTH2_APACHE_CMD_ARGS(oauth2, 12,
		"OAuth2AcceptTokenIn",
		accept_token_in,
		"Configures in which format source tokens can be presented."),

	OAUTH2_APACHE_CMD_ARGS(oauth2, 1,
		"OAuth2TargetPass",
		target_pass,
		"Configures in which format claims are passed to the target application."),

	OAUTH2_APACHE_CMD_ARGS(oauth2, 12,
		"OAuth2Cache",
		cache,
		"Set cache backend and options."),

	{ NULL }
};

OAUTH2_APACHE_MODULE_DECLARE_EX(
	oauth2,
	oauth2_cfg_dir_create,
	oauth2_cfg_dir_merge
)
// clang-format on
