/*
 * workload_identity_token.c
 *
 * Implementation of workload identity token validation for PostgreSQL.
 * Uses libcurl for OIDC discovery and libjwt (v3.x) for JWT validation.
 */

#include "postgres.h"

#include "workload_identity_token.h"
#include "utils/memutils.h"

#include <curl/curl.h>
#include <jansson.h>
#include <jwt.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

/* Global initialization flag */
static int wid_crypto_initialized = 0;

/*
 * PostgreSQL memory allocation wrappers for libjwt.
 * LibJWT uses malloc/free internally, but we need to use PostgreSQL's
 * memory management (palloc/pfree) to avoid segfaults in backend processes.
 */
static void *
wid_palloc_wrapper(size_t size)
{
	/* Use palloc which respects PostgreSQL's memory contexts */
	return palloc(size);
}

static void
wid_pfree_wrapper(void *ptr)
{
	/* pfree handles NULL pointers gracefully */
	if (ptr)
		pfree(ptr);
}

/* ---------------------------------------------------------------------------
 * libcurl helpers for OIDC discovery
 * ---------------------------------------------------------------------------
 */

typedef struct {
    char   *data;
    size_t	size;
} wid_curl_buffer_t;

static size_t
wid_curl_write_cb(void *contents, size_t size, size_t nmemb, void *userp)
{
    size_t realsize = size * nmemb;
    wid_curl_buffer_t *mem = (wid_curl_buffer_t *) userp;
    char *ptr = realloc(mem->data, mem->size + realsize + 1);

    if (!ptr)
        return 0;
    mem->data = ptr;
    memcpy(&(mem->data[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->data[mem->size] = 0;
    return realsize;
}

/* ---------------------------------------------------------------------------
 * OIDC discovery
 * ---------------------------------------------------------------------------
 */

wid_error_t
wid_oidc_discover(const char *issuer_url, wid_oidc_info_t *info_out)
{
    CURL			   *curl = NULL;
    CURLcode			res;
    wid_curl_buffer_t	buffer = {0};
    wid_error_t			ret = WID_OK;
    char			   *discovery_url = NULL;
    json_t			   *json = NULL;
    json_error_t		jerr;
    json_t			   *jwks_uri_val;
    json_t			   *issuer_val;
    size_t				len;

    fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: starting for issuer=%s\n", issuer_url ? issuer_url : "(null)");
    fflush(stderr);

    len = strlen(issuer_url) + strlen("/.well-known/openid-configuration") + 1;
    discovery_url = malloc(len);
    if (!discovery_url)
    {
        fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: malloc failed for discovery_url\n");
        fflush(stderr);
        return WID_ERR_OTHER;
    }
    snprintf(discovery_url, len, "%s/.well-known/openid-configuration", issuer_url);
    fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: discovery_url=%s\n", discovery_url);
    fflush(stderr);

    fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: calling curl_easy_init\n");
    fflush(stderr);
    curl = curl_easy_init();
    if (!curl)
    {
        fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: curl_easy_init failed\n");
        fflush(stderr);
        free(discovery_url);
        return WID_ERR_CURL;
    }

    buffer.data = malloc(1);
    if (!buffer.data)
    {
        fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: malloc failed for buffer.data\n");
        fflush(stderr);
        free(discovery_url);
        curl_easy_cleanup(curl);
        return WID_ERR_OTHER;
    }
    buffer.size = 0;

    curl_easy_setopt(curl, CURLOPT_URL, discovery_url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, wid_curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *) &buffer);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: calling curl_easy_perform\n");
    fflush(stderr);
    res = curl_easy_perform(curl);
    if (res != CURLE_OK)
    {
        fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: curl_easy_perform failed: %s\n", curl_easy_strerror(res));
        fflush(stderr);
        ret = WID_ERR_CURL;
        goto cleanup;
    }
    fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: curl_easy_perform succeeded, buffer.size=%zu\n", buffer.size);
    fflush(stderr);

    fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: parsing JSON response\n");
    fflush(stderr);
    json = json_loads(buffer.data, 0, &jerr);
    if (!json)
    {
        fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: json_loads failed: %s\n", jerr.text);
        fflush(stderr);
        ret = WID_ERR_DISCOVERY;
        goto cleanup;
    }

    jwks_uri_val = json_object_get(json, "jwks_uri");
    issuer_val = json_object_get(json, "issuer");
    if (!jwks_uri_val || !issuer_val)
    {
        fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: missing jwks_uri or issuer in response\n");
        fflush(stderr);
        ret = WID_ERR_DISCOVERY;
        goto cleanup;
    }

    fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: jwks_uri=%s, issuer=%s\n",
            json_string_value(jwks_uri_val), json_string_value(issuer_val));
    fflush(stderr);
    info_out->jwks_uri = strdup(json_string_value(jwks_uri_val));
    info_out->issuer = strdup(json_string_value(issuer_val));
    info_out->audience = NULL;
    fprintf(stderr, "[WID_DEBUG] wid_oidc_discover: success\n");
    fflush(stderr);

cleanup:
    if (json)
        json_decref(json);
    free(buffer.data);
    free(discovery_url);
    curl_easy_cleanup(curl);
    return ret;
}

void
wid_oidc_info_free(wid_oidc_info_t *info)
{
    if (!info)
        return;
    free(info->jwks_uri);
    free(info->issuer);
    free(info->audience);
    memset(info, 0, sizeof(*info));
}

/* ---------------------------------------------------------------------------
 * JWT validation using libjwt v3.x
 * ---------------------------------------------------------------------------
 */

typedef struct
{
    jwk_set_t  *jwks;
    const char *subregex;
    char	   *username_out;
    size_t		username_out_size;
    wid_error_t err;
} wid_cb_ctx_t;

/*
 * Callback invoked by libjwt checker before signature verification.
 *
 * Responsibilities:
 *   1. Select the verification key from the JWKS (by kid if present).
 *   2. Validate the "sub" claim against subregex.
 *   3. Copy the subject into username_out on success.
 */
static int
wid_jwt_cb(jwt_t *jwt, jwt_config_t *config)
{
    wid_cb_ctx_t   *ctx = (wid_cb_ctx_t *) config->ctx;
    jwt_value_t		jval;
    const char	   *sub;
    regex_t			re;
    int				rc;

    /* Try to match by "kid" header first (handles key rotation in JWKS) */
    jwt_set_GET_STR(&jval, "kid");
    if (jwt_header_get(jwt, &jval) == JWT_VALUE_ERR_NONE && jval.str_val)
    {
        const jwk_item_t *key = jwks_find_bykid(ctx->jwks, jval.str_val);
        if (key)
            config->key = key;
    }

    /* Fall back to the first key in the set if no kid match */
    if (!config->key)
        config->key = jwks_item_get(ctx->jwks, 0);

    /* Set the algorithm from the selected key so libjwt can verify the sig */
    if (config->key)
        config->alg = jwks_item_alg(config->key);

    /* Validate "sub" claim against subregex */
    jwt_set_GET_STR(&jval, "sub");
    if (jwt_claim_get(jwt, &jval) != JWT_VALUE_ERR_NONE || !jval.str_val)
    {
        ctx->err = WID_ERR_JWT_SUBJECT;
        return -1;
    }
    sub = jval.str_val;

    if (ctx->subregex)
    {
        rc = regcomp(&re, ctx->subregex, REG_EXTENDED | REG_NOSUB);
        if (rc != 0)
        {
            ctx->err = WID_ERR_JWT_SUBJECT;
            return -1;
        }
        rc = regexec(&re, sub, 0, NULL, 0);
        regfree(&re);
        if (rc != 0)
        {
            ctx->err = WID_ERR_JWT_SUBJECT;
            return -1;
        }
    }

    /* Copy matched subject as username */
    if (ctx->username_out && ctx->username_out_size > 0)
        snprintf(ctx->username_out, ctx->username_out_size, "%s", sub);

    return 0;
}

wid_error_t
wid_validate_jwt(const char *token,
                 const wid_oidc_info_t *oidc,
                 const char *subregex,
                 char *username_out,
                 size_t username_out_size)
{
    wid_error_t		err = WID_OK;
    jwk_set_t	   *jwks = NULL;
    jwt_checker_t  *checker = NULL;
    wid_cb_ctx_t	cb_ctx;

    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: starting\n");
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwks_uri=%s\n", oidc->jwks_uri ? oidc->jwks_uri : "(null)");
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: issuer=%s\n", oidc->issuer ? oidc->issuer : "(null)");
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: audience=%s\n", oidc->audience ? oidc->audience : "(null)");
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: subregex=%s\n", subregex ? subregex : "(null)");
    fflush(stderr);

    /* Initialize OpenSSL if not already done */
    if (!wid_crypto_initialized)
    {
        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: initializing OpenSSL\n");
        fflush(stderr);
        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_all_algorithms();

        /* NOTE: We are NOT setting custom allocators for libjwt.
         * Using palloc/pfree causes segfaults in jwt_checker_new().
         * libjwt will use standard malloc/free which works but means
         * JWT checker objects are not in PostgreSQL memory contexts.
         * This is acceptable for short-lived authentication operations. */

        wid_crypto_initialized = 1;
    }

    /*
     * Create the JWT checker FIRST, before loading JWKS.
     * This matches the pattern used in libjwt examples.
     */
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: about to call jwt_checker_new()\n");
    fflush(stderr);

    checker = jwt_checker_new();

    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwt_checker_new() returned\n");
    fflush(stderr);

    if (!checker)
    {
        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwt_checker_new returned NULL\n");
        fflush(stderr);
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwt_checker_new succeeded, checker=%p\n", (void*)checker);
    fflush(stderr);

    /* Check if checker has any errors immediately after creation */
    if (jwt_checker_error(checker))
    {
        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwt_checker has error after creation: %s\n",
                jwt_checker_error_msg(checker));
        fflush(stderr);
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    cb_ctx.jwks = NULL;
    cb_ctx.subregex = subregex;
    cb_ctx.username_out = username_out;
    cb_ctx.username_out_size = username_out_size;
    cb_ctx.err = WID_OK;

    /*
     * Fetch the JWKS JSON from the issuer's JWKS URI using libcurl, then
     * parse it with jwks_create().  We do our own fetch because the
     * Homebrew build of libjwt is not compiled with libcurl support
     * (jwks_create_fromurl is a no-op stub in that build).
     */
    {
        CURL			   *curl_jwks = NULL;
        CURLcode			curl_res;
        wid_curl_buffer_t	jwks_buf = {0};
        long				http_code = 0;

        jwks_buf.data = malloc(1);
        if (!jwks_buf.data)
        {
            fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: malloc failed for jwks_buf\n");
            fflush(stderr);
            err = WID_ERR_OTHER;
            goto cleanup;
        }
        jwks_buf.size = 0;

        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: fetching JWKS from %s\n", oidc->jwks_uri);
        fflush(stderr);
        curl_jwks = curl_easy_init();
        if (!curl_jwks)
        {
            fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: curl_easy_init failed for JWKS\n");
            fflush(stderr);
            free(jwks_buf.data);
            err = WID_ERR_CURL;
            goto cleanup;
        }

        curl_easy_setopt(curl_jwks, CURLOPT_URL, oidc->jwks_uri);
        curl_easy_setopt(curl_jwks, CURLOPT_WRITEFUNCTION, wid_curl_write_cb);
        curl_easy_setopt(curl_jwks, CURLOPT_WRITEDATA, (void *) &jwks_buf);
        curl_easy_setopt(curl_jwks, CURLOPT_FOLLOWLOCATION, 1L);

        curl_res = curl_easy_perform(curl_jwks);
        if (curl_res == CURLE_OK)
            curl_easy_getinfo(curl_jwks, CURLINFO_RESPONSE_CODE, &http_code);
        curl_easy_cleanup(curl_jwks);

        if (curl_res != CURLE_OK || http_code != 200)
        {
            fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: JWKS fetch failed, curl_res=%d, http_code=%ld\n",
                    curl_res, http_code);
            fflush(stderr);
            free(jwks_buf.data);
            err = WID_ERR_CURL;
            goto cleanup;
        }

        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: JWKS fetched successfully, size=%zu\n", jwks_buf.size);
        fflush(stderr);
        jwks = jwks_create(jwks_buf.data);
        free(jwks_buf.data);
    }

    if (!jwks || jwks_error(jwks))
    {
        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwks_create failed or returned error\n");
        fflush(stderr);
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: JWKS parsed successfully\n");
    fflush(stderr);
    cb_ctx.jwks = jwks;

    /* Configure audience validation (exp/nbf are checked automatically) */
    if (oidc->audience)
    {
        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: setting audience claim=%s\n", oidc->audience);
        fflush(stderr);
        if (jwt_checker_claim_set(checker, JWT_CLAIM_AUD, oidc->audience) != 0)
        {
            fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwt_checker_claim_set failed: %s\n",
                    jwt_checker_error_msg(checker));
            fflush(stderr);
            err = WID_ERR_JWT_AUDIENCE;
            goto cleanup;
        }
        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: audience claim set successfully\n");
        fflush(stderr);
    }

    /* Set callback for key selection and sub regex validation */
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: about to call jwt_checker_setcb, checker=%p, cb_ctx=%p\n",
            (void*)checker, (void*)&cb_ctx);
    fflush(stderr);
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: cb_ctx.jwks=%p, cb_ctx.subregex=%s\n",
            (void*)cb_ctx.jwks, cb_ctx.subregex ? cb_ctx.subregex : "(null)");
    fflush(stderr);

    if (jwt_checker_setcb(checker, wid_jwt_cb, &cb_ctx) != 0)
    {
        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwt_checker_setcb failed: %s\n",
                jwt_checker_error_msg(checker));
        fflush(stderr);
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }
    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: callback set successfully\n");
    fflush(stderr);

    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: calling jwt_checker_verify\n");
    fflush(stderr);
    if (jwt_checker_verify(checker, token) != 0)
    {
        fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: jwt_checker_verify failed, cb_ctx.err=%d\n", cb_ctx.err);
        fflush(stderr);
        err = (cb_ctx.err != WID_OK) ? cb_ctx.err : WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    fprintf(stderr, "[WID_DEBUG] wid_validate_jwt: JWT validation successful\n");
    fflush(stderr);
    err = WID_OK;

cleanup:
    if (checker) jwt_checker_free(checker);
    if (jwks) jwks_free(jwks);
    return err;
}
