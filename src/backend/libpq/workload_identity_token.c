/*
 * workload_identity_token.c
 *
 * Implementation of workload identity token validation for PostgreSQL.
 * Uses libcurl for OIDC discovery and libjwt (v3.x) for JWT validation.
 */

#include "workload_identity_token.h"
#include <curl/curl.h>
#include <jansson.h>
#include <jwt.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

    len = strlen(issuer_url) + strlen("/.well-known/openid-configuration") + 1;
    discovery_url = malloc(len);
    if (!discovery_url)
        return WID_ERR_OTHER;
    snprintf(discovery_url, len, "%s/.well-known/openid-configuration", issuer_url);

    curl = curl_easy_init();
    if (!curl)
    {
        free(discovery_url);
        return WID_ERR_CURL;
    }

    buffer.data = malloc(1);
    if (!buffer.data)
    {
        free(discovery_url);
        curl_easy_cleanup(curl);
        return WID_ERR_OTHER;
    }
    buffer.size = 0;

    curl_easy_setopt(curl, CURLOPT_URL, discovery_url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, wid_curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *) &buffer);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    res = curl_easy_perform(curl);
    if (res != CURLE_OK)
    {
        ret = WID_ERR_CURL;
        goto cleanup;
    }

    json = json_loads(buffer.data, 0, &jerr);
    if (!json)
    {
        ret = WID_ERR_DISCOVERY;
        goto cleanup;
    }

    jwks_uri_val = json_object_get(json, "jwks_uri");
    issuer_val = json_object_get(json, "issuer");
    if (!jwks_uri_val || !issuer_val)
    {
        ret = WID_ERR_DISCOVERY;
        goto cleanup;
    }

    info_out->jwks_uri = strdup(json_string_value(jwks_uri_val));
    info_out->issuer = strdup(json_string_value(issuer_val));
    info_out->audience = NULL;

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
            err = WID_ERR_OTHER;
            goto cleanup;
        }
        jwks_buf.size = 0;

        curl_jwks = curl_easy_init();
        if (!curl_jwks)
        {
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
            free(jwks_buf.data);
            err = WID_ERR_CURL;
            goto cleanup;
        }

        jwks = jwks_create(jwks_buf.data);
        free(jwks_buf.data);
    }

    if (!jwks || jwks_error(jwks))
    {
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }
    cb_ctx.jwks = jwks;

    checker = jwt_checker_new();
    if (!checker)
    {
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    /* Configure audience validation (exp/nbf are checked automatically) */
    if (oidc->audience)
    {
        if (jwt_checker_claim_set(checker, JWT_CLAIM_AUD, oidc->audience) != 0)
        {
            err = WID_ERR_JWT_AUDIENCE;
            goto cleanup;
        }
    }

    /* Set callback for key selection and sub regex validation */
    if (jwt_checker_setcb(checker, wid_jwt_cb, &cb_ctx) != 0)
    {
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    if (jwt_checker_verify(checker, token) != 0)
    {
        err = (cb_ctx.err != WID_OK) ? cb_ctx.err : WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    err = WID_OK;

cleanup:
    if (checker) jwt_checker_free(checker);
    if (jwks) jwks_free(jwks);
    return err;
}
