/*
 * workload_identity_token.c
 *
 * Implementation of workload identity token validation for PostgreSQL.
 * Uses libcurl for OIDC discovery and libjwt for JWT validation.
 */

#include "workload_identity_token.h"
#include <curl/curl.h>
#include <jansson.h>
#include <stdlib.h>
#include <string.h>

/* Helper struct for libcurl write callback */
typedef struct {
    char *data;
    size_t size;
} wid_curl_buffer_t;

static size_t wid_curl_write_cb(void *contents, size_t size, size_t nmemb, void *userp)
{
    size_t realsize = size * nmemb;
    wid_curl_buffer_t *mem = (wid_curl_buffer_t *)userp;
    char *ptr = realloc(mem->data, mem->size + realsize + 1);
    if (!ptr)
        return 0;
    mem->data = ptr;
    memcpy(&(mem->data[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->data[mem->size] = 0;
    return realsize;
}

wid_error_t wid_oidc_discover(const char *issuer_url, wid_oidc_info_t *info_out)
{
    CURL *curl;
    CURLcode res;
    wid_curl_buffer_t buffer = {0};
    wid_error_t ret = WID_OK;
    char *discovery_url = NULL;
    json_t *json = NULL;
    json_error_t jerr;

    /* Build discovery URL: issuer_url + "/.well-known/openid-configuration" */
    size_t len = strlen(issuer_url) + strlen("/.well-known/openid-configuration") + 1;
    discovery_url = malloc(len);
    if (!discovery_url)
        return WID_ERR_OTHER;
    snprintf(discovery_url, len, "%s/.well-known/openid-configuration", issuer_url);

    curl = curl_easy_init();
    if (!curl) {
        free(discovery_url);
        return WID_ERR_CURL;
    }
    buffer.data = malloc(1);
    buffer.size = 0;
    curl_easy_setopt(curl, CURLOPT_URL, discovery_url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, wid_curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&buffer);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    res = curl_easy_perform(curl);
    if (res != CURLE_OK) {
        ret = WID_ERR_CURL;
        goto cleanup;
    }
    json = json_loads(buffer.data, 0, &jerr);
    if (!json) {
        ret = WID_ERR_DISCOVERY;
        goto cleanup;
    }
    json_t *jwks_uri = json_object_get(json, "jwks_uri");
    json_t *issuer = json_object_get(json, "issuer");
    if (!jwks_uri || !issuer) {
        ret = WID_ERR_DISCOVERY;
        goto cleanup;
    }
    info_out->jwks_uri = strdup(json_string_value(jwks_uri));
    info_out->issuer = strdup(json_string_value(issuer));
    /* audience is not in discovery, set to NULL */
    info_out->audience = NULL;

cleanup:
    if (json)
        json_decref(json);
    if (buffer.data)
        free(buffer.data);
    if (discovery_url)
        free(discovery_url);
    curl_easy_cleanup(curl);
    return ret;
}

void wid_oidc_info_free(wid_oidc_info_t *info)
{
    if (!info) return;
    if (info->jwks_uri) free(info->jwks_uri);
    if (info->issuer) free(info->issuer);
    if (info->audience) free(info->audience);
    memset(info, 0, sizeof(*info));
}


#include <jwt.h>
#include <jwks.h>
#include <regex.h>
#include <stdio.h>

/* Callback for claim checks (aud, exp, sub) */
static int wid_claims_cb(jwt_t *jwt, void *ctx)
{
    struct {
        const char *aud;
        const char *subregex;
        char *username_out;
        size_t username_out_size;
        int *err;
    } *params = ctx;

    /* Check exp */
    time_t exp = jwt_get_grant_int(jwt, "exp");
    if (exp && exp < time(NULL)) {
        if (params->err) *params->err = WID_ERR_JWT_EXPIRED;
        return -1;
    }
    /* Check aud */
    const char *aud = jwt_get_grant(jwt, "aud");
    if (params->aud && (!aud || strcmp(aud, params->aud) != 0)) {
        if (params->err) *params->err = WID_ERR_JWT_AUDIENCE;
        return -1;
    }
    /* Check sub with regex */
    const char *sub = jwt_get_grant(jwt, "sub");
    if (!sub || !params->subregex) {
        if (params->err) *params->err = WID_ERR_JWT_SUBJECT;
        return -1;
    }
    regex_t re;
    int rc = regcomp(&re, params->subregex, REG_EXTENDED|REG_NOSUB);
    if (rc != 0) {
        if (params->err) *params->err = WID_ERR_JWT_SUBJECT;
        return -1;
    }
    rc = regexec(&re, sub, 0, NULL, 0);
    regfree(&re);
    if (rc != 0) {
        if (params->err) *params->err = WID_ERR_JWT_SUBJECT;
        return -1;
    }
    /* Optionally copy username */
    if (params->username_out && params->username_out_size > 0) {
        snprintf(params->username_out, params->username_out_size, "%s", sub);
    }
    return 0;
}

wid_error_t wid_validate_jwt(const char *token,
                            const wid_oidc_info_t *oidc,
                            const char *subregex,
                            char *username_out,
                            size_t username_out_size)
{
    wid_error_t err = WID_OK;
    jwk_set_t *jwks = NULL;
    jwt_checker_t *checker = NULL;
    int cb_err = 0;
    struct {
        const char *aud;
        const char *subregex;
        char *username_out;
        size_t username_out_size;
        int *err;
    } cb_params = { oidc->audience, subregex, username_out, username_out_size, &cb_err };

    /* Load JWKS from URL */

    jwks = jwks_create_fromurl(oidc->jwks_uri, 2); /* 2 = verify host & peer */
    if (!jwks || jwks_error(jwks)) {
        /* LOG: Failed to load JWKS from URI */
        // elog(WARNING, "Failed to load JWKS from URI: %s", oidc->jwks_uri);
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    /* Create checker */

    checker = jwt_checker_new();
    if (!checker) {
        /* LOG: Failed to create JWT checker */
        // elog(WARNING, "Failed to create JWT checker");
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    /* Set all keys in JWKS for checker */
    size_t nkeys = jwks->count;

    for (size_t i = 0; i < nkeys; ++i) {
        jwk_item_t *key = jwks->keys[i];
        jwt_alg_t alg = key->alg;
        if (jwt_checker_setkey(checker, alg, key) != 0) {
            /* LOG: Failed to set key for JWT checker */
            // elog(WARNING, "Failed to set key for JWT checker (alg %d)", alg);
            err = WID_ERR_JWT_VERIFY;
            goto cleanup;
        }
    }

    /* Set claim check callback */

    if (jwt_checker_setcb(checker, (jwt_callback_t)wid_claims_cb, &cb_params) != 0) {
        /* LOG: Failed to set claim check callback */
        // elog(WARNING, "Failed to set claim check callback");
        err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    /* Verify token */

    if (jwt_checker_verify(checker, token) != 0) {
        /* LOG: JWT verification failed */
        // elog(WARNING, "JWT verification failed: %s", jwt_checker_error_msg(checker));
        if (cb_err) err = cb_err;
        else err = WID_ERR_JWT_VERIFY;
        goto cleanup;
    }

    err = WID_OK;

cleanup:
    if (checker) jwt_checker_free(checker);
    if (jwks) jwks_free(jwks);
    return err;
}
