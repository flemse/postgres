/*
 * workload_identity_token.h
 *
 * API for validating workload identity tokens (JWTs) in PostgreSQL.
 *
 * Uses libcurl for OIDC discovery and libjwt for JWT validation.
 */

#ifndef WORKLOAD_IDENTITY_TOKEN_H
#define WORKLOAD_IDENTITY_TOKEN_H

#include <stdbool.h>
#include <stddef.h>

/* Error codes for token validation */
typedef enum {
    WID_OK = 0,
    WID_ERR_CURL,
    WID_ERR_JWT_PARSE,
    WID_ERR_JWT_VERIFY,
    WID_ERR_JWT_EXPIRED,
    WID_ERR_JWT_AUDIENCE,
    WID_ERR_JWT_SUBJECT,
    WID_ERR_DISCOVERY,
    WID_ERR_OTHER
} wid_error_t;

/* OIDC discovery info (JWKS URI, issuer, etc.) */
typedef struct {
    char *jwks_uri;
    char *issuer;
    char *audience;
} wid_oidc_info_t;

/* Fetch OIDC discovery document and parse JWKS URI */
wid_error_t wid_oidc_discover(const char *issuer_url, wid_oidc_info_t *info_out);

/* Validate a JWT token string
 * - token: JWT string
 * - oidc: OIDC info (JWKS URI, issuer, audience)
 * - subregex: regex for subject claim
 * - username_out: buffer for mapped username (optional, can be NULL)
 * - username_out_size: size of username_out buffer
 */
wid_error_t wid_validate_jwt(const char *token,
                            const wid_oidc_info_t *oidc,
                            const char *subregex,
                            char *username_out,
                            size_t username_out_size);

/* Free OIDC info struct */
void wid_oidc_info_free(wid_oidc_info_t *info);

#endif /* WORKLOAD_IDENTITY_TOKEN_H */
