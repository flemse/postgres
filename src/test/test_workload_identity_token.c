/*
 * test_workload_identity_token.c
 *
 * Simple test harness for workload identity token validation logic.
 *
 * Usage: ./test_workload_identity_token <issuer_url> <audience> <subregex> <jwt_token>
 */

#include "workload_identity_token.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "Usage: %s <issuer_url> <audience> <subregex> <jwt_token>\n", argv[0]);
        return 1;
    }
    const char *issuer_url = argv[1];
    const char *audience = argv[2];
    const char *subregex = argv[3];
    const char *jwt_token = argv[4];

    wid_oidc_info_t oidc = {0};
    char username[256] = {0};
    wid_error_t err;

    printf("Discovering OIDC config for issuer: %s\n", issuer_url);
    err = wid_oidc_discover(issuer_url, &oidc);
    if (err != WID_OK) {
        printf("OIDC discovery failed: %d\n", err);
        return 2;
    }
    oidc.audience = strdup(audience);
    printf("JWKS URI: %s\n", oidc.jwks_uri);
    printf("Issuer: %s\n", oidc.issuer);
    printf("Audience: %s\n", oidc.audience);

    printf("Validating JWT...\n");
    err = wid_validate_jwt(jwt_token, &oidc, subregex, username, sizeof(username));
    if (err == WID_OK) {
        printf("JWT is valid. Username: %s\n", username);
    } else {
        printf("JWT validation failed: %d\n", err);
    }

    wid_oidc_info_free(&oidc);
    return 0;
}
