/*
 * test_workload_identity_token.c
 *
 * Test harness for workload identity token validation logic.
 *
 * For automated testing, run via src/test/run_wid_tests.sh which starts a
 * mock OIDC server and exports the following environment variables before
 * invoking this binary:
 *
 *   WID_ISSUER_URL    – base URL of the OIDC issuer (e.g. http://localhost:18765)
 *   WID_AUDIENCE      – expected audience claim
 *   WID_SUBREGEX      – POSIX extended regex the "sub" claim must match
 *   WID_VALID_JWT     – a well-formed, correctly signed token
 *   WID_EXPIRED_JWT   – a token whose "exp" is in the past
 *   WID_BAD_AUD_JWT   – a token with the wrong audience
 *   WID_BAD_SIG_JWT   – a token signed with an untrusted key
 *   WID_BAD_SUB_JWT   – a token whose "sub" does not match WID_SUBREGEX
 *
 * Without those variables the test falls back to placeholder values and will
 * fail gracefully, reminding you to use the runner script.
 */

#include "workload_identity_token.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


typedef struct {
    const char *desc;
    const char *issuer_url;
    const char *audience;
    const char *subregex;
    const char *jwt_token;
    int expect_success;
} test_case_t;

int run_test(const test_case_t *tc) {
    wid_oidc_info_t oidc = {0};
    char username[256] = {0};
    wid_error_t err;
    int pass = 0;

    printf("\n[TEST] %s\n", tc->desc);
    err = wid_oidc_discover(tc->issuer_url, &oidc);
    if (err != WID_OK) {
        printf("  OIDC discovery failed: %d\n", err);
        return 0;
    }
    oidc.audience = strdup(tc->audience);
    err = wid_validate_jwt(tc->jwt_token, &oidc, tc->subregex, username, sizeof(username));
    if ((err == WID_OK) == tc->expect_success) {
        printf("  PASS: %s\n", tc->expect_success ? username : "(expected failure)");
        pass = 1;
    } else {
        printf("  FAIL: Got err=%d, expected %s\n", err, tc->expect_success ? "success" : "failure");
    }
    wid_oidc_info_free(&oidc);
    return pass;
}

/*
 * env_or - return the value of environment variable 'name', or 'fallback'
 * when the variable is unset or empty.
 */
static const char *
env_or(const char *name, const char *fallback)
{
    const char *v = getenv(name);
    return (v && *v) ? v : fallback;
}

int main(void)
{
    const char *issuer_url = env_or("WID_ISSUER_URL",  "https://oauth.sdk42.com");
    const char *audience   = env_or("WID_AUDIENCE",    "my-audience");
    const char *subregex   = env_or("WID_SUBREGEX",    "system:serviceaccount:default:.*");
    const char *valid_jwt     = env_or("WID_VALID_JWT",     "<valid_jwt_here>");
    const char *expired_jwt   = env_or("WID_EXPIRED_JWT",   "<expired_jwt_here>");
    const char *bad_aud_jwt   = env_or("WID_BAD_AUD_JWT",   "<bad_aud_jwt_here>");
    const char *bad_sig_jwt   = env_or("WID_BAD_SIG_JWT",   "<bad_sig_jwt_here>");
    const char *bad_sub_jwt   = env_or("WID_BAD_SUB_JWT",   "<bad_sub_jwt_here>");

    if (getenv("WID_ISSUER_URL") == NULL)
    {
        fprintf(stderr,
                "NOTE: WID_ISSUER_URL not set; using live issuer (%s).\n"
                "      For isolated testing run:  src/test/run_wid_tests.sh\n\n",
                issuer_url);
    }

    test_case_t tests[] = {
        /* Happy path */
        {"Valid JWT",                     issuer_url, audience,    subregex,         valid_jwt,   1},
        /* Token-level failures */
        {"Expired JWT",                   issuer_url, audience,    subregex,         expired_jwt, 0},
        {"JWT with wrong audience claim", issuer_url, audience,    subregex,         bad_aud_jwt, 0},
        {"Bad signature",                 issuer_url, audience,    subregex,         bad_sig_jwt, 0},
        {"Bad subject in JWT",            issuer_url, audience,    subregex,         bad_sub_jwt, 0},
        /* Config-level failures (valid token, wrong validator config) */
        {"Validator audience mismatch",   issuer_url, "wrong-aud", subregex,         valid_jwt,   0},
        {"Subject regex mismatch",        issuer_url, audience,    "doesnotmatch.*", valid_jwt,   0},
        {NULL, NULL, NULL, NULL, NULL, 0}
    };

    int n_pass = 0, n_total = 0;
    for (int i = 0; tests[i].desc; ++i) {
        ++n_total;
        n_pass += run_test(&tests[i]);
    }
    printf("\nSummary: %d/%d tests passed\n", n_pass, n_total);
    return (n_pass == n_total) ? 0 : 1;
}
