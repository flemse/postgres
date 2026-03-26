/*-------------------------------------------------------------------------
 * auth-workload-identity.c
 *    Workload Identity authentication for PostgreSQL
 *
 * This method authenticates users based on JWTs issued by a trusted OIDC provider.
 *
 * Steps:
 * 1. Receive JWT from client (as password)
 * 2. Look up pg_workload_identities for user
 * 3. Fetch OIDC well-known document (using libcurl)
 * 4. Fetch JWKS and validate JWT signature, expiry, audience, and subject regex
 * 5. Authenticate user if all checks pass
 *-------------------------------------------------------------------------*/
#include "postgres.h"
#include "libpq/auth-workload-identity.h"
#include "libpq/auth.h"
#include "libpq/libpq.h"
#include "utils/builtins.h"
#include "utils/elog.h"
#include "utils/lsyscache.h"
#include "catalog/pg_workload_identities.h"
#include <curl/curl.h>

int
CheckWorkloadIdentityAuth(Port *port, const char **logdetail)
{
	/* TODO: Implement: receive JWT, lookup config, fetch OIDC, validate JWT */
	elog(WARNING, "Workload identity authentication is not yet implemented");
	return STATUS_ERROR;
}
