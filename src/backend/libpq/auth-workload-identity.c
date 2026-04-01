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
#include "access/genam.h"
#include "access/heapam.h"
#include "access/htup_details.h"
#include "access/relscan.h"
#include "access/table.h"
#include "access/tableam.h"
#include "catalog/indexing.h"
#include "catalog/pg_workload_identities.h"
#include "libpq/auth-workload-identity.h"
#include "libpq/auth.h"
#include "libpq/libpq-be.h"
#include "utils/builtins.h"
#include "utils/elog.h"
#include "utils/fmgroids.h"
#include "utils/rel.h"
#include "utils/syscache.h"
#include "workload_identity_token.h"

int
CheckWorkloadIdentityAuth(Port *port, const char **logdetail)
{
	char	   *jwt;
	char	   *issuer_str = NULL;
	char	   *audience_str = NULL;
	char	   *subregex_str = NULL;
	wid_oidc_info_t oidc = {0};
	wid_error_t	err;
	int			result = STATUS_ERROR;
	Datum		datum;
	bool		isnull;
	NameData	username;

	/* Request the JWT from the client (sent in the password field) */
	sendAuthRequest(port, AUTH_REQ_PASSWORD, NULL, 0);
	jwt = recv_password_packet(port);
	if (jwt == NULL)
		return STATUS_EOF;		/* client disconnected */

	/*
	 * Look up the workload identity configuration row for this user in
	 * pg_workload_identities using a heap scan. We use a heap scan instead
	 * of syscache because this lookup happens during authentication, before
	 * MyDatabaseId is set. While the relcache is pre-loaded for shared
	 * catalogs, syscache initialization appears to have issues at this stage.
	 */
	elog(DEBUG2, "auth-workload-identity: looking up user %s", port->user_name);

	namestrcpy(&username, port->user_name);

	{
		Relation	rel;
		TableScanDesc scan;
		HeapTuple	tmp_tuple;
		TupleDesc	tupdesc;

		rel = table_open(WorkloadIdentityRelationId, AccessShareLock);
		tupdesc = RelationGetDescr(rel);

		scan = table_beginscan_catalog(rel, 0, NULL);
		while ((tmp_tuple = heap_getnext(scan, ForwardScanDirection)) != NULL)
		{
			Form_pg_workload_identities form = (Form_pg_workload_identities) GETSTRUCT(tmp_tuple);

			if (namestrcmp(&form->username, NameStr(username)) == 0)
			{
				/* Extract the values */
				datum = heap_getattr(tmp_tuple, Anum_pg_workload_identities_subregex,
									 tupdesc, &isnull);
				if (!isnull)
					subregex_str = pstrdup(TextDatumGetCString(datum));

				datum = heap_getattr(tmp_tuple, Anum_pg_workload_identities_issuer,
									 tupdesc, &isnull);
				if (!isnull)
					issuer_str = pstrdup(TextDatumGetCString(datum));

				datum = heap_getattr(tmp_tuple, Anum_pg_workload_identities_audience,
									 tupdesc, &isnull);
				if (!isnull)
					audience_str = pstrdup(TextDatumGetCString(datum));

				break;
			}
		}
		table_endscan(scan);
		table_close(rel, AccessShareLock);
	}

	if (!issuer_str)
	{
		*logdetail = psprintf(
			"No workload identity configuration found for user \"%s\"",
			port->user_name);
		pfree(jwt);
		return STATUS_ERROR;
	}

	/* Perform OIDC discovery to get the JWKS URI */
	err = wid_oidc_discover(issuer_str, &oidc);
	if (err != WID_OK)
	{
		*logdetail = psprintf(
			"OIDC discovery failed for issuer \"%s\" (err=%d)",
			issuer_str, err);
		pfree(jwt);
		return STATUS_ERROR;
	}

	/*
	 * wid_oidc_info_t owns its strings via strdup/free, so use strdup (not
	 * pstrdup) for the audience so wid_oidc_info_free() can free it uniformly.
	 */
	oidc.audience = audience_str ? strdup(audience_str) : NULL;

	/* Validate the JWT: signature, expiry, audience, subject regex */
	err = wid_validate_jwt(jwt, &oidc, subregex_str, NULL, 0);
	wid_oidc_info_free(&oidc);
	pfree(jwt);

	if (err == WID_OK)
	{
		result = STATUS_OK;
	}
	else
	{
		*logdetail = psprintf(
			"Workload identity token validation failed for user \"%s\" (err=%d)",
			port->user_name, err);
		result = STATUS_ERROR;
	}

	return result;
}
