/*-------------------------------------------------------------------------
 * pg_workload_identity.c
 *    Implementation of pg_create_workload_identity function
 *-------------------------------------------------------------------------*/
#include "postgres.h"
#include "fmgr.h"
#include "access/genam.h"
#include "access/heapam.h"
#include "access/htup_details.h"
#include "catalog/pg_workload_identities.h"
#include "catalog/indexing.h"
#include "utils/builtins.h"
#include "utils/fmgroids.h"
#include "utils/rel.h"
#include "utils/lsyscache.h"
#include "utils/syscache.h"
#include "utils/elog.h"

PG_FUNCTION_INFO_V1(pg_create_workload_identity);

Datum
pg_create_workload_identity(PG_FUNCTION_ARGS)
{
	text *username = PG_GETARG_TEXT_PP(0);
	text *subregex = PG_GETARG_TEXT_PP(1);
	text *issuer = PG_GETARG_TEXT_PP(2);
	text *audience = PG_GETARG_TEXT_PP(3);

	char *username_str = text_to_cstring(username);
	char *subregex_str = text_to_cstring(subregex);
	char *issuer_str = text_to_cstring(issuer);
	char *audience_str = text_to_cstring(audience);

	Relation rel;
	HeapTuple tuple;
	Datum values[Natts_pg_workload_identities];
	bool nulls[Natts_pg_workload_identities] = {false};
	bool replaces[Natts_pg_workload_identities] = {false};
	Oid relid = WorkloadIdentityRelationId;
	ScanKeyData scankey;
	SysScanDesc scan;

	/* Open the catalog */
	rel = table_open(relid, RowExclusiveLock);

	/* Try to find existing entry for username */
	ScanKeyInit(&scankey,
		Anum_pg_workload_identities_username,
		BTEqualStrategyNumber, F_NAMEEQ,
		DirectFunctionCall1(namein, CStringGetDatum(username_str)));

	scan = systable_beginscan(rel, InvalidOid, true, NULL, 1, &scankey);
	tuple = systable_getnext(scan);

	if (HeapTupleIsValid(tuple))
	{
		/* Update existing entry */
		values[Anum_pg_workload_identities_username - 1] = DirectFunctionCall1(namein, CStringGetDatum(username_str));
		values[Anum_pg_workload_identities_subregex - 1] = CStringGetTextDatum(subregex_str);
		values[Anum_pg_workload_identities_issuer - 1] = CStringGetTextDatum(issuer_str);
		values[Anum_pg_workload_identities_audience - 1] = CStringGetTextDatum(audience_str);
		replaces[Anum_pg_workload_identities_subregex - 1] = true;
		replaces[Anum_pg_workload_identities_issuer - 1] = true;
		replaces[Anum_pg_workload_identities_audience - 1] = true;

		tuple = heap_modify_tuple(tuple, RelationGetDescr(rel), values, nulls, replaces);
		CatalogTupleUpdate(rel, &tuple->t_self, tuple);
	}
	else
	{
		/* Insert new entry */
		values[Anum_pg_workload_identities_username - 1] = DirectFunctionCall1(namein, CStringGetDatum(username_str));
		values[Anum_pg_workload_identities_subregex - 1] = CStringGetTextDatum(subregex_str);
		values[Anum_pg_workload_identities_issuer - 1] = CStringGetTextDatum(issuer_str);
		values[Anum_pg_workload_identities_audience - 1] = CStringGetTextDatum(audience_str);

		tuple = heap_form_tuple(RelationGetDescr(rel), values, nulls);
		CatalogTupleInsert(rel, tuple);
	}

	systable_endscan(scan);
	table_close(rel, RowExclusiveLock);

	PG_RETURN_VOID();
}
