/*-------------------------------------------------------------------------
 * pg_workload_identities.h
 *    definition of the pg_workload_identities system catalog
 *
 * This table stores workload identity authentication configurations.
 *-------------------------------------------------------------------------*/
#ifndef PG_WORKLOAD_IDENTITIES_H
#define PG_WORKLOAD_IDENTITIES_H

#include "catalog/genbki.h"
#include "catalog/pg_workload_identities_d.h"

CATALOG(pg_workload_identities, 9951, WorkloadIdentityRelationId) BKI_SHARED_RELATION
{
    NameData    username;    /* PostgreSQL role name */
    text        subregex;    /* regex for token subject */
    text        issuer;      /* issuer URL (no well-known) */
    text        audience;    /* expected audience */
} FormData_pg_workload_identities;

typedef FormData_pg_workload_identities *Form_pg_workload_identities;

#endif /* PG_WORKLOAD_IDENTITIES_H */
