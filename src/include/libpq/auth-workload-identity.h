/*-------------------------------------------------------------------------
 *
 * auth-workload-identity.h
 *    Prototypes for workload identity authentication
 *
 * src/include/libpq/auth-workload-identity.h
 *
 *-------------------------------------------------------------------------
 */
#ifndef AUTH_WORKLOAD_IDENTITY_H
#define AUTH_WORKLOAD_IDENTITY_H

#include "libpq/libpq-be.h"

extern int CheckWorkloadIdentityAuth(Port *port, const char **logdetail);

#endif							/* AUTH_WORKLOAD_IDENTITY_H */
