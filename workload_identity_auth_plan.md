# Workload Identity Authentication Feature Plan for PostgreSQL

## Overview
This plan outlines the steps to add a new authentication method to PostgreSQL called "workload identity authentication." This includes a configuration function and a new authentication flow.

## Todo List

- [ ] 1. Design system catalog table for workload identities
    - Table: `pg_workload_identities`
    - Columns: `username`, `subregex`, `issuer`, `audience`
- [ ] 2. Implement SQL function `pg_create_workload_identity(username, subregex, issuer, audience)`
    - Inserts or updates entries in `pg_workload_identities`
    - Input validation (regex, URL, etc.)
- [ ] 3. Add catalog table to system initialization and upgrade scripts
    - Ensure table is created in new and upgraded clusters
- [ ] 4. Implement new authentication method: `workload_identity`
    - Add to `pg_hba.conf` as a valid auth method
    - Add method handler in backend (e.g., `src/backend/libpq/auth-workload-identity.c`)
- [ ] 5. Implement token validation logic
    - Use `#include <curl/curl.h>` to fetch the issuer’s well-known document (OpenID Connect discovery)
    - Validate JWT with <https://libjwt.io>: signature, expiry, audience, and subject (using `subregex`)
    - Map validated token to username
- [ ] 6. Integrate with PostgreSQL authentication flow
    - Wire up new method in `auth.c` and related files
    - Add error handling, logging, and security checks
- [ ] 7. Add regression tests
    - Test catalog function, table, and authentication flow
- [ ] 8. Update documentation
    - SQL function, catalog table, and authentication method usage
    - Example configuration and usage scenarios

## Example Usage

```sql
SELECT pg_create_workload_identity('user1', 'system:serviceaccount:default:.*', 'https://d2jwqbq9bsbips.cloudfront.net/bll-prod', 'database');
```

- `username`: the username that is trying to authenticate
- `subregex`: a regex that should match the subject of the token received. If it matches, is signed, valid, and not expired, then the user is authenticated
- `issuer`: URL to an issuer (not including the issuer's well-known document)
- `audience`: the audience the token should match

---

This plan provides a step-by-step approach to implementing workload identity authentication in PostgreSQL, covering catalog design, function implementation, authentication logic, integration, testing, and documentation.
