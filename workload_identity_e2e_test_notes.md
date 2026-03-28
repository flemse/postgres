# Workload Identity E2E Test — Session Notes

## What Was Built

A new end-to-end TAP test for the `workload_identity` authentication method:
- **`src/test/authentication/t/008_workload_identity.pl`** — the test itself
- **`src/test/authentication/meson.build`** — updated to include the new test

---

## Test Design

The test spins up a real PostgreSQL cluster, runs an `oidc-mock-issuer` process as a local OIDC provider, and connects with JWTs in `PGPASSWORD`. It covers 6 cases:

| # | Scenario | Expected |
|---|----------|----------|
| 1 | Valid JWT, correct issuer/audience/subject | Connect succeeds |
| 2 | Expired JWT (`exp` = now − 3600 s) | Rejected with validation failure |
| 3 | JWT with wrong `aud` claim | Rejected |
| 4 | JWT with invalid signature (`valid: false`) | Rejected |
| 5 | JWT with `sub` not matching `subregex` | Rejected |
| 6 | User has no row in `pg_workload_identities` | Rejected with "No workload identity configuration" |

### How tokens are passed to PostgreSQL

The `workload_identity` auth method reads the JWT from the libpq "password" field (same wire protocol as `password` auth). The test sets `$ENV{PGPASSWORD} = $jwt` before each `connect_ok` / `connect_fails` call.

### pg_hba.conf setup

The test writes a custom `pg_hba.conf`:
```
local all postgres             trust           # keep admin access for test harness
local all regress_wid_user     workload_identity
local all regress_wid_nocfg    workload_identity
```

---

## oidc-mock-issuer

**Repo:** https://github.com/flemse/oidc-mock-issuer
**Version used:** v0.0.3
**Download URL pattern:** `https://github.com/flemse/oidc-mock-issuer/releases/download/v0.0.3/oidc-mock-issuer-{platform}`
**Platforms:** `darwin-arm64`, `darwin-amd64`, `linux-arm64`, `linux-amd64`

### Endpoints
- `GET  /.well-known/openid-configuration` — OIDC discovery
- `GET  /.well-known/jwks.json` — JWKS
- `POST /token` — issue a JWT

### Token request body
```json
{
  "valid": true,
  "claims": {"sub": "...", "aud": "...", "exp": 1234567890}
}
```
Response: `{"access_token": "<jwt>", "token_type": "Bearer"}`

Setting `"valid": false` produces a static string that fails signature verification.

### Binary discovery in the test
The test looks in order:
1. `$OIDC_MOCK_ISSUER` environment variable
2. `<repo-root>/oidc-mock-issuer`

If not found, it attempts an auto-download via `HTTP::Tiny`. Set `$OIDC_MOCK_ISSUER_SKIP_DOWNLOAD=1` to skip the download and skip the test instead.

**Note:** `HTTP::Tiny` failed to download (HTTP 599, connection error) in the test environment. Using `curl` directly worked:
```sh
curl -fSL "https://github.com/flemse/oidc-mock-issuer/releases/download/v0.0.3/oidc-mock-issuer-darwin-arm64" \
     -o oidc-mock-issuer && chmod +x oidc-mock-issuer
```

---

## Bugs Found and Fixed

### 1. `pronamespace` in `pg_proc.dat` (build breaker)

**File:** `src/include/catalog/pg_proc.dat`

The `pg_create_workload_identity` entry had an invalid field:
```perl
pronamespace => 'PG_CATALOG_NAMESPACE'   # ← wrong, this is not a valid dat field
```
**Fix:** remove the `pronamespace` line entirely — the default namespace is `pg_catalog`.

### 2. Misplaced object file in catalog `Makefile` (build breaker)

**File:** `src/backend/catalog/Makefile`

`pg_workload_identity.o` was appended *after* the closing of the `OBJS` list, after `toasting.o` already terminated without a continuation backslash:
```makefile
# wrong
        storage.o \
        toasting.o
        pg_workload_identity.o \
```
**Fix:**
```makefile
        storage.o \
        toasting.o \
        pg_workload_identity.o
```

### 3. Stale SDK path in `Makefile.global` (build breaker — not yet fixed)

The `./configure`-generated `Makefile.global` still bakes in `-isysroot /Library/Developer/CommandLineTools/SDKs/MacOSX26.2.sdk`, which no longer exists (the installed SDK is `MacOSX26.4.sdk`). This causes a fatal compile error:
```
fatal error: 'assert.h' file not found
```
**Workaround options:**
- Re-run `./configure` so a fresh `Makefile.global` is generated with the correct SDK path, or
- Use the **meson** build system instead (it dynamically detects the sysroot via `src/tools/darwin_sysroot`), or
- Symlink `MacOSX26.2.sdk` → `MacOSX26.sdk` in `/Library/Developer/CommandLineTools/SDKs/`.
- Install the exact SDK version via `xcode-select` / Software Update.

---

## Perl Dependencies

The PostgreSQL TAP test framework requires `IPC::Run`, which is not included in the Homebrew Perl (`/opt/homebrew/bin/perl`) by default.

**Install:**
```sh
brew install cpanminus
cpanm IPC::Run
```

---

## Running the Test Manually

```sh
cd src/test/authentication

REPO=/path/to/postgres

TESTLOGDIR="$(pwd)/tmp_check/log" \
TESTDATADIR="$(pwd)/tmp_check" \
PATH="$REPO/tmp_install/usr/local/pgsql/bin:$PATH" \
DYLD_LIBRARY_PATH="$REPO/tmp_install/usr/local/pgsql/lib" \
INITDB_TEMPLATE="$REPO/tmp_install/initdb-template" \
PGPORT=65432 \
top_builddir="$REPO" \
PG_REGRESS="$REPO/src/test/regress/pg_regress" \
prove \
  -I "$REPO/src/test/perl" \
  -I . \
  --verbose \
  t/008_workload_identity.pl
```

To point at an already-downloaded mock issuer binary:
```sh
OIDC_MOCK_ISSUER=/path/to/oidc-mock-issuer prove ...
```

To skip the auto-download and skip the test when the binary is absent:
```sh
OIDC_MOCK_ISSUER_SKIP_DOWNLOAD=1 prove ...
```

---

## Status at End of Session

| Item | Status |
|------|--------|
| Test file written | ✅ |
| meson.build updated | ✅ |
| `pg_proc.dat` bug fixed | ✅ |
| Catalog `Makefile` bug fixed | ✅ |
| `IPC::Run` installed | ✅ |
| `oidc-mock-issuer` downloaded | ✅ |
| Build completes cleanly | ❌ blocked by stale SDK path in `Makefile.global` |
| All 6 test cases pass | ❌ not yet verified (blocked by build) |
