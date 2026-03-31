# Workload Identity Build Flag Changes

## Summary

Added conditional compilation support to make the workload identity authentication feature **optional** at build time. This allows PostgreSQL to be built without the jansson, libjwt, and libcurl dependencies.

## Changes Made

### 1. Makefile Changes

#### `src/backend/libpq/Makefile`
- Wrapped jansson/libjwt/libcurl includes and libraries in `ifdef USE_WORKLOAD_IDENTITY`
- Made `auth-workload-identity.o` and `workload_identity_token.o` conditional objects
- Added `-DUSE_WORKLOAD_IDENTITY` to CPPFLAGS when enabled
- **Uses `pkg-config` for platform-independent library detection**
- Falls back to standard library names if `pkg-config` is unavailable

#### `src/backend/Makefile`
- Wrapped workload identity library linking in `ifdef USE_WORKLOAD_IDENTITY`
- **Uses `pkg-config` for platform-independent library detection**
- Falls back to standard library names if `pkg-config` is unavailable

### 2. Source Code Changes

#### `src/backend/libpq/auth.c`
- Wrapped `#include "libpq/auth-workload-identity.h"` in `#ifdef USE_WORKLOAD_IDENTITY`
- Wrapped `uaWorkloadIdentity` case statements in auth error handler
- Wrapped `CheckWorkloadIdentityAuth()` call in authentication dispatcher

#### `src/backend/libpq/hba.c`
- Wrapped `"workload_identity"` string in `UserAuthName[]` array
- Wrapped HBA parsing for `workload_identity` authentication method

#### `src/include/libpq/hba.h`
- Made `uaWorkloadIdentity` enum value conditional
- Adjusted `USER_AUTH_LAST` macro to point to correct last value based on flag

### 3. Documentation

#### `WORKLOAD_IDENTITY_BUILD.md`
- Comprehensive build instructions for both scenarios
- Dependency information
- Usage examples
- Troubleshooting guide

## Build Usage

### Build WITHOUT workload identity (no external dependencies):
```bash
./configure [options]
make
make install
```

### Build WITH workload identity support:
```bash
./configure [options]
make USE_WORKLOAD_IDENTITY=1
make install USE_WORKLOAD_IDENTITY=1
```

## Testing

Both build configurations were tested successfully:

✅ **Without flag**: Compiles without auth-workload-identity.o and workload_identity_token.o
✅ **With flag**: Compiles with full workload identity support and links against jansson, libjwt, curl

## Impact

- **No impact on existing code** when built without the flag
- **Full workload identity support** when built with the flag
- **Clean separation** of optional feature from core PostgreSQL
- **Compatible** with PostgreSQL's existing pattern for optional features (PAM, LDAP, GSSAPI, etc.)

## Files Modified

1. `src/backend/libpq/Makefile`
2. `src/backend/Makefile`
3. `src/backend/libpq/auth.c`
4. `src/backend/libpq/hba.c`
5. `src/include/libpq/hba.h`

## Files Created

1. `WORKLOAD_IDENTITY_BUILD.md` - Build documentation
2. `WORKLOAD_IDENTITY_CHANGES.md` - This file

## Backward Compatibility

- **Source compatibility**: Maintained - workload identity files unchanged
- **Build compatibility**: Improved - can now build without external dependencies
- **Runtime compatibility**: N/A - determined at compile time

## Future Considerations

If this feature is intended for upstream PostgreSQL, consider:
1. Adding a `./configure --with-workload-identity` option (instead of make flag)
2. Auto-detecting jansson/libjwt/libcurl during configure
3. Adding to the configure summary output
4. Adding workload identity to the documentation for authentication methods

## Example Configure Integration (Optional)

To follow PostgreSQL's standard pattern, you could add to `configure.ac`:

```bash
PGAC_ARG_BOOL(with, workload-identity, no,
              [build with workload identity authentication support])

if test "$with_workload_identity" = yes; then
  AC_CHECK_LIB(jansson, json_loads, [], [AC_MSG_ERROR([library 'jansson' is required for workload identity])])
  AC_CHECK_LIB(jwt, jwt_checker_new, [], [AC_MSG_ERROR([library 'libjwt' is required for workload identity])])
  AC_CHECK_LIB(curl, curl_easy_init, [], [AC_MSG_ERROR([library 'curl' is required for workload identity])])
fi
```

Then in `src/Makefile.global.in`:
```makefile
with_workload_identity = @with_workload_identity@
```

And use `ifeq ($(with_workload_identity),yes)` instead of `ifdef USE_WORKLOAD_IDENTITY`.
