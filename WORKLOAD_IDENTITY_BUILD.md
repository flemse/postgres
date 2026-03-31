# Building PostgreSQL with Workload Identity Support

This document explains how to build PostgreSQL with or without the workload identity authentication feature.

## Overview

The workload identity authentication feature adds JWT/OIDC-based authentication to PostgreSQL. This feature is **optional** and can be disabled at build time to avoid adding external library dependencies.

## Dependencies

When workload identity support is **enabled**, the following external libraries are required:

- **jansson** - JSON parsing library
- **libjwt** - JWT parsing and validation library  
- **libcurl** - HTTP client for OIDC discovery

### Installing Dependencies

The build system uses `pkg-config` to automatically detect library paths. Make sure the libraries are installed and `pkg-config` can find them:

**On macOS with Homebrew:**
```bash
brew install jansson libjwt curl pkg-config
```

**On Debian/Ubuntu:**
```bash
sudo apt-get install libjansson-dev libjwt-dev libcurl4-openssl-dev pkg-config
```

**On RHEL/CentOS/Fedora:**
```bash
sudo dnf install jansson-devel libjwt-devel libcurl-devel pkgconfig
```

**On Alpine Linux:**
```bash
apk add jansson-dev libjwt-dev curl-dev pkgconfig
```

### Manual Library Paths

If `pkg-config` is not available or the libraries are in non-standard locations, you can set environment variables:

```bash
export PKG_CONFIG_PATH="/path/to/lib/pkgconfig:$PKG_CONFIG_PATH"
# OR manually specify paths:
export CPPFLAGS="-I/path/to/include $CPPFLAGS"
export LDFLAGS="-L/path/to/lib $LDFLAGS"
```

## Building WITH Workload Identity Support (Default)

To build PostgreSQL **with** workload identity support, set the `USE_WORKLOAD_IDENTITY` flag when running `make`:

```bash
./configure [your configure options]
make USE_WORKLOAD_IDENTITY=1
make install USE_WORKLOAD_IDENTITY=1
```

This will:
- Include the workload identity authentication code
- Link against jansson, libjwt, and libcurl
- Enable the `workload_identity` authentication method in pg_hba.conf

## Building WITHOUT Workload Identity Support

To build PostgreSQL **without** workload identity support (no external dependencies):

```bash
./configure [your configure options]
make
make install
```

By **not** setting `USE_WORKLOAD_IDENTITY`, the build will:
- Exclude workload identity authentication code
- Not link against jansson, libjwt, or libcurl
- Not include the `workload_identity` auth method

## Verifying the Build

To check if workload identity support was included in your build:

```bash
# This will show an error if workload_identity is not compiled in
psql -c "SELECT 1" 2>&1 | grep -i "workload"
```

Or check if the authentication method is available by examining the HBA documentation:
```sql
-- If workload_identity appears, it's enabled
SELECT * FROM pg_hba_file_rules WHERE type = 'workload_identity';
```

## Usage

### With Workload Identity Support

If compiled with `USE_WORKLOAD_IDENTITY=1`, you can configure authentication in `pg_hba.conf`:

```
# TYPE  DATABASE  USER  ADDRESS      METHOD
host    all       all   0.0.0.0/0    workload_identity
```

And create workload identity mappings:
```sql
INSERT INTO pg_workload_identities (username, subregex, issuer, audience)
VALUES ('myuser', '^service@project\.iam\.gserviceaccount\.com$', 
        'https://accounts.google.com', 'my-audience');
```

### Without Workload Identity Support

If compiled without the flag, attempting to use `workload_identity` in pg_hba.conf will result in a configuration error.

## Technical Details

The `USE_WORKLOAD_IDENTITY` flag controls:

1. **Compilation of source files:**
   - `src/backend/libpq/auth-workload-identity.c`
   - `src/backend/libpq/workload_identity_token.c`

2. **Conditional code sections** using `#ifdef USE_WORKLOAD_IDENTITY`:
   - Authentication method enum value `uaWorkloadIdentity`
   - HBA parsing for `workload_identity` keyword
   - Authentication handler `CheckWorkloadIdentityAuth()`

3. **Library linking:**
   - `-ljansson -ljwt -lcurl` are only linked when the flag is set

## Migration Path

If you initially build without workload identity support and later want to enable it:

1. Install the required dependencies (jansson, libjwt, libcurl)
2. Rebuild with `USE_WORKLOAD_IDENTITY=1`
3. Reinstall PostgreSQL
4. Restart the server
5. Configure pg_hba.conf and pg_workload_identities as needed

## Troubleshooting

### "undefined reference to wid_oidc_discover"
You compiled with `USE_WORKLOAD_IDENTITY=1` but the libraries are not installed. Install jansson, libjwt, and libcurl.

### "authentication method 'workload_identity' not supported"
The PostgreSQL binary was compiled without `USE_WORKLOAD_IDENTITY`. Rebuild with the flag set.

### "cannot find -ljansson" (or -ljwt, -lcurl)
The libraries are not installed or not in the library search path.

**Solution 1:** Install the libraries (see Dependencies section above)

**Solution 2:** Help `pkg-config` find them:
```bash
export PKG_CONFIG_PATH="/path/to/lib/pkgconfig:$PKG_CONFIG_PATH"
make USE_WORKLOAD_IDENTITY=1
```

**Solution 3:** Manually specify paths:
```bash
export CPPFLAGS="-I/path/to/include $CPPFLAGS"
export LDFLAGS="-L/path/to/lib $LDFLAGS"
make USE_WORKLOAD_IDENTITY=1
```

### "Package jansson was not found" (pkg-config error)
This is normal if the libraries are in standard system paths. The Makefile will fall back to `-ljansson -ljwt -lcurl` which should work if the libraries are installed.
