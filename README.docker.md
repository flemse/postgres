# Docker Build and Deployment Guide

This directory contains Docker configuration for building and deploying PostgreSQL with Workload Identity support.

## Quick Start

### Build the Image

```bash
docker build -t postgres-workload-identity:latest .
```

### Run with Docker Compose

```bash
# Start the container
docker-compose up -d

# View logs
docker-compose logs -f

# Stop the container
docker-compose down
```

### Run with Docker

```bash
docker run -d \
  --name postgres-wid \
  -e POSTGRES_PASSWORD=your_secure_password \
  -e POSTGRES_DB=mydb \
  -p 5432:5432 \
  -v postgres_data:/var/lib/postgresql/data \
  postgres-workload-identity:latest
```

## Configuration

### Environment Variables

- `POSTGRES_PASSWORD` - Password for the postgres user (required)
- `POSTGRES_DB` - Name of the default database to create (default: postgres)
- `POSTGRES_INITDB_ARGS` - Additional arguments for initdb

### Volumes

- `/var/lib/postgresql/data` - PostgreSQL data directory

### Ports

- `5432` - PostgreSQL server port

## Workload Identity Configuration

The built image includes workload identity authentication support. To configure it:

1. **Create the workload identity table** (first time setup):

```sql
CREATE TABLE pg_workload_identities (
    username TEXT NOT NULL,
    subregex TEXT NOT NULL,
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL
);
```

2. **Add workload identity mappings**:

```sql
SELECT pg_create_workload_identity('tester', 'devid\:pro-228','https://devid-issuer.novus-cloud-tools.prod.novus.legogroup.io', 'api://AzureADTokenExchange');

INSERT INTO pg_workload_identities (username, subregex, issuer, audience)
VALUES (
    'service_user',
    '^service@project\.iam\.gserviceaccount\.com$',
    'https://accounts.google.com',
    'my-audience'
);
```

1. **Update pg_hba.conf** to enable workload identity authentication:

```
# TYPE  DATABASE  USER  ADDRESS      METHOD
host    all       all   0.0.0.0/0    workload_identity
```

```bash
PGPASSWORD=$(lego devid token --product-id pro-228 | jq -r .token ) psql -U tester -h localhost -c "SELECT version();"
```

## Multi-Architecture Builds

To build for multiple platforms:

```bash
# Set up buildx
docker buildx create --name multiarch --use

# Build for multiple architectures
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -t your-registry/postgres-workload-identity:latest \
  --push \
  .
```

## Image Details

### Build Features

The image includes:
- ✅ Workload Identity authentication (JWT/OIDC)
- ✅ SSL/TLS support
- ✅ XML and XSLT support
- ✅ ICU for advanced text processing
- ✅ LDAP and PAM authentication
- ✅ Perl, Python, and Tcl procedural languages
- ✅ All contrib modules

### Runtime Dependencies

The image includes minimal runtime dependencies:
- libjansson4 (JSON parsing)
- libjwt0 (JWT validation)
- libcurl4 (HTTP client for OIDC discovery)
- ca-certificates (SSL certificate verification)

## Development

### Build Without Cache

```bash
docker build --no-cache -t postgres-workload-identity:latest .
```

### View Build Logs

```bash
docker build -t postgres-workload-identity:latest . 2>&1 | tee build.log
```

### Inspect the Image

```bash
# Check size
docker images postgres-workload-identity

# Inspect layers
docker history postgres-workload-identity:latest

# Run shell inside container
docker run -it --rm postgres-workload-identity:latest bash
```

## Troubleshooting

### Check if Workload Identity is Enabled

```bash
docker exec -it postgres-wid psql -U postgres -c "SELECT version();"
```

### View PostgreSQL Logs

```bash
docker logs -f postgres-wid
```

### Connect to Database

```bash
docker exec -it postgres-wid psql -U postgres
```

### Verify Authentication Methods

```bash
docker exec -it postgres-wid cat /var/lib/postgresql/data/pg_hba.conf
```

## Production Deployment

For production deployments, consider:

1. **Use secrets management** for passwords
2. **Enable SSL/TLS** connections
3. **Configure backup strategies** for the data volume
4. **Set resource limits** (CPU, memory)
5. **Use health checks** and monitoring
6. **Keep the base image updated** for security patches

Example production Docker Compose configuration:

```yaml
version: '3.8'

services:
  postgres:
    image: postgres-workload-identity:latest
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
        reservations:
          cpus: '1'
          memory: 2G
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/postgres_password
    secrets:
      - postgres_password
    volumes:
      - postgres_data:/var/lib/postgresql/data
    networks:
      - backend
    restart: always

secrets:
  postgres_password:
    external: true

volumes:
  postgres_data:

networks:
  backend:
```

## License

This PostgreSQL distribution follows the PostgreSQL License. See the COPYRIGHT file for details.
