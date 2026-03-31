#!/usr/bin/env bash
set -Eeo pipefail

# Set library path for PostgreSQL
export LD_LIBRARY_PATH=/usr/local/pgsql/lib:${LD_LIBRARY_PATH}

# Initialize database if PGDATA is empty
if [ ! -s "$PGDATA/PG_VERSION" ]; then
    echo "Initializing database in $PGDATA"

    # Set default initdb arguments
    POSTGRES_INITDB_ARGS="${POSTGRES_INITDB_ARGS:---encoding=UTF8}"

    # Initialize database cluster
    initdb --username=postgres --pwfile=<(echo "$POSTGRES_PASSWORD") $POSTGRES_INITDB_ARGS

    # Configure PostgreSQL
    {
        echo
        echo "host all all all scram-sha-256"
        echo "host all all all workload_identity"
    } >> "$PGDATA/pg_hba.conf"

    # Start PostgreSQL temporarily for setup
    pg_ctl -D "$PGDATA" -o "-c listen_addresses=''" -w start

    # Create initial database if specified
    if [ -n "$POSTGRES_DB" ] && [ "$POSTGRES_DB" != "postgres" ]; then
        psql -v ON_ERROR_STOP=1 --username postgres <<-EOSQL
            CREATE DATABASE "$POSTGRES_DB";
EOSQL
    fi

    # Run initialization scripts
    for f in /docker-entrypoint-initdb.d/*; do
        case "$f" in
            *.sh)
                if [ -x "$f" ]; then
                    echo "Running $f"
                    "$f"
                fi
                ;;
            *.sql)
                echo "Running $f"
                psql -v ON_ERROR_STOP=1 --username postgres --dbname "${POSTGRES_DB:-postgres}" -f "$f"
                ;;
            *.sql.gz)
                echo "Running $f"
                gunzip -c "$f" | psql -v ON_ERROR_STOP=1 --username postgres --dbname "${POSTGRES_DB:-postgres}"
                ;;
            *)
                echo "Ignoring $f"
                ;;
        esac
    done

    # Stop temporary server
    pg_ctl -D "$PGDATA" -m fast -w stop

    echo "Database initialization complete"
fi

# Start PostgreSQL
# If the first argument is 'postgres', just run postgres without arguments
if [ "${1:-}" = 'postgres' ]; then
    exec postgres
else
    exec "$@"
fi
