#!/bin/bash
set -e

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Configuration
IMAGE_NAME="postgres-wid"
IMAGE_TAG="test"
CONTAINER_NAME="postgres-wid-test"
HOST_PORT="5433"
CONTAINER_PORT="5432"
POSTGRES_PASSWORD="testpass"

# Workload Identity Configuration
WID_USERNAME="tester"
WID_SUBJECT="devid:pro-228"
WID_ISSUER="https://devid-issuer.novus-cloud-tools.prod.novus.legogroup.io"
WID_AUDIENCE="api://AzureADTokenExchange"

echo -e "${GREEN}=== PostgreSQL Workload Identity Docker Test Setup ===${NC}"

# Function to clean up existing container
cleanup() {
    echo -e "${YELLOW}Cleaning up existing container...${NC}"
    docker stop ${CONTAINER_NAME} 2>/dev/null || true
    docker rm ${CONTAINER_NAME} 2>/dev/null || true
}

# Function to build the image
build_image() {
    echo -e "${YELLOW}Building Docker image...${NC}"
    docker build -t ${IMAGE_NAME}:${IMAGE_TAG} .
    echo -e "${GREEN}✓ Image built successfully${NC}"
}

# Function to start the container
start_container() {
    echo -e "${YELLOW}Starting PostgreSQL container...${NC}"
    docker run -d \
        --name ${CONTAINER_NAME} \
        -p ${HOST_PORT}:${CONTAINER_PORT} \
        -e POSTGRES_PASSWORD=${POSTGRES_PASSWORD} \
        ${IMAGE_NAME}:${IMAGE_TAG}

    echo -e "${YELLOW}Waiting for PostgreSQL to start...${NC}"
    sleep 8

    # Wait for PostgreSQL to be ready
    for i in {1..30}; do
        if docker exec ${CONTAINER_NAME} psql -U postgres -c "SELECT 1" &>/dev/null; then
            echo -e "${GREEN}✓ PostgreSQL is ready${NC}"
            return 0
        fi
        echo -n "."
        sleep 1
    done

    echo -e "${RED}✗ PostgreSQL failed to start${NC}"
    docker logs ${CONTAINER_NAME}
    exit 1
}

# Function to configure workload identity
configure_wid() {
    echo -e "${YELLOW}Configuring workload identity...${NC}"

    # Create the workload identity
    docker exec ${CONTAINER_NAME} psql -U postgres -c \
        "SELECT pg_create_workload_identity('${WID_USERNAME}', '${WID_SUBJECT}', '${WID_ISSUER}', '${WID_AUDIENCE}');"

    # Create the test user
    docker exec ${CONTAINER_NAME} psql -U postgres -c \
        "CREATE USER ${WID_USERNAME};"

    # Verify the configuration
    echo -e "${YELLOW}Verifying workload identity configuration...${NC}"
    docker exec ${CONTAINER_NAME} psql -U postgres -c \
        "SELECT * FROM pg_catalog.pg_workload_identities;"

    echo -e "${GREEN}✓ Workload identity configured${NC}"
}

# Function to configure pg_hba.conf
configure_hba() {
    echo -e "${YELLOW}Configuring pg_hba.conf...${NC}"

    # Replace pg_hba.conf with minimal config focused on workload identity
    docker exec ${CONTAINER_NAME} bash -c "cat > /var/lib/postgresql/18/docker/pg_hba.conf << 'EOF'
# PostgreSQL Client Authentication Configuration File
# Minimal configuration for workload identity testing

# TYPE  DATABASE        USER            ADDRESS                 METHOD

# Local connections for postgres superuser (for admin tasks)
local   all             postgres                                trust
host    all             postgres        127.0.0.1/32            trust
host    all             postgres        ::1/128                 trust

# Workload identity authentication for test user
host    all             ${WID_USERNAME}            all                     workload_identity

# Local replication connections
local   replication     all                                     trust
host    replication     all             127.0.0.1/32            trust
host    replication     all             ::1/128                 trust
EOF
"

    # Reload configuration
    docker exec ${CONTAINER_NAME} psql -U postgres -c "SELECT pg_reload_conf();" >/dev/null

    echo -e "${YELLOW}Current pg_hba.conf:${NC}"
    docker exec ${CONTAINER_NAME} cat /var/lib/postgresql/18/docker/pg_hba.conf

    echo -e "${GREEN}✓ pg_hba.conf configured${NC}"
}

# Function to test connection
test_connection() {
    echo -e "${YELLOW}Testing workload identity authentication...${NC}"

    # Check if lego command is available
    if ! command -v lego &> /dev/null; then
        echo -e "${YELLOW}⚠ 'lego' command not found. Skipping authentication test.${NC}"
        echo -e "${YELLOW}  To test authentication manually, run:${NC}"
        echo -e "  PGPASSWORD=\$(lego devid token --product-id pro-228 | jq -r .token) PGGSSENCMODE=disable psql -U ${WID_USERNAME} -h localhost -p ${HOST_PORT} -c \"SELECT version();\""
        return 0
    fi

    # Try to get token and connect
    echo -e "${YELLOW}Fetching workload identity token...${NC}"
    TOKEN=$(lego devid token --product-id pro-228 2>/dev/null | jq -r .token)

    if [ -z "$TOKEN" ] || [ "$TOKEN" = "null" ]; then
        echo -e "${YELLOW}⚠ Failed to get token. Skipping authentication test.${NC}"
        return 0
    fi

    echo -e "${YELLOW}Attempting connection with workload identity...${NC}"
    if PGPASSWORD="$TOKEN" PGGSSENCMODE=disable psql -U ${WID_USERNAME} -h localhost -p ${HOST_PORT} -c "SELECT version();" 2>&1; then
        echo -e "${GREEN}✓ Authentication successful!${NC}"
    else
        echo -e "${RED}✗ Authentication failed (this is expected - segfault bug)${NC}"
        echo -e "${YELLOW}Check container logs for details:${NC}"
        echo -e "  docker logs ${CONTAINER_NAME}"
    fi
}

# Function to show usage instructions
show_usage() {
    echo -e "\n${GREEN}=== Setup Complete ===${NC}"
    echo -e "\n${YELLOW}Container Details:${NC}"
    echo -e "  Name: ${CONTAINER_NAME}"
    echo -e "  Port: localhost:${HOST_PORT}"
    echo -e "  User: ${WID_USERNAME}"
    echo -e "\n${YELLOW}Useful Commands:${NC}"
    echo -e "  # Connect as postgres user:"
    echo -e "    docker exec -it ${CONTAINER_NAME} psql -U postgres"
    echo -e "\n  # Test workload identity authentication:"
    echo -e "    PGPASSWORD=\$(lego devid token --product-id pro-228 | jq -r .token) PGGSSENCMODE=disable psql -U ${WID_USERNAME} -h localhost -p ${HOST_PORT} -c \"SELECT version();\""
    echo -e "\n  # View logs:"
    echo -e "    docker logs ${CONTAINER_NAME}"
    echo -e "    docker logs -f ${CONTAINER_NAME}  # follow logs"
    echo -e "\n  # Stop and remove container:"
    echo -e "    docker stop ${CONTAINER_NAME} && docker rm ${CONTAINER_NAME}"
    echo -e "\n  # View workload identities:"
    echo -e "    docker exec ${CONTAINER_NAME} psql -U postgres -c \"SELECT * FROM pg_workload_identities;\""
    echo -e "\n  # Check pg_hba.conf:"
    echo -e "    docker exec ${CONTAINER_NAME} cat /var/lib/postgresql/18/docker/pg_hba.conf"
}

# Main execution
main() {
    case "${1:-}" in
        --no-build)
            echo -e "${YELLOW}Skipping image build...${NC}"
            ;;
        --clean)
            cleanup
            echo -e "${GREEN}Cleanup complete${NC}"
            exit 0
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --no-build    Skip building the Docker image"
            echo "  --clean       Stop and remove the container"
            echo "  --help, -h    Show this help message"
            echo ""
            echo "Default: Build image and start container with full setup"
            exit 0
            ;;
        "")
            build_image
            ;;
        *)
            echo -e "${RED}Unknown option: $1${NC}"
            echo "Use --help for usage information"
            exit 1
            ;;
    esac

    cleanup
    start_container
    configure_wid
    configure_hba
    test_connection
    show_usage
}

main "$@"
