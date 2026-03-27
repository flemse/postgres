#!/usr/bin/env bash
# run_wid_tests.sh
#
# Test runner for workload identity token validation.
#
# Downloads oidc-mock-issuer if not present, starts it, issues test JWTs
# via its /token endpoint, then runs the C test binary with those values
# passed as environment variables.
#
# Usage:
#   ./run_wid_tests.sh [/path/to/test_workload_identity_token]
#
# Requirements:
#   curl

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MOCK_PORT=18765
ISSUER_URL="http://localhost:${MOCK_PORT}"
AUDIENCE="test-audience"
SUBREGEX="system:serviceaccount:default:.*"
SERVER_PID=""

# Default to the pre-built binary in the repo root; allow override via $1
TEST_BIN="${1:-"$REPO_ROOT/test_workload_identity_token"}"

# oidc-mock-issuer binary location and download URL
MOCK_ISSUER="$REPO_ROOT/oidc-mock-issuer"
MOCK_ISSUER_DOWNLOAD="https://github.com/flemse/oidc-mock-issuer/releases/download/v0.0.3/oidc-mock-issuer-darwin-arm64"

cleanup() {
    if [[ -n "$SERVER_PID" ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Download oidc-mock-issuer if not present
# ---------------------------------------------------------------------------
if [[ ! -x "$MOCK_ISSUER" ]]; then
    echo "Downloading oidc-mock-issuer ..."
    curl -fsSL "$MOCK_ISSUER_DOWNLOAD" -o "$MOCK_ISSUER"
    chmod +x "$MOCK_ISSUER"
fi

# ---------------------------------------------------------------------------
# Start mock OIDC issuer
# ---------------------------------------------------------------------------
echo "Starting mock OIDC issuer on port $MOCK_PORT ..."
"$MOCK_ISSUER" --port "$MOCK_PORT" --issuer "$ISSUER_URL" &
SERVER_PID=$!

# Wait up to 10 s for the server to become ready
READY=0
for i in $(seq 1 50); do
    if curl -sf "${ISSUER_URL}/.well-known/openid-configuration" \
            -o /dev/null 2>/dev/null; then
        READY=1
        break
    fi
    sleep 0.2
done

if [[ $READY -eq 0 ]]; then
    echo "ERROR: Mock OIDC issuer did not start within 10 s" >&2
    exit 1
fi
echo "Mock OIDC issuer is ready."

# ---------------------------------------------------------------------------
# Issue test tokens via POST /token
# ---------------------------------------------------------------------------
TOKEN_URL="${ISSUER_URL}/token"
VALID_SUB="system:serviceaccount:default:mysa"

# Extract access_token from JSON response: {"access_token":"<jwt>","token_type":"Bearer"}
issue_token() {
    local body="$1"
    curl -sf -X POST "$TOKEN_URL" \
        -H "Content-Type: application/json" \
        -d "$body" \
    | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])"
}

# Past timestamp (now - 3600 s) to produce an already-expired token
PAST_EXP=$(( $(date +%s) - 3600 ))

VALID_TOKEN=$(issue_token \
    "{\"valid\":true,\"claims\":{\"sub\":\"$VALID_SUB\",\"aud\":\"$AUDIENCE\"}}")

EXPIRED_TOKEN=$(issue_token \
    "{\"valid\":true,\"claims\":{\"sub\":\"$VALID_SUB\",\"aud\":\"$AUDIENCE\",\"exp\":$PAST_EXP}}")

BAD_AUD_TOKEN=$(issue_token \
    "{\"valid\":true,\"claims\":{\"sub\":\"$VALID_SUB\",\"aud\":\"wrong-audience\"}}")

BAD_SIG_TOKEN=$(issue_token \
    "{\"valid\":false}")

BAD_SUB_TOKEN=$(issue_token \
    "{\"valid\":true,\"claims\":{\"sub\":\"bad-subject\",\"aud\":\"$AUDIENCE\"}}")

# ---------------------------------------------------------------------------
# Run C test binary
# ---------------------------------------------------------------------------
echo ""
echo "Running: $TEST_BIN"
echo "---------------------------------------------------------------"

WID_ISSUER_URL="$ISSUER_URL"     \
WID_AUDIENCE="$AUDIENCE"         \
WID_SUBREGEX="$SUBREGEX"         \
WID_VALID_JWT="$VALID_TOKEN"     \
WID_EXPIRED_JWT="$EXPIRED_TOKEN" \
WID_BAD_AUD_JWT="$BAD_AUD_TOKEN" \
WID_BAD_SIG_JWT="$BAD_SIG_TOKEN" \
WID_BAD_SUB_JWT="$BAD_SUB_TOKEN" \
    "$TEST_BIN"
