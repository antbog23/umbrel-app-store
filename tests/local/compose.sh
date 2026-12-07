#!/usr/bin/env bash
# Runs docker compose on a throwaway copy with a fake seed: compose.sh up -d, compose.sh down
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${TEST_DATA_DIR:?set TEST_DATA_DIR to a throwaway directory}"
TEST_SEED="${TEST_SEED:-fake-seed-for-testing-only}"

derive_entropy() {
  printf '%s' "$1" | openssl dgst -sha256 -hmac "${TEST_SEED}" | sed 's/^.* //'
}
. "${root}/antbog-infisical/exports.sh"

export APP_DATA_DIR="${TEST_DATA_DIR}" DEVICE_DOMAIN_NAME=localhost APP_PROXY_PORT=18437
mkdir -p "${APP_DATA_DIR}/data/postgres" "${APP_DATA_DIR}/data/redis"

exec docker compose -p antbog-infisical-test \
  -f "${root}/antbog-infisical/docker-compose.yml" \
  -f "${root}/tests/local/docker-compose.test.yml" "$@"
