#!/usr/bin/env bash
# Checks the derived secrets using a fake seed. Needs no Docker.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

derive_entropy() {
  printf '%s' "$1" | openssl dgst -sha256 -hmac "${SEED}" | sed 's/^.* //'
}

values() {
  (
    SEED="$1"
    . "${root}/antbog-infisical/exports.sh"
    printf '%s\n' \
      "${APP_ANTBOG_INFISICAL_ENCRYPTION_KEY}" \
      "${APP_ANTBOG_INFISICAL_AUTH_SECRET}" \
      "${APP_ANTBOG_INFISICAL_POSTGRES_PASSWORD}" \
      "${APP_ANTBOG_INFISICAL_REDIS_PASSWORD}" \
      "${APP_ANTBOG_INFISICAL_SETUP_TOKEN}"
  )
}

fail() { echo "FAIL: $1" >&2; exit 1; }

# Many seeds, so keys containing zero bytes are covered.
for n in $(seq 1 60); do
  out="$(values "seed-${n}")"
  [ "$(sort -u <<<"${out}" | wc -l | tr -d ' ')" = 5 ] || fail "secrets are not all different (seed ${n})"
  for line in 1 2; do
    bytes="$(sed -n "${line}p" <<<"${out}" | openssl base64 -d -A | wc -c | tr -d ' ')"
    [ "${bytes}" = 32 ] || fail "key ${line} is ${bytes} bytes, not 32 (seed ${n})"
  done
  token="$(sed -n 5p <<<"${out}")"
  [ "${#token}" = 32 ] || fail "setup token is not 32 characters"
done

[ "$(values a)" = "$(values a)" ] || fail "secrets change between runs"
[ "$(values a)" != "$(values b)" ] || fail "two devices get the same secrets"

SEED=a
shown="$(derive_entropy "app-antbog-infisical-seed-APP_PASSWORD")"
[ "$(values a | sed -n 5p)" = "${shown:0:32}" ] || fail "setup token does not match the password Umbrel shows"

echo "PASS: exports"
