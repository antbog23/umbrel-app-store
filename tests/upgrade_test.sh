#!/usr/bin/env bash
# Boots the package as it is at an older commit, then upgrades it in place to this one,
# the way an Umbrel update does: same data, new images.
#   tests/upgrade_test.sh <older-commit>
# Meant for a throwaway Linux CI runner: it uses sudo to hand the data to uid 1000.
set -euo pipefail

old_ref="${1:?usage: upgrade_test.sh <older-commit>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
export TEST_DATA_DIR="${work}/data-dir"
mkdir -p "${work}/old" "${TEST_DATA_DIR}/data/postgres" "${TEST_DATA_DIR}/data/redis"
sudo chown -R 1000:1000 "${TEST_DATA_DIR}/data"
git -C "$root" archive "$old_ref" antbog-infisical tests/local | tar -x -C "${work}/old"

# A host name turns the mail relay on, so its nginx config is loaded and not just skipped.
printf 'services:\n  mail:\n    environment:\n      MAIL_HOST: smtp.example.com\n' > "${work}/mail.yml"

new() { bash "${root}/tests/local/compose.sh" -f "${work}/mail.yml" "$@"; }
trap 'new logs --tail 40 || true; new down || true' EXIT

sql() { docker exec antbog-infisical_db_1 psql -U infisical -d infisical -v ON_ERROR_STOP=1 -tAc "$1"; }
wait_for_app() {
  curl -fsS -o /dev/null --retry 60 --retry-delay 5 --retry-all-errors --max-time 10 \
    http://127.0.0.1:18437/api/status
}

echo "=== old version (${old_ref})"
bash "${work}/old/tests/local/compose.sh" -f "${work}/mail.yml" up -d
wait_for_app
sql "create table upgrade_marker(id int); insert into upgrade_marker values (7);"
before="$(sql 'select count(*) from infisical_migrations;')"

echo "=== upgrade"
new up -d
wait_for_app
after="$(sql 'select count(*) from infisical_migrations;')"
[ "$(sql 'select id from upgrade_marker;')" = 7 ] || { echo "FAIL: data did not survive"; exit 1; }
[ "$after" -ge "$before" ] || { echo "FAIL: migrations went from ${before} to ${after}"; exit 1; }

# Give a crash loop time to show.
sleep 30
for name in gateway backend db redis egress mail; do
  state="$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "antbog-infisical_${name}_1")"
  [ "$state" = "running 0" ] || { echo "FAIL: ${name} is ${state}"; exit 1; }
done
wait_for_app
echo "PASS: upgrade (migrations ${before} -> ${after})"
