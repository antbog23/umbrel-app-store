#!/usr/bin/env bash
# Boots a throwaway umbrelOS container, installs this package through umbreld,
# and verifies it opens, isolates its network, persists data, and survives restart.
# Needs: the Docker env sourced first (DOCKER_HOST etc.), umbrelOS image pulled.
set -euo pipefail

IMAGE="${UMBRELOS_IMAGE:-ghcr.io/getumbrel/umbrelos:2.0.2}"
NAME="${UMBRELOS_NAME:-antbog-umbrelos-test}"
VOL="${UMBRELOS_VOL:-antbog-umbrelos-test-data}"
APP=antbog-infisical
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

step() { printf '\n=== %s ===\n' "$1"; }
inumbrel() { docker exec "$NAME" bash -lc "$1"; }
client() { inumbrel "umbreld client $* 2>&1"; }

step "clean any previous run"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker volume rm "$VOL" >/dev/null 2>&1 || true

step "boot umbrelOS"
docker run -d --name "$NAME" --privileged --stop-timeout 30 \
  --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$VOL:/data" "$IMAGE" /sbin/init >/dev/null

step "wait for umbreld"
for i in $(seq 1 90); do
  if inumbrel 'umbreld client system.status.query' >/dev/null 2>&1; then break; fi
  sleep 2
done
inumbrel 'umbreld client system.status.query' || { echo "umbreld never came up"; docker logs --tail 40 "$NAME"; exit 1; }

step "create the first user (needed before installs)"
inumbrel 'umbreld client user.exists.query | grep -q true || umbreld client user.register.mutate --name tester --password "TestUmbrel!2345" >/dev/null'
inumbrel 'umbreld client user.exists.query'

step "find the app-store source dir and drop the package in"
STORE="$(inumbrel 'ls -d /home/umbrel/umbrel/app-stores/getumbrel-umbrel-apps-github-* 2>/dev/null | head -1' | tr -d "\r")"
[ -n "$STORE" ] || { echo "no app-store dir yet"; exit 1; }
echo "store: $STORE"
docker exec "$NAME" rm -rf "$STORE/$APP"
# COPYFILE_DISABLE stops macOS AppleDouble (._*) files; chown mimics umbrelOS's
# real git-clone install, which owns the store as 1000:1000.
COPYFILE_DISABLE=1 tar --no-xattrs -C "$root" -cf - "$APP" | docker exec -i "$NAME" tar -C "$STORE" -xf -
inumbrel "find '$STORE/$APP' -name .gitkeep -delete; find '$STORE/$APP' -name '._*' -delete; chown -R 1000:1000 '$STORE/$APP'"

step "register + install"
client appStore.registry.query >/dev/null || true
client apps.install.mutate --appId "$APP"
for i in $(seq 1 100); do
  st="$(client apps.state.query --appId "$APP" | tr -d '\r')"
  echo "state: $st"
  echo "$st" | grep -q ready && break
  sleep 3
done
BE="${APP}_backend_1"

step "app opens through the gateway"
inumbrel "curl -s -m 8 -o /dev/null -w 'gateway health %{http_code}\n' http://\$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ${APP}_gateway_1):8080/gateway-health"
inumbrel "curl -s -m 8 http://\$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ${APP}_gateway_1):8080/api/status | head -c 200; echo"

step "network isolation on real Linux"
inumbrel "docker exec $BE sh -c 'env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy curl -sv -m 6 -o /dev/null https://1.1.1.1 2>&1 | grep -iE \"unreachable|refused|no route|connected\" | head -1 | sed \"s/^/direct-egress: /\"'"
inumbrel "docker exec $BE sh -c 'getent hosts example.com >/dev/null 2>&1 && echo \"dns: RESOLVED (bad)\" || echo \"dns: blocked\"'"
inumbrel "docker exec $BE sh -c 'curl -s -m6 -o /dev/null -w \"via-proxy-https %{http_code}\n\" -x http://${APP}_egress_1:3128 https://example.com'"
inumbrel "docker exec $BE sh -c 'curl -s -m6 -o /dev/null -w \"via-proxy-private %{http_code} (000=blocked)\n\" -x http://${APP}_egress_1:3128 https://10.0.0.1'"

step "neighbour app on the shared network cannot reach the internal network"
inumbrel "docker run --rm --network umbrel_main_network nginxinc/nginx-unprivileged:1.31.7-alpine-slim@sha256:a8cb0f33d51fa107c96fd2bd3a71aaf564ec131e9d2bdf8700944f0ed8b170d7 sh -c 'curl -s -m5 -o /dev/null -w \"neighbour->backend %{http_code} (000=blocked)\n\" http://${APP}_backend_1:8080/api/status' 2>&1 | tail -1"

step "persistence across restart"
inumbrel "docker exec ${APP}_db_1 psql -U infisical -d infisical -tAc \"create table if not exists _p(id int); insert into _p values(7);\" >/dev/null 2>&1"
client apps.restart.mutate --appId "$APP" >/dev/null
for i in $(seq 1 40); do client apps.state.query --appId "$APP" | grep -q ready && break; sleep 3; done
inumbrel "docker exec ${APP}_db_1 psql -U infisical -d infisical -tAc 'select id from _p;' 2>&1 | tr -d '\r' | sed 's/^/marker after restart: /'"
inumbrel "docker exec ${APP}_db_1 psql -U infisical -d infisical -tAc 'drop table _p;' >/dev/null 2>&1 || true"

step "logs (any errors?)"
client apps.logs.query --appId "$APP" | tail -15

echo "DONE"
