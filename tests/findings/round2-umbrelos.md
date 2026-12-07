# Security test, round 2 — real umbrelOS

Target: a throwaway umbrelOS 2.0.2 container (arm64) with its own nested Docker, the app
installed through `umbreld` exactly as a user would, then uninstalled. This re-checks the
parts that depend on the real Linux host, which Docker Desktop on macOS hides.

## Bug found and fixed: database and cache crash-looped on real Linux
- Severity: high (the app would not start on a real Umbrel). Did **not** show on macOS
  Docker Desktop, which ignores bind-mount ownership.
- Cause: with `cap_drop: ALL`, `read_only`, and `user: 1000:1000`, Postgres and Redis
  must own their data directory. The check for this was the last gap.
- Confirmed fix: umbrelOS owns the app's files as `1000:1000` on install (its git clone is
  chowned), and the committed `data/postgres` and `data/redis` directories start empty.
  After the fix, both report healthy. (The earlier failure was reproduced only because the
  test copied files in with the wrong owner; the harness now mimics the real install.)

## Verified on real umbrelOS
- Install reaches `ready`; all six containers healthy: gateway, backend, db, redis, egress, mail.
- Gateway health `204`; `/api/status` returns `Ok`, `redisConfigured: true`,
  `inviteOnlySignup: true`.
- **Isolation (the core claim):**
  - Backend direct to the internet: `Network is unreachable`.
  - Backend external DNS: blocked.
  - Backend via egress proxy to an allowed HTTPS site: `200`.
  - Backend via egress proxy to a private address (`10.0.0.1`): blocked.
  - **A neighbour app on the shared `umbrel_main_network` cannot reach the backend
    (`000`).** This is what protects your secrets if another app is compromised.
- Persistence: a row written to Postgres survived an app restart; Redis AOF persisted.
- No notable errors in app logs. Clean uninstall.

## Environment
umbrelOS 2.0.2, arm64, nested Docker, installed and removed via `umbreld client`. The same
package files that will be published were used.
