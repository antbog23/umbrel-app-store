# Security test, round 1

Target: a throwaway copy on a Mac (Docker Desktop) with a fake device seed, Infisical
image `v0.167.23`. Tests cover an outside attacker reaching the gateway (as if the
umbrelOS login were bypassed), a compromised neighbour app, and a compromised backend.

These tests run on macOS Docker Desktop. The network isolation (`internal: true`) is a
Linux kernel feature; umbrelOS runs on Linux, where it behaves at least as strictly.
The umbrelOS test install (see README) re-checks the parts that depend on the real host.

## Findings

### 1. Auth rate-limit skipped by uppercase or extra-slash paths — fixed (defense in depth)
- Severity: low. Not exploitable on its own: Infisical's backend routing is
  case-sensitive, so `/API/v3/auth/login1` returns 404 before any login runs. But the
  limiter should not be the weak link.
- Before: `/API/v3/auth/login1` → 0/60 requests limited (lowercase → 37/60).
- Fix: limiter matches case-insensitively, tolerates leading and repeated slashes, and
  now also covers `signup` and `password` routes, not only `auth`.
- After: `/API/...` 58/60, `//api/...` 57/60, `/api/v3/signup/email/signup` 58/60, all
  limited; `/api/status` 0/60 (normal traffic unaffected).

### 2. `/api/v1/admin/config` is readable without authentication — accepted (upstream)
- Severity: info. Returns instance flags such as `allowSignUp`. This is upstream
  Infisical behaviour, not introduced by this package. No secret is exposed. New signups
  are invite-only once an admin exists (`inviteOnlySignup: true`).

## What held up

- Setup token enforced: signup/bootstrap refused without it (`403`,
  `SUPER_ADMIN_INVALID_SETUP_TOKEN`); empty, missing and malformed bodies rejected.
- Network isolation: backend/db/redis are only on the `internal: true` network, which has
  no gateway and no default route. From the backend, external DNS fails (`EAI_AGAIN`),
  direct TCP is `ENETUNREACH`, and Node `fetch` bypassing the proxy is `ENETUNREACH`.
- Egress proxy: private/loopback/link-local/Docker addresses blocked, plain HTTP blocked,
  Squid manager pages blocked (`403`), only HTTPS CONNECT to allowed hosts permitted.
- Neighbour apps run on `umbrel_main_network` and cannot join the `internal` network, so
  they cannot reach the database or squat its service name.
- Backend runs as a non-root user; application code is not writable.
- Security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
  are present. The gateway overwrites client-address headers so a neighbour cannot forge
  them.

## Not tested here (covered elsewhere or out of scope)
- Behaviour of `internal: true` on the real Linux host — re-checked in the umbrelOS test.
- Logged-in Infisical features (webhooks, dynamic secrets) as SSRF vectors — the egress
  proxy is the backstop; to be exercised after admin creation in a later round.
