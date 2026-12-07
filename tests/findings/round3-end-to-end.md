# Security test, round 3 — end-to-end use, settings, and failure recovery

Two things this round proved that earlier rounds assumed: that you can actually set the
instance up and use it, and that the headline security setting works. It also found and
fixed a real reliability bug.

## End-to-end first run (local copy, real browser)
- The signup page has a **Setup token** field. The token (first 32 characters of the
  password umbrelOS shows) was accepted — the documented instruction is correct.
- Created the Super Admin account and an organization through the UI.
- New-user signup defaults to **invite-only** (matches the security design).
- Via the signed-in API: created a project, stored a secret, read it back.
- **Restarted the whole app; the secret still decrypted correctly.** This proves the
  per-device encryption key is stable across restarts — the thing a secrets manager must
  get right.

## Egress allowlist setting (real umbrelOS)
- Set `EGRESS_ALLOWED_DOMAINS` through umbrelOS app settings (`apps.setSettings`). umbrelOS
  wrote it to its override compose file and it reached the proxy.
- With the list set to one host: that host was reachable (`200`), a non-listed host
  (`example.com`) was blocked, and private addresses stayed blocked.
- Empty list (default): any public HTTPS host allowed, private still blocked.

## Bug found and fixed: stuck migration lock crash-looped the backend
- Severity: high (reliability). If the backend is interrupted while running database
  migrations — an unclean shutdown, a power cut, or a restart during a settings change —
  Infisical's `infisical_migrations_lock` stays set and the backend crash-loops on every
  later start. A plain restart does **not** clear it, and umbrelOS users can't SSH in to
  run the manual unlock Infisical suggests. Reproduced reliably by setting the lock and
  restarting.
- Fix: a one-shot `migrate-unlock` service releases a stale lock before the backend starts.
  Safe because umbrelOS runs a single instance, so no migration is ever legitimately in
  progress at startup. It's a no-op on a fresh or healthy database.
- Verified: with the lock deliberately set, an app restart now recovers automatically
  (`/api/status` 200, lock cleared), where before it crash-looped indefinitely.

## Still not covered
- **amd64:** runtime-tested on arm64 only. The test machine has no amd64 emulation
  (`exec format error`), so amd64 could not be run here — this is a limitation of the test
  machine, not of the images. All images are official multi-arch with amd64 and arm64
  present in the manifest (confirmed by digest). Anyone on an amd64 Umbrel (an x86 mini-PC)
  should confirm a first install; arm64 devices (Raspberry Pi, Umbrel Home) are fully
  covered.
- **Email send path:** the TLS relay refuses to start without a valid `MAIL_HOST` (verified)
  and its config verifies the server certificate, but an actual message send through a real
  provider was not exercised.
