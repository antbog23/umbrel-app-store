# Security

## Reporting
Found a problem? Open an issue, or for anything sensitive, mark it private / email the
maintainer. Please don't post working exploits against other people's instances.

## Threat model

This package assumes:
- **Other apps on the same Umbrel may be compromised.** Infisical, its database and cache
  run on a Docker network marked `internal: true`, which other apps cannot join. Only a
  minimal nginx gateway and the egress proxy also touch the shared network.
- **Infisical itself may be compromised.** Its only route off the internal network is a
  Squid proxy that allows outbound HTTPS to listed hosts and refuses all private, loopback,
  link-local and Docker addresses, so stolen secrets can't be posted to an arbitrary place
  and internal services can't be scanned through it.
- **Clients may forge address headers.** The gateway overwrites `X-Forwarded-For` and
  related headers, and Infisical trusts forwarded addresses only from the gateway
  (`TRUSTED_PROXY_CIDRS`).
- **The admin account must not be claimable by a neighbour.** Reaching the gateway without
  the umbrelOS login still requires the one-time setup token to create the first admin.

Out of scope:
- The umbrelOS login and Tailscale/front-door layers — those live outside this package.
- Exposing the app to the public internet. Don't; there's no app-level protection for that.
- A compromised Umbrel host or a malicious privileged app (e.g. a Docker manager).

## Hardening in this package
- All images pinned by tag **and** sha256 digest; multi-arch (amd64 + arm64).
- Every service: `cap_drop: ALL`, `no-new-privileges`, read-only root filesystem where the
  image allows, data confined to `${APP_DATA_DIR}/data`.
- Per-install secrets derived with umbrelOS `derive_entropy`, one label per secret; the two
  Infisical keys are emitted as 32-byte base64 as Infisical requires.
- Telemetry and the update checker are off.
- Email egress forced through a TLS-verifying relay; no plaintext SMTP leaves the device.

## Keys and recovery
The encryption key is derived from the device seed and is **not** stored in this repo. If
the device seed is lost, encrypted data is unrecoverable. Back up the key (see README).

## Testing
See [`tests/`](tests/). Findings and repeatable checks are published. This is our own
testing, not an independent third-party audit; independent review is welcome.
