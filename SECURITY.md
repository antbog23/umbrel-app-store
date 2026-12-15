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

## Connecting agents and services

Humans reach Infisical through whatever front door you put on it (a reverse proxy, a
Cloudflare Tunnel + Access, a Tailscale address). Those front doors are built for an
interactive login and get in a machine's way. **Don't route automated clients through a
human identity gate.** Give agents and services a direct, already-encrypted path to the
app's origin (the Umbrel app-proxy port, reached over your private network / Tailscale) and
authenticate each one with an Infisical **Machine Identity**. Keep any public hostname for
your browser only.

There are two gates between a machine and a secret. Treat them separately:

1. **Transport / network** — reach the origin over a private, encrypted path. For an agent
   on your own network or VPN this is the app-proxy port directly; it needs no public
   exposure. An agent *outside* that network has to cross your front door, which for an
   identity-gated tunnel means a scoped machine credential for that gate (e.g. a Cloudflare
   Access **Service Token** limited to `/api/*`) — not a human login and never a Bypass rule.
2. **Infisical auth** — a Machine Identity, below.

### Machine Identity (one per consumer)

In the Infisical UI: **Organization → Access Control → Identities → Create Identity**.

- **One identity per agent/service.** Never share a credential between consumers.
- Attach **Universal Auth** (or a platform-native method — see below).
- Harden the identity:
  - **Trusted IPs** — lock it to the agent's address/CIDR. A leaked secret is useless from
    anywhere else. This is the highest-value control here.
  - **Access Token TTL** short (minutes), plus a **Max TTL** and a **Num Uses Limit**.
  - **Client Secret TTL** with an expiry, and rotate it.
- **Add the identity to the specific project** with a **least-privilege role** — ideally
  read-only, scoped to one environment and one secret path. No org/project admin.
- Generate a **Client Secret**. Store the Client ID and Client Secret in the agent's own
  secret store — never in a committed file or a baked image.

Enable Infisical **audit logs** so every machine fetch is recorded.

### CLI usage

Point the CLI at the origin (self-hosted `--domain` must include `/api`):

```
infisical login --method=universal-auth \
  --client-id="$CLIENT_ID" --client-secret="$CLIENT_SECRET" \
  --domain="http://<origin-host>:<app-proxy-port>/api" --plain --silent
```

Inject secrets at runtime (they never touch disk):

```
infisical run --projectId="$INFISICAL_PROJECT_ID" --env=prod --path=/ \
  --domain="http://<origin-host>:<app-proxy-port>/api" -- your-service
```

Fully unattended (CI pattern, no `login` step): set
`INFISICAL_UNIVERSAL_AUTH_CLIENT_ID`, `INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET`,
`INFISICAL_PROJECT_ID`, and `INFISICAL_API_URL`, then call `infisical run`.

**Gotcha:** with a machine identity the CLI does not read the project from a config file —
pass `--projectId` (or `INFISICAL_PROJECT_ID`) explicitly or it exits with *"Project ID is
required when using machine identity."*

### Prefer native auth where the platform has an identity

If the agent runs somewhere with its own identity, use it instead of a stored client
secret — there is no long-lived secret to leak:

- Kubernetes / AWS / GCP / Azure: `--method=kubernetes|aws-iam|gcp-iam|...`
- GitHub Actions: `--method=oidc-auth` (or the official `infisical/secrets-action`).

Universal Auth with trusted IPs + short TTL is the right choice for a plain VM, a cron job,
or a workflow runner that has no cloud identity.

## Keys and recovery
The encryption key is derived from the device seed and is **not** stored in this repo. If
the device seed is lost, encrypted data is unrecoverable. Back up the key (see README).

## Scanning
CI scans this repo and every pinned image daily. See [`security/`](security/README.md) for
what it catches and what it can't.

## Testing
See [`tests/`](tests/). Findings and repeatable checks are published. This is our own
testing, not an independent third-party audit; independent review is welcome.
