# Antbog Umbrel App Store

A community app store for [umbrelOS](https://umbrel.com) with one app: a hardened build of
[Infisical](https://infisical.com), a secrets manager.

Not affiliated with or endorsed by Umbrel or Infisical. Uses their official container images.

## Add this store to your Umbrel

1. In umbrelOS, open the **App Store**.
2. Open the **⋯** menu (top right) → **Community App Stores**.
3. Paste this repository's URL and click **Add**, then **Open**.
4. Install **Infisical**.

Community stores are not reviewed by Umbrel. Only add stores from people you trust, and
read the files here first.

## Infisical on Umbrel

### First-time setup
Setup asks for a **setup token**. Use the **first 32 characters** of the password umbrelOS
shows for the app (app page → the password field). Then create your admin account.

### Back up your encryption key — do this first
Your secrets are encrypted with a key derived from your Umbrel's device seed. **If your
Umbrel is reset or the app data is lost, a backup cannot be decrypted without this key.**
Save it somewhere safe (a password manager) right after installing. Over SSH:

```bash
sudo cat /home/umbrel/umbrel/app-data/antbog-infisical/exports.sh
```

That file only derives the key; to see the actual value umbrelOS computed:

```bash
sudo /home/umbrel/umbrel/scripts/app compose antbog-infisical exec backend printenv ENCRYPTION_KEY
```

Store that value. You also need the Postgres data to restore; umbrelOS backups include it.

### What this build changes
- Infisical, its database and cache run on a **private network** your other apps can't reach.
- Infisical reaches the internet **only through a filtered proxy** that allows HTTPS to sites
  you list and never to your home network.
- Every secret is **generated on your own device**; none are shipped in this repo.
- Containers drop all Linux capabilities, can't gain new privileges, and mostly run
  read-only.

### Settings (umbrelOS 2.0, app → Settings)
- **EGRESS_ALLOWED_DOMAINS** — sites Infisical may reach over HTTPS, comma-separated. Empty
  means any public HTTPS site (your home network stays blocked).
- **Email** is off by default. To turn it on, set `SMTP_HOST` to the mail relay option and
  fill in `MAIL_HOST` (an SMTP server on port 465), `SMTP_USERNAME`, `SMTP_PASSWORD` and
  `SMTP_FROM_ADDRESS`. Mail leaves your device only over verified TLS.

### Don't expose it to the internet
Reach it over Tailscale or another private path. Don't forward the app's port to the internet;
there is no public-facing hardening in the app itself.

## Security testing
This package is attack-tested before each release. See [`tests/`](tests/) for the findings
and the repeatable tests. The results are not an independent audit — they're our own testing,
published so you can rerun and extend them. Issues: please open one here.

## Updates
Image versions are pinned by digest. A scheduled job checks for new upstream versions and
opens a pull request; updates are reviewed and tested before release.
