# Security scanning

```bash
bash security/selftest.sh   # do the rules still fire?
bash security/scan.sh       # everything; or: repo | history | images
```

The first image run downloads about 225 MB of threat data into `security/.cache/`.
CI runs the same commands on every push, pull request, and once a day.
The full report is `security/.cache/reports/summary.md`.

## What a default `trivy fs .` misses, and what covers it

| Gap | Cover |
|---|---|
| Docker Compose files are not checked at all | `checks/compose.rego` |
| GitHub Actions are not checked for unpinned or risky steps | `checks/workflows.rego` |
| Images named in a compose file are never scanned | each one, by digest, on amd64 and arm64 |
| Secrets in test files, Markdown, and anything containing "example" are skipped | `secret-repo.yaml` |
| No rules for Infisical, Cloudflare Access or Tunnel, or Tailscale credentials | `secret-repo.yaml` |
| A secret deleted in a later commit is invisible | `scan.sh history` |
| Severity says nothing about real attacks: a "low" flaw can be in active use | CISA's exploited list and EPSS, in `report.py` |
| Malicious packages are not the same thing as vulnerable ones | OSV `MAL-` advisories matched against npm packages in the images |
| Secrets and risky settings in an image's own config are off by default | `--image-config-scanners` |
| A rule that fails to load, or a stale database, looks like a clean result | `selftest.sh` |
| A stray ignore file silently hides findings | `scan.sh` rejects them; waivers expire |

## What fails a run

- A secret, or a HIGH/CRITICAL problem, in this repo or its history.
- In an image: a flaw on the exploited list, a known-malicious npm package, or an
  end-of-life operating system.

Everything else in the images is listed but does not fail the run. They are upstream
images, so most findings can only be fixed by upstream, and a check that is always red
gets ignored.

## Accepting a finding

Add it to `trivyignore.yaml` with a `statement` and an `expired_at` no more than 180
days out. Without both the run fails.

## Updating Trivy

In March 2026 attackers published a malicious Trivy release and moved the tags of its
GitHub Actions ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
So this repo does not use those actions, and updating is deliberate:

1. Wait a few days after a release, and read the advisories.
2. Verify the signature on the release's checksum file:

   ```bash
   cosign verify-blob trivy_VERSION_checksums.txt --bundle trivy_VERSION_checksums.txt.sigstore.json \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --certificate-identity-regexp '^https://github\.com/aquasecurity/trivy/\.github/workflows/.+@refs/tags/vVERSION$'
   ```

3. Copy the version and the three hashes into `trivy.lock`.

## Limits

- This reads files and images. It does not watch the running app, so it will not see an
  attack in progress.
- The malware match covers npm only, and only packages already reported as malicious.
- The history scan covers commits git can reach, not force-pushed ones GitHub may still hold.
- A pull request can edit these scripts. Review changes under `security/` and
  `.github/` by hand.
