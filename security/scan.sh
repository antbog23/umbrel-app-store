#!/usr/bin/env bash
# security/scan.sh [repo|history|images|all]   Reports land in security/.cache/reports/.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(dirname "$here")"
cache="${here}/.cache"
reports="${cache}/reports"
mode="${1:-all}"
cd "$root"
mkdir -p "$reports" "${cache}/db" "${cache}/feeds"

trivy="${TRIVY:-$("${here}/install-trivy.sh")}"
# Settings from the environment (TRIVY_SEVERITY, TRIVY_IGNOREFILE, ...) must not weaken a scan.
for name in $(env | cut -d= -f1 | grep '^TRIVY_' || true); do unset "$name"; done
# Every image here is public. Without this, Trivy asks Docker's credential helper (the
# Keychain on a Mac) for your saved registry logins.
export DOCKER_CONFIG="${cache}/no-docker-config"
mkdir -p "$DOCKER_CONFIG"
common=(--config "${here}/trivy.yaml" --cache-dir "${cache}/db" --ignorefile "${here}/trivyignore.yaml"
        --show-suppressed --format json --quiet --disable-telemetry --skip-version-check)

hygiene() {
  local bad=0 stray
  # Trivy loads these automatically, so one added anywhere could silence findings.
  stray="$(git ls-files | grep -E '(^|/)(\.trivyignore(\.ya?ml)?|trivy\.ya?ml|trivy-secret\.ya?ml)$' | grep -v '^security/' || true)"
  [ -z "$stray" ] || { echo "FAIL: scanner settings outside security/: $stray"; bad=1; }
  if git grep -nE '(trivy|tfsec):ignore:' -- . ':!security/scan.sh'; then
    echo "FAIL: inline ignore comment. Use security/trivyignore.yaml, which expires."; bad=1
  fi
  ruby -ryaml -rdate -e '
    bad = YAML.safe_load_file(ARGV[0], permitted_classes: [Date]).values.flatten(1).compact
    bad = bad.reject { |e| e["statement"].to_s.strip != "" && e["expired_at"].is_a?(Date) && e["expired_at"] <= Date.today + 180 }
    bad.each { |e| puts "FAIL: waiver #{e["id"]} needs a statement and an expired_at within 180 days" }
    exit(bad.empty? ? 0 : 1)
  ' "${here}/trivyignore.yaml" || bad=1
  return $bad
}

scan_repo() {
  "$trivy" fs "${common[@]}" --scanners vuln,secret,misconfig \
    --misconfig-scanners dockerfile,kubernetes,terraform,yaml \
    --config-check "${here}/checks" --check-namespaces user \
    --secret-config "${here}/secret-repo.yaml" \
    --skip-dirs security/.cache --skip-dirs .claude \
    --output "${reports}/repo.json" .
}

# A secret deleted in a later commit is still public. Trivy only sees the checkout,
# so write out every file version git has ever held and scan those.
scan_history() {
  local blobs
  blobs="$(mktemp -d)"
  git rev-list --objects --all |
    git cat-file --batch-check='%(objecttype) %(objectname) %(rest)' |
    awk '$1 == "blob" && NF >= 3' |
    while read -r _ sha path; do
      mkdir -p "${blobs:?}/${sha}"
      git cat-file blob "$sha" > "${blobs:?}/${sha}/$(basename "$path")"
    done
  "$trivy" fs "${common[@]}" --scanners secret --secret-config "${here}/secret-repo.yaml" \
    --output "${reports}/history.json" "$blobs"
  rm -rf "${blobs:?}"
}

# Trivy does not read image references out of compose files, so hand it each one.
scan_images() {
  local image platform slug
  ruby -ryaml -e 'Dir["*/docker-compose.yml"].flat_map { |f| YAML.load_file(f)["services"].values.filter_map { |s| s["image"] } }.uniq.each { |i| puts i }' \
    > "${reports}/images.txt"
  [ -s "${reports}/images.txt" ] || { echo "FAIL: no images found"; return 1; }
  while read -r image; do
    # Both, because Umbrel runs on x86 mini PCs and on Raspberry Pi, with different contents.
    for platform in ${PLATFORMS:-linux/amd64 linux/arm64}; do
      slug="$(printf '%s' "${image%%@*}-${platform#linux/}" | tr '/:' '__')"
      echo "scanning ${image%%@*} (${platform})"
      "$trivy" image "${common[@]}" --image-src remote --platform "$platform" \
        --scanners vuln,secret --image-config-scanners misconfig,secret --secret-config "" \
        --list-all-pkgs --output "${reports}/image-${slug}.json" "$image" < /dev/null
    done
  done < "${reports}/images.txt"
}

fetch_feed() { # url, file
  # Refetch when older than a day.
  [ -n "$(find "$2" -mtime -1 2>/dev/null)" ] && return 0
  curl -fsSL --proto '=https' -o "$2.part" "$1" && mv "$2.part" "$2"
}

status=0
hygiene || status=1
# Old reports must not be judged as if they were this run's.
rm -f "${reports:?}"/summary.md "${reports:?}"/repo.json "${reports:?}"/history.json "${reports:?}"/image-*.json
case "$mode" in repo|all) scan_repo ;; esac
case "$mode" in history|all) scan_history ;; esac
case "$mode" in
  images|all)
    fetch_feed https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json "${cache}/feeds/kev.json"
    fetch_feed https://epss.empiricalsecurity.com/epss_scores-current.csv.gz "${cache}/feeds/epss.csv.gz"
    fetch_feed https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip "${cache}/feeds/osv-npm.zip"
    scan_images
    ;;
esac
python3 -I "${here}/report.py" "$cache" || status=1
exit $status
