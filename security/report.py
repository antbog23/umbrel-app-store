"""Turns Trivy's JSON into a pass or fail, adding what Trivy does not check.

Fails on: a secret or a HIGH/CRITICAL misconfiguration in this repo or its history;
in an image, a flaw known to be exploited, a known-malicious npm package, or an
end-of-life OS. Everything else is listed for a person to judge.
"""
import csv, gzip, json, pathlib, sys, urllib.request, zipfile

EPSS_WATCH = 0.10  # 10% estimated chance of exploitation in the next 30 days
cache = pathlib.Path(sys.argv[1])
reports = cache / "reports"
failures, notes = [], []


def results(path):
    return json.loads(path.read_text()).get("Results") or []


def waived(label, result):
    """Accepted findings leave Trivy's normal list, so list them here, where people look."""
    for m in result.get("ExperimentalModifiedFindings") or []:
        f = m.get("Finding") or {}
        what = f.get("VulnerabilityID") or f.get("RuleID") or f.get("ID") or m.get("Type")
        notes.append(f"{label}: WAIVED {what} ({f.get('PkgName', result.get('Target'))}): {m.get('Statement') or 'no statement'}")


def check_repo(path, label):
    for r in results(path):
        waived(label, r)
        for s in r.get("Secrets") or []:
            failures.append(f"{label}: secret `{s['RuleID']}` in {r['Target']}:{s['StartLine']}")
        for m in r.get("Misconfigurations") or []:
            if m["Status"] != "FAIL":
                continue
            line = f"{label}: {r['Target']}: {m['Message']}"
            # Custom rules carry their own severity in the message.
            if m["Message"].startswith("[ANT-"):
                high = "HIGH]" in m["Message"] or "CRITICAL]" in m["Message"]
            else:
                high = m["Severity"] in ("HIGH", "CRITICAL")
            (failures if high else notes).append(line)
        for v in r.get("Vulnerabilities") or []:
            line = f"{label}: {v['VulnerabilityID']} {v['PkgName']} {v.get('InstalledVersion')} ({v['Severity']})"
            (failures if v["Severity"] in ("HIGH", "CRITICAL") and v.get("FixedVersion") else notes).append(line)


def load_feeds():
    """A feed that arrives empty would pass everything, so each must look whole."""
    kev = {v["cveID"] for v in json.loads((cache / "feeds/kev.json").read_text())["vulnerabilities"]}
    with gzip.open(cache / "feeds/epss.csv.gz", "rt") as f:
        rows = csv.DictReader(line for line in f if not line.startswith("#"))
        epss = {row["cve"]: float(row["epss"]) for row in rows}
    malware = {}
    with zipfile.ZipFile(cache / "feeds/osv-npm.zip") as z:
        for name in z.namelist():
            if not name.startswith("MAL-"):
                continue
            entry = json.loads(z.read(name))
            if entry.get("withdrawn"):
                continue
            for a in entry.get("affected") or []:
                versions = set(a.get("versions") or [])
                events = [e for rng in a.get("ranges") or [] for e in rng.get("events") or []]
                every = {"introduced": "0"} in events and not any("fixed" in e or "last_affected" in e for e in events)
                malware.setdefault(a["package"]["name"], []).append((entry["id"], versions, every))
    floor_file = cache / "feeds/floor.json"  # only the self-test writes this
    floor = json.loads(floor_file.read_text()) if floor_file.exists() else {"kev": 1000, "epss": 100000, "malware": 1000}
    for key, value in (("kev", kev), ("epss", epss), ("malware", malware)):
        if len(value) < floor[key]:
            sys.exit(f"FAIL: the {key} feed has only {len(value)} entries; treating it as broken")
    return kev, epss, malware


def check_images(paths):
    kev, epss, malware = load_feeds()
    table = ["| image | critical | high | of those, fixable | exploited | likely soon |", "|---|--:|--:|--:|--:|--:|"]
    for path in paths:
        report = json.loads(path.read_text())
        name = report["ArtifactName"].split("@")[0] + " " + path.stem.rsplit("-", 1)[-1]
        os_info = report.get("Metadata", {}).get("OS") or {}
        if os_info.get("EOSL"):
            failures.append(f"{name}: {os_info['Family']} {os_info['Name']} is end of life")
        counts = {"CRITICAL": 0, "HIGH": 0}
        fixable, exploited, likely, npm = 0, set(), set(), 0
        for r in report.get("Results") or []:
            waived(name, r)
            for v in r.get("Vulnerabilities") or []:
                cve, sev = v["VulnerabilityID"], v["Severity"]
                if sev in counts:
                    counts[sev] += 1
                    fixable += bool(v.get("FixedVersion"))
                fix = v.get("FixedVersion") or "none yet"
                if cve in kev:
                    exploited.add(cve)
                    failures.append(f"{name}: {cve} is being exploited ({v['PkgName']} {v.get('InstalledVersion')}, fix: {fix})")
                elif epss.get(cve, 0) >= EPSS_WATCH:
                    likely.add(cve)
                    notes.append(f"{name}: {cve} EPSS {epss[cve]:.0%}, rated {sev} ({v['PkgName']}, fix: {fix})")
            if r.get("Type") == "node-pkg":
                for p in r.get("Packages") or []:
                    npm += 1
                    for mal_id, versions, every in malware.get(p["Name"], []):
                        if every or p.get("Version") in versions:
                            failures.append(f"{name}: MALICIOUS package {p['Name']}@{p.get('Version')} ({mal_id})")
            for s in r.get("Secrets") or []:
                notes.append(f"{name}: possible secret baked into the image: `{s['RuleID']}` in {r['Target']}")
            for m in r.get("Misconfigurations") or []:
                if m["Status"] == "FAIL" and m["Severity"] in ("HIGH", "CRITICAL"):
                    notes.append(f"{name}: image config: {m['Title']}")
        if "infisical/infisical" in name and not npm:
            failures.append(f"{name}: no npm packages were listed, so the malware match did not run")
        table.append(f"| {name} | {counts['CRITICAL']} | {counts['HIGH']} | {fixable} | {len(exploited)} | {len(likely)} |")
    return table


def moved_tags():
    """A tag that no longer matches its pinned digest means upstream rebuilt it, or worse."""
    out = []
    listed = reports / "images.txt"
    for ref in listed.read_text().split() if listed.exists() else []:
        tagged, _, pinned = ref.partition("@")
        repo, _, tag = tagged.rpartition(":")
        repo = repo if "/" in repo else f"library/{repo}"
        try:
            auth = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
            token = json.load(urllib.request.urlopen(auth, timeout=30))["token"]
            req = urllib.request.Request(f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}", method="HEAD", headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"})
            now = urllib.request.urlopen(req, timeout=30).headers["Docker-Content-Digest"]
        except Exception as error:  # informational: a registry hiccup must not fail the run
            out.append(f"{tagged}: could not check the tag ({error})")
            continue
        if now != pinned:
            out.append(f"{tagged}: tag now points to {now}, this repo pins {pinned}")
    return out


if (reports / "repo.json").exists():
    check_repo(reports / "repo.json", "repo")
if (reports / "history.json").exists():
    check_repo(reports / "history.json", "history")
table, images = [], sorted(reports.glob("image-*.json"))
if images:
    table = check_images(images)
    notes += moved_tags()

failures, notes = sorted(set(failures)), sorted(set(notes))
out = ["# Security scan", "", f"**{len(failures)} to fix, {len(notes)} to review**", ""]
if table:
    out += table + [""]
for title, items in (("To fix", failures), ("To review", notes)):
    if items:
        out += [f"## {title}", ""] + [f"- {i}" for i in items] + [""]
text = "\n".join(out)
(reports / "summary.md").write_text(text)
print(text if len(text) < 6000 else text[:6000] + f"\n... full list in {reports / 'summary.md'}")
sys.exit(1 if failures else 0)
