import json
import os
import re
import sys

import requests

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
HEADERS = {"Accept": "application/vnd.github+json"}
if GITHUB_TOKEN:
    HEADERS["Authorization"] = f"Bearer {GITHUB_TOKEN}"

COMMIT_RE = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})")
SUPPORTED_ECOSYSTEMS = {"composer", "npm"}  # PHP, Node.js


def fetch_advisories(ghsa_ids):
    out = []
    for gid in ghsa_ids:
        r = requests.get(f"https://api.github.com/advisories/{gid}", headers=HEADERS, timeout=30)
        r.raise_for_status()
        out.append(r.json())
    return out


def find_commit_urls(advisory):
    urls = []
    for ref in advisory.get("references", []) or []:
        url = ref if isinstance(ref, str) else ref.get("url", "")
        m = COMMIT_RE.match(url)
        if m:
            urls.append({"owner": m.group(1), "repo": m.group(2), "sha": m.group(3)})
    return urls


def fetch_diff(owner, repo, sha, max_bytes=60_000):
    url = f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
    h = dict(HEADERS)
    h["Accept"] = "application/vnd.github.v3.diff"
    r = requests.get(url, headers=h, timeout=30)
    r.raise_for_status()
    return r.text[:max_bytes]


def enrich(advisory):
    ecosystems = {
        ((v.get("package") or {}).get("ecosystem") or "").lower()
        for v in advisory.get("vulnerabilities", []) or []
    }
    if not ecosystems & SUPPORTED_ECOSYSTEMS:
        return None

    commits = find_commit_urls(advisory)
    if not commits:
        return None

    c = commits[0]
    diff = fetch_diff(c["owner"], c["repo"], c["sha"])
    files_changed = len(re.findall(r"^diff --git ", diff, flags=re.MULTILINE))

    return {
        "ghsa_id": advisory.get("ghsa_id"),
        "cve_id": advisory.get("cve_id"),
        "summary": advisory.get("summary"),
        "severity": advisory.get("severity"),
        "cvss": (advisory.get("cvss") or {}).get("score"),
        "cwes": [x["cwe_id"] for x in advisory.get("cwes", []) or []],
        "ecosystems": sorted(ecosystems),
        "commit": c,
        "files_changed": files_changed,
        "diff": diff,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python enrich_cve.py GHSA-xxxx-xxxx-xxxx [...]")
        sys.exit(1)

    os.makedirs("data/enriched", exist_ok=True)
    for adv in fetch_advisories(sys.argv[1:]):
        result = enrich(adv)
        if result is None:
            print(f"[skip] {adv.get('ghsa_id')}: không phải PHP/Node.js hoặc không có commit vá")
            continue
        path = f"data/enriched/{result['ghsa_id']}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"[ok] {path} ({result['files_changed']} tệp đổi, CWE {result['cwes']})")
