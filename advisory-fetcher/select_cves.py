import json
import os
import sys
import time
from collections import Counter

import requests

from enrich_cve import HEADERS, enrich

# Hạn mức tối đa cho mỗi (hệ sinh thái, CWE): ưu tiên lỗi lộ dữ liệu trực tiếp qua HTTP
QUOTA = {"89": 2, "22": 2, "78": 1, "601": 1, "79": 1}
ECOSYSTEMS = ["composer", "npm"]
MAX_FILES = 3
MAX_DIFF_CHARS = 30_000


def list_advisories(ecosystem, cwe, per_page=30):
    r = requests.get(
        "https://api.github.com/advisories",
        headers=HEADERS,
        params={
            "type": "reviewed",
            "ecosystem": ecosystem,
            "cwes": cwe,
            "per_page": per_page,
            "sort": "published",
            "direction": "desc",
        },
        timeout=30,
    )
    r.raise_for_status()
    return r.json()


def main(target=10):
    os.makedirs("data/enriched", exist_ok=True)
    selected, seen = [], set()
    counts = Counter()

    # Vòng ngoài là CWE, vòng trong là hệ sinh thái: composer và npm xen kẽ nhau
    for cwe, quota in QUOTA.items():
        for eco in ECOSYSTEMS:
            if len(selected) >= target:
                break
            try:
                advisories = list_advisories(eco, cwe)
            except requests.RequestException as e:
                print(f"[lỗi] {eco}/CWE-{cwe}: {e}")
                continue

            for adv in advisories:
                if counts[(eco, cwe)] >= quota or len(selected) >= target:
                    break
                gid = adv.get("ghsa_id")
                if gid in seen:
                    continue
                seen.add(gid)
                try:
                    result = enrich(adv)
                except requests.RequestException:
                    continue
                time.sleep(0.5)  # tránh chạm giới hạn tốc độ của API
                if result is None:
                    continue
                if result["files_changed"] > MAX_FILES or len(result["diff"]) > MAX_DIFF_CHARS:
                    print(f"[bỏ] {gid}: diff lớn ({result['files_changed']} tệp)")
                    continue

                with open(f"data/enriched/{gid}.json", "w", encoding="utf-8") as f:
                    json.dump(result, f, ensure_ascii=False, indent=2)
                counts[(eco, cwe)] += 1
                selected.append({
                    "ghsa_id": gid, "cve_id": result["cve_id"], "ecosystem": eco,
                    "cwes": result["cwes"], "cvss": result["cvss"],
                    "files_changed": result["files_changed"], "summary": result["summary"],
                })
                print(f"[chọn] {gid} {eco} CWE-{cwe} ({result['files_changed']} tệp)")

    with open("data/selected.json", "w", encoding="utf-8") as f:
        json.dump(selected, f, ensure_ascii=False, indent=2)
    print(f"\nĐã chọn {len(selected)} CVE. Danh sách: data/selected.json")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10)
