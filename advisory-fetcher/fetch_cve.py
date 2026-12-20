import json
import os
import requests

GITHUB_API = "https://api.github.com/advisories"
# Tùy chọn: xuất biến môi trường GITHUB_TOKEN để tăng rate limit từ 60 lên 5000 req/h
TOKEN = os.getenv("GITHUB_TOKEN", "")

HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}
if TOKEN:
    HEADERS["Authorization"] = f"Bearer {TOKEN}"


def build_lab_from_advisory(adv, lab_id, flag_value):
    vuln = adv["vulnerabilities"][0]
    pkg_name = vuln["package"]["name"]
    ecosystem = vuln["package"].get("ecosystem", "unknown")
    vuln_range = vuln.get("vulnerable_version_range", "unknown")
    patched_ver = vuln.get("first_patched_version") or "99.9.9-patched"

    cwe_list = adv.get("cwes", [])
    cwe_id = cwe_list[0]["cwe_id"] if cwe_list else "CWE-Other"
    cwe_name = cwe_list[0]["name"] if cwe_list else "Vulnerability in dependency"

    # Tạo danh sách dịch vụ giả lập hiển thị trên web lab (1 dịch vụ lỗi + các dịch vụ nhiễu an toàn)
    services = [
        {
            "id": "svc-01",
            "name": f"{pkg_name} ({ecosystem})",
            "version": f"affected ({vuln_range})",
            "status": "running",
        },
        {
            "id": "svc-02",
            "name": "nginx-reverse-proxy",
            "version": "1.27.2",
            "status": "running",
        },
        {
            "id": "svc-03",
            "name": "postgresql-db",
            "version": "16.4",
            "status": "running",
        },
        {
            "id": "svc-04",
            "name": f"{pkg_name}-worker ({ecosystem})",
            "version": patched_ver,
            "status": "standby",
        },
    ]

    # Các lựa chọn căn cứ kỹ thuật cho Câu 2
    reasons = [
        {
            "id": "r-01",
            "label": f"Phiên bản nằm trong dải lỗi ({vuln_range}) và dính lỗi {cwe_id}: {cwe_name}",
        },
        {
            "id": "r-02",
            "label": f"Dịch vụ đã nâng cấp lên bản vá ({patched_ver}) nên không bị ảnh hưởng",
        },
        {
            "id": "r-03",
            "label": "Dịch vụ chạy ở chế độ standby nên không mở cổng ra ngoài",
        },
    ]

    return {
        "lab_id": lab_id,
        "public": {
            "cve_id": adv.get("cve_id") or adv.get("ghsa_id"),
            "ghsa_id": adv.get("ghsa_id"),
            "severity": adv.get("severity"),
            "summary": adv.get("summary"),
            "description": (adv.get("description") or "")[:1200],
            "services": services,
            "reasons": reasons,
        },
        "answer": {
            "correct_service_id": "svc-01",
            "correct_reason_id": "r-01",
            "flag": flag_value,
        },
    }


def main():
    params = {"type": "reviewed", "per_page": 15}
    resp = requests.get(GITHUB_API, headers=HEADERS, params=params, timeout=15)
    resp.raise_for_status()
    advisories = resp.json()

    selected = []
    for adv in advisories:
        vulns = adv.get("vulnerabilities") or []
        if adv.get("cve_id") and vulns and vulns[0].get("vulnerable_version_range"):
            selected.append(adv)
        if len(selected) == 2:
            break

    os.makedirs("data", exist_ok=True)
    for idx, adv in enumerate(selected, start=1):
        lab_data = build_lab_from_advisory(
            adv,
            lab_id=f"P0{idx}",
            flag_value=f"CVE2LAB{{advisory_verified_0{idx}}}",
        )
        out_path = f"data/lab_0{idx}.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(lab_data, f, ensure_ascii=False, indent=2)
        print(f"[+] Đã xuất {out_path} -> {lab_data['public']['cve_id']}")


if __name__ == "__main__":
    main()
