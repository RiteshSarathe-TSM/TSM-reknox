"""CSV export for recon results -- flattens hierarchical data into rows."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any


def export_csv(data: dict[str, Any], output_path: str) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, Any]] = []

    for sub_info in data.get("subdomains", []):
        subdomain = sub_info.get("subdomain", "")
        row: dict[str, Any] = {
            "domain": data.get("domain", ""),
            "subdomain": subdomain,
            "ip": sub_info.get("ip", ""),
            "source": sub_info.get("source", ""),
            "alive": sub_info.get("alive", False),
            "http_status": "",
            "title": "",
            "server": "",
            "technologies": "",
            "open_ports": "",
            "cert_issuer": "",
            "cert_expiry": "",
            "header_grade": "",
            "missing_headers": "",
        }

        for url_info in data.get("live_urls", []):
            url = url_info.get("url", "")
            if subdomain in url and url_info.get("alive"):
                row["http_status"] = url_info.get("status_code", "")
                row["title"] = url_info.get("title", "")
                row["server"] = url_info.get("server", "")
                break

        techs = data.get("technologies", {})
        for url_key, tech_list in techs.items():
            if subdomain in url_key:
                row["technologies"] = "; ".join(t.get("name", "") for t in tech_list)
                break

        ports = data.get("ports", {}).get(subdomain, [])
        if ports:
            row["open_ports"] = "; ".join(
                f"{p['port']}/{p.get('service', '')}" for p in ports
            )

        cert = data.get("certificates", {}).get(subdomain, {})
        if cert:
            issuer = cert.get("issuer", {})
            if isinstance(issuer, dict):
                row["cert_issuer"] = issuer.get("organizationName", "")
            row["cert_expiry"] = cert.get("not_after", "")

        headers = data.get("headers", {})
        for url_key, h_info in headers.items():
            if subdomain in url_key:
                row["header_grade"] = h_info.get("grade", "")
                row["missing_headers"] = "; ".join(h_info.get("missing", []))
                break

        rows.append(row)

    if not rows:
        return str(path.resolve())

    fieldnames = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return str(path.resolve())
