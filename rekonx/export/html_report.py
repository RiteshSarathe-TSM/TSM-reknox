"""Styled HTML report generation for recon results."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import html as html_lib


def _esc(val: Any) -> str:
    return html_lib.escape(str(val)) if val else ""


def export_html(data: dict[str, Any], output_path: str) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    domain = _esc(data.get("domain", ""))
    total = data.get("total_subdomains", 0)
    stats = data.get("stats", {})
    subdomains = data.get("subdomains", [])
    live_urls = data.get("live_urls", [])
    ports = data.get("ports", {})
    technologies = data.get("technologies", {})
    certificates = data.get("certificates", {})
    headers = data.get("headers", {})

    sub_rows = ""
    for s in subdomains:
        alive_badge = (
            '<span class="badge alive">LIVE</span>'
            if s.get("alive")
            else '<span class="badge dead">DOWN</span>'
        )
        sub_rows += f"""<tr>
            <td>{_esc(s.get('subdomain'))}</td>
            <td>{_esc(s.get('ip', 'N/A'))}</td>
            <td>{_esc(s.get('source'))}</td>
            <td>{alive_badge}</td>
        </tr>"""

    url_rows = ""
    for u in live_urls:
        if u.get("alive"):
            url_rows += f"""<tr>
                <td><a href="{_esc(u.get('url'))}" target="_blank">{_esc(u.get('url'))}</a></td>
                <td>{_esc(u.get('status_code'))}</td>
                <td>{_esc(u.get('title', ''))}</td>
                <td>{_esc(u.get('server', ''))}</td>
            </tr>"""

    port_rows = ""
    for host, port_list in ports.items():
        for p in port_list:
            port_rows += f"""<tr>
                <td>{_esc(host)}</td>
                <td>{_esc(p.get('port'))}</td>
                <td>{_esc(p.get('state'))}</td>
                <td>{_esc(p.get('service'))}</td>
            </tr>"""

    tech_rows = ""
    for url, techs in technologies.items():
        tech_names = ", ".join(t.get("name", "") for t in techs)
        tech_rows += f"""<tr>
            <td>{_esc(url)}</td>
            <td>{_esc(tech_names)}</td>
        </tr>"""

    header_rows = ""
    for url, h_info in headers.items():
        grade = h_info.get("grade", "?")
        grade_class = "grade-a" if grade == "A" else "grade-b" if grade == "B" else "grade-f"
        missing = ", ".join(h_info.get("missing", []))
        header_rows += f"""<tr>
            <td>{_esc(url)}</td>
            <td><span class="{grade_class}">{_esc(grade)}</span></td>
            <td>{_esc(missing)}</td>
        </tr>"""

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>RekonX Report - {domain}</title>
<style>
:root {{ --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #e6edf3;
         --accent: #58a6ff; --green: #3fb950; --red: #f85149; --yellow: #d29922; }}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ background: var(--bg); color: var(--text); font-family: -apple-system,
       BlinkMacSystemFont, 'Segoe UI', Roboto, monospace; padding: 2rem; }}
.container {{ max-width: 1400px; margin: 0 auto; }}
h1 {{ color: var(--accent); margin-bottom: 0.5rem; font-size: 2rem; }}
h2 {{ color: var(--accent); margin: 2rem 0 1rem; border-bottom: 1px solid var(--border);
     padding-bottom: 0.5rem; }}
.stats {{ display: flex; gap: 1rem; margin: 1rem 0 2rem; flex-wrap: wrap; }}
.stat {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px;
        padding: 1rem 1.5rem; min-width: 160px; }}
.stat .label {{ font-size: 0.8rem; color: #8b949e; text-transform: uppercase; }}
.stat .value {{ font-size: 1.8rem; font-weight: bold; color: var(--green); }}
table {{ width: 100%; border-collapse: collapse; background: var(--card);
        border: 1px solid var(--border); border-radius: 8px; overflow: hidden;
        margin-bottom: 1rem; }}
th {{ background: #21262d; text-align: left; padding: 0.75rem 1rem;
     font-size: 0.85rem; text-transform: uppercase; color: #8b949e; }}
td {{ padding: 0.6rem 1rem; border-top: 1px solid var(--border); font-size: 0.9rem; }}
tr:hover td {{ background: #1c2128; }}
a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
.badge {{ padding: 2px 8px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; }}
.alive {{ background: #238636; color: #fff; }}
.dead {{ background: #6e3630; color: #f85149; }}
.grade-a {{ color: var(--green); font-weight: bold; font-size: 1.2rem; }}
.grade-b {{ color: var(--yellow); font-weight: bold; font-size: 1.2rem; }}
.grade-f {{ color: var(--red); font-weight: bold; font-size: 1.2rem; }}
.footer {{ margin-top: 3rem; text-align: center; color: #484f58; font-size: 0.8rem; }}
</style>
</head>
<body>
<div class="container">
<h1>RekonX Recon Report</h1>
<p>Target: <strong>{domain}</strong></p>
<div class="stats">
  <div class="stat"><div class="label">Subdomains</div><div class="value">{total}</div></div>
  <div class="stat"><div class="label">Resolved</div><div class="value">{_esc(stats.get('resolved', 0))}</div></div>
  <div class="stat"><div class="label">Live URLs</div><div class="value">{len([u for u in live_urls if u.get('alive')])}</div></div>
  <div class="stat"><div class="label">Time</div><div class="value">{_esc(stats.get('elapsed_seconds', '?'))}s</div></div>
</div>

<h2>Subdomains ({total})</h2>
<table><thead><tr><th>Subdomain</th><th>IP</th><th>Source</th><th>Status</th></tr></thead>
<tbody>{sub_rows}</tbody></table>

<h2>Live URLs</h2>
<table><thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Server</th></tr></thead>
<tbody>{url_rows if url_rows else '<tr><td colspan="4">No live URLs found</td></tr>'}</tbody></table>

<h2>Open Ports</h2>
<table><thead><tr><th>Host</th><th>Port</th><th>State</th><th>Service</th></tr></thead>
<tbody>{port_rows if port_rows else '<tr><td colspan="4">No open ports found</td></tr>'}</tbody></table>

<h2>Technologies</h2>
<table><thead><tr><th>URL</th><th>Detected Technologies</th></tr></thead>
<tbody>{tech_rows if tech_rows else '<tr><td colspan="2">No technologies detected</td></tr>'}</tbody></table>

<h2>Security Headers</h2>
<table><thead><tr><th>URL</th><th>Grade</th><th>Missing Headers</th></tr></thead>
<tbody>{header_rows if header_rows else '<tr><td colspan="3">No header audits performed</td></tr>'}</tbody></table>

<div class="footer">Generated by RekonX v1.0.0 | Advanced Reconnaissance Tool</div>
</div>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(page)

    return str(path.resolve())
