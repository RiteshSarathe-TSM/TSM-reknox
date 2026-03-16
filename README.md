# RekonX

**Advanced Reconnaissance & Subdomain Enumeration Tool**

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![PyPI](https://img.shields.io/badge/PyPI-rekonx-orange.svg)](https://pypi.org/project/rekonx/)
[![Docker](https://img.shields.io/badge/Docker-rekonx-blue.svg)](https://hub.docker.com/r/rekonx/rekonx)

RekonX is a professional-grade reconnaissance tool for cybersecurity professionals, bug bounty hunters, and penetration testers. It combines **10+ passive data sources** with **active enumeration techniques** to discover subdomains, probe live URLs, scan ports, fingerprint technologies, analyze TLS certificates, and audit security headers -- all in a single async-powered command.

## Why RekonX Over Amass / Subfinder?

| Feature | Amass | Subfinder | RekonX |
|---------|-------|-----------|--------|
| Passive sources | Yes | Yes | **10+ sources** |
| Active brute-force | Yes | No | **Yes + wildcard filtering** |
| Subdomain permutation | No | No | **Yes (altdns-style)** |
| Live URL probing | No | No | **Built-in** |
| Port scanning | No | No | **Built-in (90+ ports)** |
| Tech fingerprinting | No | No | **36+ signatures** |
| TLS cert analysis | No | No | **Built-in** |
| Security header audit | No | No | **Built-in with grading** |
| CSV/JSON/HTML export | JSON | JSON | **All three** |
| Async architecture | Go routines | Go routines | **Python asyncio** |
| Rate limiting | Basic | Basic | **Per-source token bucket** |
| SSRF protection | No | No | **Yes** |

## Installation

### pip (recommended)

```bash
pip install rekonx
```

### From source

```bash
git clone https://github.com/rekonx-tool/rekonx.git
cd rekonx
pip install .
```

### Docker

```bash
docker build -t rekonx .
docker run --rm rekonx full example.com
```

## Quick Start

```bash
# Full recon pipeline -- enumerate + probe + ports + fingerprint + headers
rekonx full example.com -o results.csv -f csv

# Subdomain enumeration only
rekonx enum example.com

# Passive-only (no DNS brute-force)
rekonx enum example.com --passive-only

# Custom wordlist for brute-force
rekonx enum example.com -w /path/to/wordlist.txt

# Probe subdomains from a file
rekonx probe -i subdomains.txt -o live.json

# Full recon, skip port scanning
rekonx full example.com --no-ports

# Export as styled HTML report
rekonx full example.com -f html -o report.html
```

## Commands

| Command | Description |
|---------|-------------|
| `rekonx full <domain>` | Full pipeline: enum + probe + ports + tech + certs + headers |
| `rekonx enum <domain>` | Subdomain enumeration (passive + active) |
| `rekonx probe -i <file>` | Probe subdomains for live HTTP/HTTPS |
| `rekonx config --set key=val` | Configure API keys |
| `rekonx config --show` | Show current configuration |

## API Keys (Optional)

RekonX works without API keys using free sources. For deeper coverage, add keys:

```bash
rekonx config --set virustotal=YOUR_VT_API_KEY
rekonx config --set securitytrails=YOUR_ST_API_KEY
rekonx config --set shodan=YOUR_SHODAN_KEY
```

Or use environment variables:

```bash
export REKONX_VT_KEY=your_key
export REKONX_ST_KEY=your_key
export REKONX_SHODAN_KEY=your_key
```

Keys are stored in `~/.rekonx/config.yaml`.

## Passive Sources

| Source | API Key Required | Notes |
|--------|-----------------|-------|
| crt.sh | No | Certificate Transparency logs |
| HackerTarget | No | Free tier available |
| RapidDNS | No | Web scraping |
| Wayback Machine | No | Historical URL archive |
| AlienVault OTX | No | Passive DNS |
| BufferOver | No | DNS records |
| ThreatCrowd | No | Threat intelligence |
| VirusTotal | Yes | Domain reports |
| SecurityTrails | Yes | DNS history |
| Shodan | Yes | Internet-wide scanning |

## Active Techniques

- **DNS Brute-force**: Async resolution with configurable concurrency (500+ concurrent queries)
- **Wildcard Detection**: Automatically filters false positives from catch-all DNS
- **Zone Transfer (AXFR)**: Tests all authoritative nameservers
- **Subdomain Permutation**: Generates prefix/suffix mutations from discovered subdomains

## Output Formats

- **JSON**: Full structured data (default)
- **CSV**: Flat table for spreadsheets and data analysis
- **HTML**: Styled dark-theme report with summary stats, tables, and grading

## Security

RekonX is hardened for safe public use:

- **Input validation**: Strict domain format checking
- **SSRF protection**: Blocks private IPs (RFC1918, loopback, link-local)
- **Rate limiting**: Per-source token bucket prevents API bans
- **No secret leakage**: API keys never appear in output files
- **Timeout enforcement**: All network calls have configurable timeouts

## Options Reference

```
--passive-only     Skip active enumeration (DNS brute-force)
--active-only      Skip passive API sources
-w, --wordlist     Custom wordlist file for DNS brute-force
--timeout          HTTP request timeout in seconds (default: 10)
--concurrency      Max concurrent connections (default: 100)
--no-ports         Skip port scanning
--no-tech          Skip technology fingerprinting
--no-certs         Skip TLS certificate analysis
--no-headers       Skip security header audit
-o, --output       Output file path
-f, --format       Output format: json, csv, html
-v, --verbose      Verbose output
```

## License

MIT License. See [LICENSE](LICENSE) for details.

## Disclaimer

RekonX is designed for authorized security testing and research. Always obtain proper authorization before scanning any target. The authors are not responsible for misuse.
