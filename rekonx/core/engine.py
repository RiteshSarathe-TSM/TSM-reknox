"""Core async engine -- orchestrates all recon modules with concurrency and deduplication."""

from __future__ import annotations

import asyncio
import socket
import time
from dataclasses import dataclass, field
from typing import Any

import aiohttp

from rekonx.core.config import RekonXConfig
from rekonx.security.rate_limiter import GlobalRateLimiter
from rekonx.security.validator import validate_target

from rekonx.modules.passive import (
    crtsh,
    virustotal,
    securitytrails,
    hackertarget,
    rapiddns,
    wayback,
    alienvault,
    bufferover,
    shodan_mod,
    threatcrowd,
)
from rekonx.modules.active import dns_bruteforce, zone_transfer, permutation


PASSIVE_MODULES = [
    ("crt.sh", crtsh),
    ("VirusTotal", virustotal),
    ("SecurityTrails", securitytrails),
    ("HackerTarget", hackertarget),
    ("RapidDNS", rapiddns),
    ("Wayback", wayback),
    ("AlienVault", alienvault),
    ("BufferOver", bufferover),
    ("Shodan", shodan_mod),
    ("ThreatCrowd", threatcrowd),
]


@dataclass
class SubdomainResult:
    subdomain: str
    ip: str | None = None
    source: str = ""
    alive: bool = False


@dataclass
class ReconResult:
    domain: str
    subdomains: dict[str, SubdomainResult] = field(default_factory=dict)
    live_urls: list[dict[str, Any]] = field(default_factory=list)
    ports: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    technologies: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    certificates: dict[str, dict[str, Any]] = field(default_factory=dict)
    headers: dict[str, dict[str, Any]] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "total_subdomains": len(self.subdomains),
            "subdomains": [
                {"subdomain": r.subdomain, "ip": r.ip, "source": r.source, "alive": r.alive}
                for r in sorted(self.subdomains.values(), key=lambda x: x.subdomain)
            ],
            "live_urls": self.live_urls,
            "ports": self.ports,
            "technologies": self.technologies,
            "certificates": self.certificates,
            "headers": self.headers,
            "stats": self.stats,
        }


class RekonXEngine:
    """Main orchestration engine for running the full recon pipeline."""

    def __init__(self, config: RekonXConfig, console=None):
        self.config = config
        self.rate_limiter = GlobalRateLimiter(config.rate_limit_per_second)
        self.console = console
        self._session: aiohttp.ClientSession | None = None

    def _log(self, msg: str, style: str = "") -> None:
        if self.console:
            self.console.print(msg, style=style)

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(
                limit=self.config.max_concurrency,
                ssl=self.config.verify_ssl,
                ttl_dns_cache=300,
            )
            self._session = aiohttp.ClientSession(
                connector=connector,
                headers={"User-Agent": self.config.user_agent},
            )
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    async def _resolve_ip(self, subdomain: str) -> str | None:
        loop = asyncio.get_event_loop()
        try:
            return await loop.run_in_executor(None, socket.gethostbyname, subdomain)
        except socket.gaierror:
            return None

    async def enumerate_subdomains(self, domain: str) -> ReconResult:
        """Run subdomain enumeration (passive + active) for a single domain."""
        domain = validate_target(domain)
        result = ReconResult(domain=domain)
        session = await self._get_session()
        t_start = time.monotonic()

        all_subs: set[str] = set()
        source_map: dict[str, str] = {}

        if not self.config.active_only:
            self._log(f"\n[bold cyan]  Passive enumeration for {domain}[/bold cyan]")
            passive_tasks = []
            for name, module in PASSIVE_MODULES:
                passive_tasks.append((name, module.enumerate(
                    domain, self.config, self.rate_limiter, session
                )))

            for name, coro in passive_tasks:
                try:
                    subs = await coro
                    new = subs - all_subs
                    for s in new:
                        source_map[s] = name
                    all_subs |= subs
                    if subs:
                        self._log(f"    [green]✓[/green] {name}: {len(subs)} found ({len(new)} new)")
                    else:
                        self._log(f"    [dim]○ {name}: 0 found[/dim]")
                except Exception as e:
                    self._log(f"    [red]✗ {name}: {e}[/red]")

        if not self.config.passive_only:
            self._log(f"\n[bold cyan]  Active enumeration for {domain}[/bold cyan]")

            try:
                zt_subs = await zone_transfer.enumerate(
                    domain, self.config, self.rate_limiter
                )
                new = zt_subs - all_subs
                for s in new:
                    source_map[s] = "ZoneTransfer"
                all_subs |= zt_subs
                self._log(f"    [green]✓[/green] Zone Transfer: {len(zt_subs)} found")
            except Exception as e:
                self._log(f"    [dim]○ Zone Transfer: {e}[/dim]")

            try:
                brute_subs = await dns_bruteforce.enumerate(
                    domain, self.config, self.rate_limiter
                )
                new = brute_subs - all_subs
                for s in new:
                    source_map[s] = "DNS-Brute"
                all_subs |= brute_subs
                self._log(f"    [green]✓[/green] DNS Brute-force: {len(brute_subs)} found ({len(new)} new)")
            except Exception as e:
                self._log(f"    [red]✗ DNS Brute-force: {e}[/red]")

            try:
                perm_subs = await permutation.enumerate(
                    domain, self.config, self.rate_limiter,
                    existing_subdomains=all_subs,
                )
                new = perm_subs - all_subs
                for s in new:
                    source_map[s] = "Permutation"
                all_subs |= perm_subs
                self._log(f"    [green]✓[/green] Permutation: {len(perm_subs)} found ({len(new)} new)")
            except Exception as e:
                self._log(f"    [red]✗ Permutation: {e}[/red]")

        if self.config.resolve_ips:
            self._log(f"\n[bold cyan]  Resolving {len(all_subs)} subdomains...[/bold cyan]")
            resolve_tasks = {sub: self._resolve_ip(sub) for sub in all_subs}
            for sub, coro in resolve_tasks.items():
                ip = await coro
                result.subdomains[sub] = SubdomainResult(
                    subdomain=sub,
                    ip=ip,
                    source=source_map.get(sub, "unknown"),
                    alive=ip is not None,
                )
        else:
            for sub in all_subs:
                result.subdomains[sub] = SubdomainResult(
                    subdomain=sub,
                    source=source_map.get(sub, "unknown"),
                )

        elapsed = time.monotonic() - t_start
        resolved = sum(1 for r in result.subdomains.values() if r.ip)
        result.stats = {
            "total": len(result.subdomains),
            "resolved": resolved,
            "elapsed_seconds": round(elapsed, 2),
        }

        self._log(
            f"\n[bold green]  ✓ {domain}: {len(result.subdomains)} subdomains "
            f"({resolved} resolved) in {elapsed:.1f}s[/bold green]"
        )

        return result

    async def run_full_recon(self, domain: str) -> ReconResult:
        """Execute the full recon pipeline: enumerate -> probe -> ports -> fingerprint."""
        from rekonx.modules.prober import probe_all
        from rekonx.modules.port_scanner import scan_ports
        from rekonx.modules.tech_detect import detect_technologies
        from rekonx.modules.cert_analyzer import analyze_certificates
        from rekonx.modules.header_audit import audit_headers

        result = await self.enumerate_subdomains(domain)
        live_subs = [r.subdomain for r in result.subdomains.values() if r.alive]

        if not live_subs:
            self._log("[yellow]  No live subdomains found. Skipping probing.[/yellow]")
            return result

        session = await self._get_session()

        self._log(f"\n[bold cyan]  Probing {len(live_subs)} live subdomains...[/bold cyan]")
        result.live_urls = await probe_all(
            live_subs, self.config, self.rate_limiter, session
        )

        if self.config.ports_enabled:
            self._log(f"\n[bold cyan]  Port scanning {len(live_subs)} hosts...[/bold cyan]")
            result.ports = await scan_ports(
                live_subs, self.config, self.rate_limiter
            )

        alive_urls = [u["url"] for u in result.live_urls if u.get("alive")]

        if self.config.tech_detect_enabled and alive_urls:
            self._log(f"\n[bold cyan]  Fingerprinting {len(alive_urls)} URLs...[/bold cyan]")
            result.technologies = await detect_technologies(
                alive_urls, self.config, self.rate_limiter, session
            )

        if self.config.cert_check_enabled and alive_urls:
            self._log(f"\n[bold cyan]  Analyzing TLS certificates...[/bold cyan]")
            result.certificates = await analyze_certificates(
                live_subs, self.config
            )

        if self.config.header_audit_enabled and alive_urls:
            self._log(f"\n[bold cyan]  Auditing security headers...[/bold cyan]")
            result.headers = await audit_headers(
                alive_urls, self.config, self.rate_limiter, session
            )

        return result
