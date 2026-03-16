"""DNS zone transfer (AXFR) attempt for discovering subdomains."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import dns.query
import dns.resolver
import dns.zone
import dns.rdatatype

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "zone_transfer"


def _try_axfr(domain: str, nameserver: str, timeout: int) -> set[str]:
    """Synchronous zone transfer attempt against a single nameserver."""
    subdomains: set[str] = set()
    try:
        zone = dns.zone.from_xfr(
            dns.query.xfr(nameserver, domain, timeout=timeout, lifetime=timeout)
        )
        for name, _node in zone.nodes.items():
            fqdn = str(name)
            if fqdn == "@":
                subdomains.add(domain)
            else:
                subdomains.add(f"{fqdn}.{domain}")
    except Exception:
        pass
    return subdomains


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    **kwargs,
) -> set[str]:
    subdomains: set[str] = set()

    try:
        ns_records = dns.resolver.resolve(domain, "NS")
        nameservers = [str(ns.target).rstrip(".") for ns in ns_records]
    except Exception:
        return subdomains

    loop = asyncio.get_event_loop()
    for ns in nameservers:
        await rate_limiter.acquire(SOURCE)
        try:
            ns_ips = dns.resolver.resolve(ns, "A")
            for rdata in ns_ips:
                result = await loop.run_in_executor(
                    None, _try_axfr, domain, str(rdata), config.dns_timeout
                )
                subdomains |= result
        except Exception:
            continue

    return subdomains
