"""AlienVault OTX passive subdomain enumeration (free, no key required)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "alienvault"
URL = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> set[str]:
    subdomains: set[str] = set()
    await rate_limiter.acquire(SOURCE)
    target = URL.format(domain=domain)

    try:
        async with session.get(
            target, timeout=aiohttp.ClientTimeout(total=config.request_timeout)
        ) as resp:
            if resp.status != 200:
                return subdomains
            data = await resp.json(content_type=None)
            for record in data.get("passive_dns", []):
                hostname = record.get("hostname", "").strip().lower()
                if hostname and (hostname.endswith(f".{domain}") or hostname == domain):
                    subdomains.add(hostname)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        pass

    return subdomains
