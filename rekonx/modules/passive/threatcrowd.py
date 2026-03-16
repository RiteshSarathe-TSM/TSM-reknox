"""ThreatCrowd passive subdomain enumeration (free, no key required)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "threatcrowd"
URL = "https://www.threatcrowd.org/searchApi/v2/domain/report/"


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> set[str]:
    subdomains: set[str] = set()
    await rate_limiter.acquire(SOURCE)

    params = {"domain": domain}

    try:
        async with session.get(
            URL,
            params=params,
            timeout=aiohttp.ClientTimeout(total=config.request_timeout + 5),
        ) as resp:
            if resp.status != 200:
                return subdomains
            data = await resp.json(content_type=None)
            for sub in data.get("subdomains", []):
                sub = sub.strip().lower()
                if sub and (sub.endswith(f".{domain}") or sub == domain):
                    if "*" not in sub:
                        subdomains.add(sub)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        pass

    return subdomains
