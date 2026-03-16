"""RapidDNS passive subdomain enumeration (free, no key required)."""

from __future__ import annotations

import asyncio
import re
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "rapiddns"
URL = "https://rapiddns.io/subdomain/{domain}?full=1"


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
            target, timeout=aiohttp.ClientTimeout(total=config.request_timeout + 10)
        ) as resp:
            if resp.status != 200:
                return subdomains
            html = await resp.text()
            pattern = re.compile(
                r"([\w\-]+(?:\.[\w\-]+)*\." + re.escape(domain) + r")", re.IGNORECASE
            )
            for match in pattern.finditer(html):
                sub = match.group(1).lower()
                if "*" not in sub:
                    subdomains.add(sub)
    except (aiohttp.ClientError, asyncio.TimeoutError):
        pass

    return subdomains
