"""HackerTarget API passive subdomain enumeration (free, no key required)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "hackertarget"
URL = "https://api.hackertarget.com/hostsearch/?q={domain}"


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
            text = await resp.text()
            if "error" in text.lower() or "api count" in text.lower():
                return subdomains
            for line in text.strip().split("\n"):
                if "," in line:
                    sub = line.split(",")[0].strip().lower()
                    if sub.endswith(f".{domain}") or sub == domain:
                        subdomains.add(sub)
    except (aiohttp.ClientError, asyncio.TimeoutError):
        pass

    return subdomains
