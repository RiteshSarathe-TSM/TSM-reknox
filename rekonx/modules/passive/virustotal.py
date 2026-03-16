"""VirusTotal passive subdomain enumeration (requires API key)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "virustotal"
URL = "https://www.virustotal.com/vtapi/v2/domain/report"


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> set[str]:
    subdomains: set[str] = set()
    api_key = config.get_api_key("virustotal")
    if not api_key:
        return subdomains

    await rate_limiter.acquire(SOURCE)
    params = {"apikey": api_key, "domain": domain}

    try:
        async with session.get(
            URL,
            params=params,
            timeout=aiohttp.ClientTimeout(total=config.request_timeout),
        ) as resp:
            if resp.status != 200:
                return subdomains
            data = await resp.json(content_type=None)
            for sub in data.get("subdomains", []):
                sub = sub.strip().lower()
                if sub.endswith(f".{domain}") or sub == domain:
                    subdomains.add(sub)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        pass

    return subdomains
