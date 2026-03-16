"""Wayback Machine (web.archive.org) passive subdomain enumeration."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "wayback"
URL = "https://web.archive.org/cdx/search/cdx"


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> set[str]:
    subdomains: set[str] = set()
    await rate_limiter.acquire(SOURCE)

    params = {
        "url": f"*.{domain}/*",
        "output": "text",
        "fl": "original",
        "collapse": "urlkey",
        "limit": "5000",
    }

    try:
        async with session.get(
            URL,
            params=params,
            timeout=aiohttp.ClientTimeout(total=config.request_timeout + 20),
        ) as resp:
            if resp.status != 200:
                return subdomains
            text = await resp.text()
            for line in text.strip().split("\n"):
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed = urlparse(line if "://" in line else f"http://{line}")
                    host = (parsed.hostname or "").lower()
                    if host and (host.endswith(f".{domain}") or host == domain):
                        subdomains.add(host)
                except Exception:
                    continue
    except (aiohttp.ClientError, asyncio.TimeoutError):
        pass

    return subdomains
