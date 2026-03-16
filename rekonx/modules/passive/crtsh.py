"""crt.sh Certificate Transparency log enumeration."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "crtsh"
URL = "https://crt.sh/?q=%.{domain}&output=json"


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
            target, timeout=aiohttp.ClientTimeout(total=config.request_timeout + 15)
        ) as resp:
            if resp.status != 200:
                return subdomains
            data = await resp.json(content_type=None)
            for entry in data:
                name_value = entry.get("name_value", "")
                for name in name_value.split("\n"):
                    name = name.strip().lower()
                    if "*" in name:
                        continue
                    if name.endswith(f".{domain}") or name == domain:
                        subdomains.add(name)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        pass

    return subdomains
