"""BufferOver DNS passive subdomain enumeration."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "bufferover"
URL = "https://dns.bufferover.run/dns?q=.{domain}"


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
            for record_list_key in ("FDNS_A", "RDNS"):
                for entry in data.get(record_list_key, []) or []:
                    if isinstance(entry, str) and "," in entry:
                        parts = entry.split(",")
                        host = parts[-1].strip().lower()
                    elif isinstance(entry, str):
                        host = entry.strip().lower()
                    else:
                        continue
                    if host and (host.endswith(f".{domain}") or host == domain):
                        subdomains.add(host)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        pass

    return subdomains
