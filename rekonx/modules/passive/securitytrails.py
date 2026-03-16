"""SecurityTrails API passive subdomain enumeration (requires API key)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "securitytrails"
URL = "https://api.securitytrails.com/v1/domain/{domain}/subdomains"


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> set[str]:
    subdomains: set[str] = set()
    api_key = config.get_api_key("securitytrails")
    if not api_key:
        return subdomains

    await rate_limiter.acquire(SOURCE)
    headers = {"APIKEY": api_key, "Accept": "application/json"}
    target = URL.format(domain=domain)

    try:
        async with session.get(
            target,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=config.request_timeout),
        ) as resp:
            if resp.status != 200:
                return subdomains
            data = await resp.json(content_type=None)
            for sub in data.get("subdomains", []):
                fqdn = f"{sub.strip().lower()}.{domain}"
                subdomains.add(fqdn)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        pass

    return subdomains
