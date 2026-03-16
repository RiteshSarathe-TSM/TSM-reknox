"""Shodan passive subdomain enumeration (requires API key)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "shodan"
URL = "https://api.shodan.io/dns/domain/{domain}"


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> set[str]:
    subdomains: set[str] = set()
    api_key = config.get_api_key("shodan")
    if not api_key:
        return subdomains

    await rate_limiter.acquire(SOURCE)
    target = URL.format(domain=domain)
    params = {"key": api_key}

    try:
        async with session.get(
            target,
            params=params,
            timeout=aiohttp.ClientTimeout(total=config.request_timeout),
        ) as resp:
            if resp.status != 200:
                return subdomains
            data = await resp.json(content_type=None)
            for record in data.get("subdomains", []):
                fqdn = f"{record.strip().lower()}.{domain}"
                subdomains.add(fqdn)
            for record in data.get("data", []):
                sub = record.get("subdomain", "").strip().lower()
                if sub:
                    fqdn = f"{sub}.{domain}" if not sub.endswith(f".{domain}") else sub
                    subdomains.add(fqdn)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        pass

    return subdomains
