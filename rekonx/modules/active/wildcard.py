"""Wildcard DNS detection to eliminate false positives during brute-force."""

from __future__ import annotations

import asyncio
import random
import string

import aiodns


async def detect_wildcard(
    domain: str,
    resolver: aiodns.DNSResolver,
    checks: int = 5,
) -> str | None:
    """Test if domain has wildcard DNS by resolving random non-existent subdomains.

    Returns the wildcard IP if detected, None otherwise.
    """
    random_subs = [
        "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        for _ in range(checks)
    ]

    resolved_ips: list[str] = []
    for sub in random_subs:
        fqdn = f"{sub}.{domain}"
        try:
            result = await resolver.query(fqdn, "A")
            if result:
                resolved_ips.append(result[0].host)
        except (aiodns.error.DNSError, asyncio.TimeoutError):
            continue

    if len(resolved_ips) < 3:
        return None

    if len(set(resolved_ips)) <= 2:
        return resolved_ips[0]

    return None
