"""Subdomain permutation engine -- generates mutations from discovered subdomains."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import aiodns

from rekonx.modules.active.wildcard import detect_wildcard

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "dns"

PREFIXES = [
    "dev", "staging", "stage", "stg", "test", "qa", "uat", "pre",
    "prod", "production", "internal", "int", "ext", "external",
    "admin", "api", "app", "backend", "frontend", "portal", "auth",
    "sso", "cdn", "static", "media", "mail", "mx", "vpn", "remote",
    "beta", "alpha", "canary", "demo", "sandbox", "lab", "ci", "cd",
]

SUFFIXES = [
    "-dev", "-staging", "-stage", "-stg", "-test", "-qa", "-uat",
    "-prod", "-production", "-internal", "-api", "-app", "-v2", "-v3",
    "-new", "-old", "-backup", "-bak", "-temp", "-tmp",
]


def _generate_permutations(subdomains: set[str], domain: str) -> set[str]:
    """Generate prefix/suffix permutations from existing subdomains."""
    candidates: set[str] = set()

    for sub in subdomains:
        label = sub.replace(f".{domain}", "").strip(".")
        if not label or "." in label:
            continue

        for prefix in PREFIXES:
            candidates.add(f"{prefix}-{label}.{domain}")
            candidates.add(f"{prefix}.{label}.{domain}")

        for suffix in SUFFIXES:
            candidates.add(f"{label}{suffix}.{domain}")

    candidates -= subdomains
    return candidates


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    existing_subdomains: set[str] | None = None,
    **kwargs,
) -> set[str]:
    if not existing_subdomains:
        return set()

    subdomains: set[str] = set()
    candidates = _generate_permutations(existing_subdomains, domain)
    if not candidates:
        return subdomains

    resolver = aiodns.DNSResolver(timeout=config.dns_timeout)
    wildcard_ip = await detect_wildcard(domain, resolver)

    semaphore = asyncio.Semaphore(config.dns_concurrency)

    async def _resolve(fqdn: str) -> str | None:
        async with semaphore:
            await rate_limiter.acquire(SOURCE)
            try:
                result = await resolver.query(fqdn, "A")
                if result:
                    ip = result[0].host
                    if wildcard_ip and ip == wildcard_ip:
                        return None
                    return fqdn
            except (aiodns.error.DNSError, asyncio.TimeoutError):
                return None
        return None

    tasks = [_resolve(c) for c in candidates]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, str) and r:
            subdomains.add(r)

    return subdomains
