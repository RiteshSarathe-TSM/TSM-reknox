"""Async DNS brute-force with wildcard filtering and configurable concurrency."""

from __future__ import annotations

import asyncio
import importlib.resources
from pathlib import Path
from typing import TYPE_CHECKING

import aiodns

from rekonx.modules.active.wildcard import detect_wildcard

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "dns"

DEFAULT_WORDS = [
    "www", "mail", "ftp", "api", "dev", "staging", "test", "admin",
    "portal", "app", "apps", "blog", "cdn", "cloud", "cms", "crm",
    "data", "db", "demo", "docs", "email", "files", "forum", "git",
    "help", "internal", "intranet", "jira", "login", "m", "mobile",
    "monitor", "mx", "ns1", "ns2", "ns3", "pay", "payments", "prod",
    "production", "proxy", "remote", "sandbox", "search", "secure",
    "shop", "sso", "stage", "static", "status", "store", "support",
    "vpn", "web", "wiki", "auth", "accounts", "billing", "checkout",
    "connect", "dashboard", "gateway", "graphql", "id", "identity",
    "img", "images", "jenkins", "k8s", "lab", "logs", "metrics",
    "oauth", "ota", "partner", "registry", "service", "services",
    "stg", "tools", "uploads", "vault", "wss", "ws", "ci", "cd",
    "infra", "ops", "devops", "backend", "frontend", "edge", "cache",
    "redis", "elastic", "kafka", "rabbitmq", "queue", "worker",
    "cron", "scheduler", "media", "assets", "download", "upload",
    "backup", "archive", "legacy", "v1", "v2", "v3", "beta", "alpha",
    "canary", "release", "preview", "next", "old", "new",
]


def _load_wordlist(path: str | None) -> list[str]:
    if path:
        p = Path(path)
        if p.exists():
            return [w.strip() for w in p.read_text().splitlines() if w.strip()]

    bundled = Path(__file__).parent.parent.parent / "wordlists" / "subdomains-top5000.txt"
    if bundled.exists():
        return [w.strip() for w in bundled.read_text().splitlines() if w.strip()]

    return DEFAULT_WORDS


async def enumerate(
    domain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    **kwargs,
) -> set[str]:
    subdomains: set[str] = set()
    words = _load_wordlist(config.wordlist_path)
    resolver = aiodns.DNSResolver(timeout=config.dns_timeout)

    wildcard_ip = await detect_wildcard(domain, resolver)
    is_wildcard = wildcard_ip is not None

    semaphore = asyncio.Semaphore(config.dns_concurrency)

    async def _resolve(word: str) -> str | None:
        fqdn = f"{word}.{domain}"
        async with semaphore:
            await rate_limiter.acquire(SOURCE)
            try:
                result = await resolver.query(fqdn, "A")
                if result:
                    ip = result[0].host
                    if is_wildcard and ip == wildcard_ip:
                        return None
                    return fqdn
            except (aiodns.error.DNSError, asyncio.TimeoutError):
                return None
        return None

    tasks = [_resolve(w) for w in words]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, str) and r:
            subdomains.add(r)

    return subdomains
