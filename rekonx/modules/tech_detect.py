"""Technology fingerprinting with 30+ signatures across headers and body content."""

from __future__ import annotations

import asyncio
import re
from typing import Any, TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "http"

SIGNATURES: list[dict[str, Any]] = [
    # Web servers
    {"name": "Nginx", "header": "server", "pattern": r"nginx", "category": "server"},
    {"name": "Apache", "header": "server", "pattern": r"apache", "category": "server"},
    {"name": "IIS", "header": "server", "pattern": r"microsoft-iis", "category": "server"},
    {"name": "LiteSpeed", "header": "server", "pattern": r"litespeed", "category": "server"},
    {"name": "Caddy", "header": "server", "pattern": r"caddy", "category": "server"},
    {"name": "Gunicorn", "header": "server", "pattern": r"gunicorn", "category": "server"},
    # CDN / Proxy
    {"name": "Cloudflare", "header": "server", "pattern": r"cloudflare", "category": "cdn"},
    {"name": "Akamai", "header": "server", "pattern": r"akamai|ghost", "category": "cdn"},
    {"name": "Fastly", "header": "via", "pattern": r"fastly", "category": "cdn"},
    {"name": "CloudFront", "header": "via", "pattern": r"cloudfront", "category": "cdn"},
    {"name": "Varnish", "header": "via", "pattern": r"varnish", "category": "cache"},
    # Cloud platforms
    {"name": "AWS S3", "header": "server", "pattern": r"amazons3", "category": "cloud"},
    {"name": "AWS ELB", "header": "server", "pattern": r"awselb", "category": "cloud"},
    {"name": "Google Cloud", "header": "server", "pattern": r"gws|gfe", "category": "cloud"},
    {"name": "Azure", "header": "server", "pattern": r"microsoft-azure", "category": "cloud"},
    {"name": "Heroku", "header": "via", "pattern": r"heroku", "category": "cloud"},
    # Frameworks (header-based)
    {"name": "Express.js", "header": "x-powered-by", "pattern": r"express", "category": "framework"},
    {"name": "ASP.NET", "header": "x-powered-by", "pattern": r"asp\.net", "category": "framework"},
    {"name": "PHP", "header": "x-powered-by", "pattern": r"php", "category": "framework"},
    {"name": "Django", "header": "x-framework", "pattern": r"django", "category": "framework"},
    {"name": "Rails", "header": "x-powered-by", "pattern": r"phusion|rails", "category": "framework"},
    {"name": "Spring", "header": "x-application-context", "pattern": r".", "category": "framework"},
    {"name": "Laravel", "header": "set-cookie", "pattern": r"laravel_session", "category": "framework"},
    # Frontend (body-based)
    {"name": "React", "body": True, "pattern": r"__NEXT_DATA__|_next/static|react-root|reactroot|react\.production", "category": "frontend"},
    {"name": "Next.js", "body": True, "pattern": r"__NEXT_DATA__|_next/static", "category": "frontend"},
    {"name": "Vue.js", "body": True, "pattern": r"vue\.runtime|vue\.min\.js|v-cloak|data-v-", "category": "frontend"},
    {"name": "Angular", "body": True, "pattern": r"ng-version|ng-app|angular\.min\.js", "category": "frontend"},
    {"name": "Svelte", "body": True, "pattern": r"svelte-\w+|__svelte", "category": "frontend"},
    {"name": "jQuery", "body": True, "pattern": r"jquery[\.-][\d\.]+\.min\.js|jquery\.min\.js", "category": "frontend"},
    # CMS
    {"name": "WordPress", "body": True, "pattern": r"wp-content|wp-includes|wordpress", "category": "cms"},
    {"name": "Drupal", "body": True, "pattern": r"drupal|sites/default/files", "category": "cms"},
    {"name": "Joomla", "body": True, "pattern": r"joomla|/media/system/js", "category": "cms"},
    {"name": "Ghost", "body": True, "pattern": r"ghost-\w+|content/themes", "category": "cms"},
    {"name": "Shopify", "body": True, "pattern": r"cdn\.shopify\.com|shopify\.com", "category": "ecommerce"},
    # Analytics / Tracking
    {"name": "Google Analytics", "body": True, "pattern": r"google-analytics\.com|gtag|UA-\d+", "category": "analytics"},
    {"name": "Google Tag Manager", "body": True, "pattern": r"googletagmanager\.com|GTM-", "category": "analytics"},
    {"name": "Hotjar", "body": True, "pattern": r"hotjar\.com|static\.hotjar", "category": "analytics"},
]


async def _fingerprint_url(
    url: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> list[dict[str, str]]:
    detected: list[dict[str, str]] = []
    await rate_limiter.acquire(SOURCE)

    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=config.request_timeout),
            ssl=config.verify_ssl,
        ) as resp:
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            body = await resp.text(errors="replace")

            for sig in SIGNATURES:
                if sig.get("body"):
                    if re.search(sig["pattern"], body, re.IGNORECASE):
                        detected.append({"name": sig["name"], "category": sig["category"]})
                elif sig.get("header"):
                    val = headers_lower.get(sig["header"], "")
                    if re.search(sig["pattern"], val, re.IGNORECASE):
                        detected.append({"name": sig["name"], "category": sig["category"]})
    except Exception:
        pass

    return detected


async def detect_technologies(
    urls: list[str],
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> dict[str, list[dict[str, str]]]:
    results: dict[str, list[dict[str, str]]] = {}
    semaphore = asyncio.Semaphore(config.max_concurrency)

    async def _bounded(url: str) -> tuple[str, list[dict[str, str]]]:
        async with semaphore:
            techs = await _fingerprint_url(url, config, rate_limiter, session)
            return url, techs

    tasks = [_bounded(u) for u in urls]
    for coro in asyncio.as_completed(tasks):
        try:
            url, techs = await coro
            if techs:
                results[url] = techs
        except Exception:
            continue

    return results
