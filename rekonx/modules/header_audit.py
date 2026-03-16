"""Security header auditor -- checks for missing/misconfigured security headers."""

from __future__ import annotations

import asyncio
from typing import Any, TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "http"

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cache-Control",
]

INFO_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-Generator",
    "X-Debug",
    "X-Request-Id",
    "Via",
    "X-Amzn-RequestId",
    "X-Runtime",
]


def _grade_headers(present: dict[str, str], missing: list[str]) -> str:
    total = len(SECURITY_HEADERS)
    found = len(present)
    ratio = found / total if total else 0
    if ratio >= 0.8:
        return "A"
    if ratio >= 0.6:
        return "B"
    if ratio >= 0.4:
        return "C"
    if ratio >= 0.2:
        return "D"
    return "F"


async def _audit_url(
    url: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "url": url,
        "present": {},
        "missing": [],
        "info_leak": {},
        "grade": "F",
        "error": None,
    }

    await rate_limiter.acquire(SOURCE)

    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=config.request_timeout),
            ssl=config.verify_ssl,
        ) as resp:
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}

            present = {}
            missing = []
            for h in SECURITY_HEADERS:
                val = headers_lower.get(h.lower())
                if val:
                    present[h] = val
                else:
                    missing.append(h)

            result["present"] = present
            result["missing"] = missing

            for h in INFO_HEADERS:
                val = headers_lower.get(h.lower())
                if val:
                    result["info_leak"][h] = val

            result["grade"] = _grade_headers(present, missing)

    except Exception as e:
        result["error"] = str(e)[:200]

    return result


async def audit_headers(
    urls: list[str],
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    semaphore = asyncio.Semaphore(config.max_concurrency)

    async def _bounded(url: str) -> tuple[str, dict[str, Any]]:
        async with semaphore:
            return url, await _audit_url(url, config, rate_limiter, session)

    tasks = [_bounded(u) for u in urls]
    for coro in asyncio.as_completed(tasks):
        try:
            url, audit = await coro
            results[url] = audit
        except Exception:
            continue

    return results
