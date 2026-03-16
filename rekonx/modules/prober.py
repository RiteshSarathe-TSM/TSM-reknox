"""Async HTTP/HTTPS live URL prober with redirect chain tracking."""

from __future__ import annotations

import asyncio
import re
from typing import Any, TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "http"


def _extract_title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if match:
        return match.group(1).strip()[:200]
    return None


async def _probe_url(
    url: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "url": url,
        "alive": False,
        "status_code": None,
        "title": None,
        "redirect_chain": [],
        "content_length": None,
        "content_type": None,
        "server": None,
        "error": None,
    }

    await rate_limiter.acquire(SOURCE)

    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=config.request_timeout),
            allow_redirects=True,
            ssl=config.verify_ssl,
        ) as resp:
            result["alive"] = True
            result["status_code"] = resp.status
            result["content_type"] = resp.headers.get("Content-Type", "")
            result["server"] = resp.headers.get("Server", "")

            if resp.history:
                result["redirect_chain"] = [
                    {"url": str(r.url), "status": r.status} for r in resp.history
                ]

            body = await resp.text(errors="replace")
            result["content_length"] = len(body)
            result["title"] = _extract_title(body)
    except aiohttp.ClientSSLError as e:
        result["error"] = f"SSL: {str(e)[:100]}"
    except aiohttp.ClientConnectorError:
        result["error"] = "Connection refused"
    except asyncio.TimeoutError:
        result["error"] = "Timeout"
    except Exception as e:
        result["error"] = str(e)[:200]

    return result


async def probe_subdomain(
    subdomain: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> list[dict[str, Any]]:
    results = []
    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"
        r = await _probe_url(url, config, rate_limiter, session)
        results.append(r)
    return results


async def probe_all(
    subdomains: list[str],
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    session: aiohttp.ClientSession,
) -> list[dict[str, Any]]:
    semaphore = asyncio.Semaphore(config.max_concurrency)
    all_results: list[dict[str, Any]] = []

    async def _bounded_probe(sub: str) -> list[dict[str, Any]]:
        async with semaphore:
            return await probe_subdomain(sub, config, rate_limiter, session)

    tasks = [_bounded_probe(sub) for sub in subdomains]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, list):
            all_results.extend(r)

    return all_results
