"""Async TCP port scanner with service identification."""

from __future__ import annotations

import asyncio
from typing import Any, TYPE_CHECKING

from rekonx.core.config import TOP_PORTS, SERVICE_MAP

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig
    from rekonx.security.rate_limiter import GlobalRateLimiter

SOURCE = "port_scan"


async def _scan_port(
    host: str,
    port: int,
    timeout: float,
) -> dict[str, Any] | None:
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
        writer.close()
        await writer.wait_closed()
        return {
            "port": port,
            "state": "open",
            "service": SERVICE_MAP.get(port, "unknown"),
        }
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return None


async def scan_host(
    host: str,
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    ports: list[int] | None = None,
) -> list[dict[str, Any]]:
    ports = ports or TOP_PORTS
    semaphore = asyncio.Semaphore(min(config.max_concurrency * 2, 500))
    open_ports: list[dict[str, Any]] = []

    async def _bounded_scan(port: int) -> dict[str, Any] | None:
        async with semaphore:
            await rate_limiter.acquire(SOURCE)
            return await _scan_port(host, port, timeout=config.dns_timeout)

    tasks = [_bounded_scan(p) for p in ports]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, dict):
            open_ports.append(r)

    return sorted(open_ports, key=lambda x: x["port"])


async def scan_ports(
    hosts: list[str],
    config: RekonXConfig,
    rate_limiter: GlobalRateLimiter,
    ports: list[int] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    results: dict[str, list[dict[str, Any]]] = {}
    for host in hosts:
        results[host] = await scan_host(host, config, rate_limiter, ports)
    return results
