"""Async token-bucket rate limiter for controlling request throughput per source."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict


class TokenBucket:
    """Token bucket rate limiter -- allows bursts up to capacity then enforces rate."""

    def __init__(self, rate: float, capacity: int | None = None):
        self.rate = rate
        self.capacity = capacity or max(int(rate * 2), 5)
        self.tokens = float(self.capacity)
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_refill
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self._last_refill = now

            if self.tokens < 1.0:
                wait = (1.0 - self.tokens) / self.rate
                await asyncio.sleep(wait)
                self.tokens = 0.0
            else:
                self.tokens -= 1.0


class RateLimiterPool:
    """Manages per-source rate limiters so each API source gets independent throttling."""

    def __init__(self, default_rate: float = 10.0):
        self.default_rate = default_rate
        self._buckets: dict[str, TokenBucket] = {}
        self._source_rates: dict[str, float] = {
            "crtsh": 2.0,
            "hackertarget": 4.0,
            "rapiddns": 3.0,
            "virustotal": 4.0,
            "securitytrails": 5.0,
            "shodan": 1.0,
            "wayback": 5.0,
            "alienvault": 5.0,
            "bufferover": 5.0,
            "threatcrowd": 3.0,
            "dns": 100.0,
            "http": 50.0,
            "port_scan": 200.0,
        }

    def get(self, source: str) -> TokenBucket:
        if source not in self._buckets:
            rate = self._source_rates.get(source, self.default_rate)
            self._buckets[source] = TokenBucket(rate)
        return self._buckets[source]

    async def acquire(self, source: str) -> None:
        bucket = self.get(source)
        await bucket.acquire()


class GlobalRateLimiter:
    """Singleton-style limiter combining per-source and global caps."""

    def __init__(self, global_rate: float = 20.0):
        self.pool = RateLimiterPool()
        self._global = TokenBucket(global_rate, capacity=int(global_rate * 3))

    async def acquire(self, source: str = "default") -> None:
        await asyncio.gather(
            self.pool.acquire(source),
            self._global.acquire(),
        )
