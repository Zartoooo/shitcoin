"""Small, dependency-free security primitives shared across the application."""

from __future__ import annotations

import hmac
import json
import threading
import time
from collections.abc import Callable


def constant_time_equals(left: bytes | str, right: bytes | str) -> bool:
    """Compare two values without leaking timing information."""
    if isinstance(left, str) and isinstance(right, str):
        left = left.encode("utf-8")
        right = right.encode("utf-8")
    if not isinstance(left, (bytes, bytearray)) or not isinstance(right, (bytes, bytearray)):
        return False
    return hmac.compare_digest(bytes(left), bytes(right))


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def strict_json_loads(data: str | bytes | bytearray) -> object:
    """Parse JSON while rejecting NaN/Infinity extensions."""
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8")
    if not isinstance(data, str):
        raise TypeError("JSON input must be str or bytes")
    return json.loads(data, parse_constant=_reject_json_constant)


class RateLimiter:
    """Thread-safe token bucket keyed by an arbitrary client identifier."""

    def __init__(
        self,
        *,
        capacity: float,
        refill_rate: float,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 4096,
    ) -> None:
        if capacity <= 0 or refill_rate <= 0:
            raise ValueError("Rate limiter capacity and refill rate must be positive")
        self.capacity = float(capacity)
        self.refill_rate = float(refill_rate)
        self._clock = clock
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, key: str, cost: float = 1.0) -> bool:
        """Consume *cost* tokens for *key* when available."""
        if cost <= 0 or cost > self.capacity:
            return False
        now = self._clock()
        with self._lock:
            tokens, updated = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - updated) * self.refill_rate)
            if tokens < cost:
                self._buckets[key] = (tokens, now)
                return False
            tokens -= cost
            self._buckets[key] = (tokens, now)
            if len(self._buckets) > self._max_keys:
                self._prune(now)
        return True

    def _prune(self, now: float) -> None:
        # Drop buckets that have refilled completely; they carry no state.
        stale = [
            key
            for key, (tokens, updated) in self._buckets.items()
            if tokens + (now - updated) * self.refill_rate >= self.capacity
        ]
        for key in stale:
            self._buckets.pop(key, None)
        if len(self._buckets) > self._max_keys:
            self._buckets.clear()
