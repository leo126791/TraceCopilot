"""Rate-limited, retrying HTTP client and raw-payload audit storage (ingest layer only)."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests
from tenacity import (
    Retrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
    wait_none,
)

from tracecopilot.ingest.errors import RateLimitError, UpstreamAPIError

_SAFE_FILE_RE = re.compile(r"[^A-Za-z0-9._-]+")


class _RetryableUpstreamError(UpstreamAPIError):
    """Internal marker for retryable transient transport/5xx errors."""


class TokenBucketRateLimiter:
    """Simple single-token spacing limiter enforcing ``<= rps`` requests per second."""

    def __init__(
        self,
        rps: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if rps <= 0:
            msg = "rps must be greater than 0."
            raise ValueError(msg)
        self._interval = 1.0 / rps
        self._clock = clock
        self._sleeper = sleeper
        self._next_allowed: float | None = None

    def acquire(self) -> None:
        """Wait if necessary to respect the configured requests-per-second limit."""
        now = self._clock()
        if self._next_allowed is None:
            self._next_allowed = now + self._interval
            return
        wait_s = self._next_allowed - now
        if wait_s > 0:
            self._sleeper(wait_s)
            now = self._clock()
        self._next_allowed = max(now, self._next_allowed) + self._interval


def save_raw_payload(data_dir: Path, source_api: str, payload: object) -> tuple[str, datetime]:
    """Persist raw API JSON payload under ``data_dir/raw/`` without secrets and return ref + UTC time."""
    fetched_at = datetime.now(UTC)
    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    raw_dir = data_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    safe_source = _SAFE_FILE_RE.sub("_", source_api)
    file_name = f"{safe_source}-{digest[:16]}.json"
    (raw_dir / file_name).write_text(serialized + "\n", encoding="utf-8")
    return f"sha256:{digest}:{file_name}", fetched_at


class RetryingHttpClient:
    """Bounded-retry, rate-limited JSON GET client wrapping ``requests.Session``."""

    def __init__(
        self,
        *,
        rps: float,
        timeout_s: float,
        max_retries: int,
        retry_wait_s: float = 0.5,
        session: requests.Session | None = None,
        rate_limiter: TokenBucketRateLimiter | None = None,
    ) -> None:
        self._timeout_s = timeout_s
        self._max_retries = max_retries
        self._retry_wait_s = retry_wait_s
        self._session = session if session is not None else requests.Session()
        self._limiter = rate_limiter if rate_limiter is not None else TokenBucketRateLimiter(rps)

    def get_json(
        self,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        validate_json: Callable[[Any], Any] | None = None,
    ) -> Any:
        """Issue a rate-limited GET with timeout and exponential backoff on transient failures."""
        wait_strategy = (
            wait_none()
            if self._retry_wait_s <= 0
            else wait_exponential(
                multiplier=self._retry_wait_s,
                min=self._retry_wait_s,
                max=self._retry_wait_s * 8,
            )
        )
        retrying = Retrying(
            stop=stop_after_attempt(self._max_retries + 1),
            retry=retry_if_exception_type((RateLimitError, _RetryableUpstreamError)),
            wait=wait_strategy,
            reraise=True,
        )

        def _once() -> Any:
            self._limiter.acquire()
            try:
                resp = self._session.get(url, params=params, timeout=self._timeout_s)
            except requests.RequestException as exc:
                msg = f"Upstream HTTP request failed ({type(exc).__name__})."
                raise _RetryableUpstreamError(msg) from exc

            if resp.status_code == 429:
                msg = "Upstream API returned HTTP 429 rate limit."
                raise RateLimitError(msg)
            if 500 <= resp.status_code < 600:
                msg = f"Upstream API returned HTTP {resp.status_code}."
                raise _RetryableUpstreamError(msg)
            if resp.status_code >= 400:
                msg = f"Upstream API returned HTTP {resp.status_code}."
                raise UpstreamAPIError(msg)

            try:
                data = resp.json()
            except ValueError as exc:
                msg = "Upstream API returned invalid JSON."
                raise UpstreamAPIError(msg) from exc

            return validate_json(data) if validate_json is not None else data

        try:
            return retrying(_once)
        except _RetryableUpstreamError as exc:
            raise UpstreamAPIError(str(exc)) from exc
