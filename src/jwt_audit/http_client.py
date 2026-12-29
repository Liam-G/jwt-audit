"""HTTP transport, scope normalization, rate limiting, and retry helpers."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import requests

from . import __version__

RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})
ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})


class ConfigurationError(ValueError):
    """Raised when a scan configuration is invalid."""


class ScanLimitReached(RuntimeError):
    """Raised internally when a configured request or runtime budget is exhausted."""


def normalize_target(target: str, *, allow_insecure_http: bool = False) -> str:
    """Validate and canonicalize an HTTP(S) target URL."""
    target = target.strip()
    parsed = urlsplit(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigurationError("target must be an absolute HTTP(S) URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConfigurationError("target must not contain credentials, a query, or a fragment")
    if parsed.scheme == "http" and not allow_insecure_http:
        if parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ConfigurationError(
                "plain HTTP is limited to loopback; use --allow-insecure-http when authorized"
            )
    return target.rstrip("/") + "/"


def normalize_endpoint(endpoint: str) -> str:
    """Validate and return an absolute endpoint path without URL/query components."""
    endpoint = endpoint.strip()
    if not endpoint.startswith("/") or endpoint.startswith("//"):
        raise ConfigurationError(f"endpoint must be an absolute path: {endpoint!r}")
    parsed = urlsplit(endpoint)
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
        raise ConfigurationError(
            f"endpoint must not contain a URL, query, or fragment: {endpoint!r}"
        )
    return endpoint


def same_origin(left: str, right: str) -> bool:
    """Return True when two URLs share scheme, hostname, and port."""
    first, second = urlsplit(left), urlsplit(right)
    return (first.scheme, first.hostname, first.port) == (
        second.scheme,
        second.hostname,
        second.port,
    )


def parse_retry_after(
    response: requests.Response | None,
    *,
    backoff: float,
    attempt: int,
) -> float:
    """Compute a bounded retry delay honoring numeric or HTTP-date Retry-After headers."""
    value = str(response.headers.get("Retry-After", "")) if response is not None else ""
    if value:
        try:
            return min(60.0, max(0.0, float(value)))
        except ValueError:
            try:
                parsed = parsedate_to_datetime(value)
                return min(60.0, max(0.0, parsed.timestamp() - time.time()))
            except (TypeError, ValueError, OverflowError):
                pass
    return min(60.0, backoff * float(2**attempt))


class HttpTransport:
    """Thread-safe HTTP request dispatcher with budgets, pacing, and retries."""

    def __init__(
        self,
        *,
        timeout: float = 5.0,
        delay: float = 0.25,
        rate: float | None = None,
        retries: int = 1,
        backoff: float = 0.5,
        max_requests: int = 10_000,
        max_runtime: float = 600.0,
        user_agent: str = f"jwt-audit/{__version__} (+authorized-security-testing)",
        headers: dict[str, str] | None = None,
        proxy: str | None = None,
        verify_tls: bool = True,
        token_cookie: str | None = None,
        session: requests.Session | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if timeout <= 0:
            raise ConfigurationError("timeout must be greater than zero")
        if delay < 0:
            raise ConfigurationError("delay cannot be negative")
        if rate is not None and rate <= 0:
            raise ConfigurationError("rate must be greater than zero")
        if not 0 <= retries <= 10:
            raise ConfigurationError("retries must be between 0 and 10")
        if backoff < 0 or backoff > 60:
            raise ConfigurationError("backoff must be between 0 and 60 seconds")
        if max_requests < 1:
            raise ConfigurationError("max-requests must be greater than zero")
        if max_runtime <= 0:
            raise ConfigurationError("max-runtime must be greater than zero")
        self.timeout = timeout
        self.delay = delay
        self.rate = rate
        self.retries = retries
        self.backoff = backoff
        self.max_requests = max_requests
        self.max_runtime = max_runtime
        self.user_agent = user_agent
        self.headers = dict(headers or {})
        if any(key.lower() == "authorization" for key in self.headers):
            raise ConfigurationError("custom Authorization headers are not supported")
        self.proxy = proxy
        self.verify_tls = verify_tls
        self.token_cookie = token_cookie
        self._injected_session = session
        self._sleep = sleeper
        self._counter_lock = threading.RLock()
        self.requests_sent = 0
        self._deadline: float | None = None
        self._next_request_at = 0.0
        self.limit_reason: str | None = None

    def reset_budget(self) -> None:
        """Reset request counters, pacing state, and runtime deadline for a new scan."""
        with self._counter_lock:
            self.requests_sent = 0
            self.limit_reason = None
            self._next_request_at = 0.0
            self._deadline = time.monotonic() + self.max_runtime

    def _limit(self, reason: str) -> ScanLimitReached:
        with self._counter_lock:
            if self.limit_reason is None:
                self.limit_reason = reason
        return ScanLimitReached(reason)

    def acquire_request_slot(self) -> None:
        """Reserve one request from the global budget and apply global pacing."""
        with self._counter_lock:
            now = time.monotonic()
            if self._deadline is not None and now >= self._deadline:
                raise self._limit(f"maximum runtime of {self.max_runtime:g}s reached")
            if self.requests_sent >= self.max_requests:
                raise self._limit(f"maximum request budget of {self.max_requests} reached")
            interval = 1.0 / self.rate if self.rate is not None else 0.0
            scheduled = max(now, self._next_request_at)
            if self._deadline is not None and scheduled + self.delay >= self._deadline:
                raise self._limit(f"maximum runtime of {self.max_runtime:g}s reached")
            self._next_request_at = scheduled + interval
            self.requests_sent += 1
        wait = max(0.0, scheduled - time.monotonic()) + self.delay
        if wait:
            self._sleep(wait)

    def retry_delay(self, response: requests.Response | None, attempt: int) -> float:
        """Calculate the retry sleep duration for a failed or throttled attempt."""
        return parse_retry_after(response, backoff=self.backoff, attempt=attempt)

    def create_session(self) -> requests.Session:
        """Return the injected session or create a configured requests.Session."""
        if self._injected_session is not None:
            return self._injected_session
        session = requests.Session()
        session.headers.update({"User-Agent": self.user_agent, **self.headers})
        if self.proxy:
            session.proxies.update({"http": self.proxy, "https": self.proxy})
        return session

    def request(
        self,
        session: requests.Session,
        method: str,
        url: str,
        *,
        token: str | None = None,
    ) -> requests.Response:
        """Send an HTTP request with retry/backoff and budget enforcement."""
        headers = {"Authorization": f"Bearer {token}"} if token and not self.token_cookie else None
        cookies = {self.token_cookie: token} if token and self.token_cookie else None
        last_error: requests.RequestException | None = None
        for attempt in range(self.retries + 1):
            self.acquire_request_slot()
            try:
                response = session.request(
                    method,
                    url,
                    headers=headers,
                    cookies=cookies,
                    timeout=self.timeout,
                    allow_redirects=False,
                    verify=self.verify_tls,
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                last_error = exc
                if attempt >= self.retries:
                    raise
                self._sleep(self.retry_delay(None, attempt))
                continue
            if response.status_code not in RETRYABLE_STATUSES or attempt >= self.retries:
                return response
            self._sleep(self.retry_delay(response, attempt))
        if last_error is not None:
            raise last_error
        raise requests.RequestException(f"request to {url} exhausted retries without a response")
