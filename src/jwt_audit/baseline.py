"""Baseline denial detection, redirect handling, and endpoint discovery helpers."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin

import requests

from .http_client import ScanLimitReached, same_origin
from .profiles import ScanProfile

DENIED_STATUSES = frozenset({401, 403})
DEFAULT_DENIAL_PATTERNS = (
    "unauthorized",
    "not authorized",
    "access denied",
    "forbidden",
    "invalid token",
    "invalid credentials",
    "authentication required",
    "not authenticated",
    "credenziali di accesso non valide",
)
LOGIN_MARKERS = ("login", "signin", "sign-in", "authenticate", "unauthorized", "forbidden")

RequestFn = Callable[[requests.Session, str, str, str | None], requests.Response]


@dataclass(frozen=True)
class ProtectedEndpoint:
    endpoint: str
    method: str
    status: int


def is_denied_response(response: requests.Response, denial_patterns: tuple[str, ...]) -> bool:
    """Return True when a response indicates missing or rejected authentication."""
    if response.status_code in DENIED_STATUSES:
        return True
    location = response.headers.get("Location", "").lower()
    if 300 <= response.status_code < 400 and any(marker in location for marker in LOGIN_MARKERS):
        return True
    body = response.text[:8192].lower()
    return any(pattern in body for pattern in denial_patterns)


def follow_same_origin_redirects(
    request_fn: RequestFn,
    session: requests.Session,
    method: str,
    initial_url: str,
    response: requests.Response,
    token: str,
    *,
    max_hops: int = 3,
) -> tuple[requests.Response, str]:
    """Follow up to max_hops non-login redirects that stay on the initial origin."""
    current_url = initial_url
    current = response
    for _ in range(max_hops):
        if not 300 <= current.status_code < 400:
            break
        location = current.headers.get("Location")
        if not location:
            break
        if any(marker in location.lower() for marker in LOGIN_MARKERS):
            break
        next_url = urljoin(current_url, location)
        if not same_origin(initial_url, next_url):
            break
        current_url = next_url
        current = request_fn(session, method, current_url, token)
    return current, current_url


def discover_protected_endpoints(
    request_fn: RequestFn,
    session: requests.Session,
    target: str,
    endpoints: tuple[str, ...],
    profile: ScanProfile,
    denial_patterns: tuple[str, ...],
    errors: list[str],
) -> tuple[list[ProtectedEndpoint], int]:
    """Probe endpoints without authentication to locate protected routes."""
    protected: list[ProtectedEndpoint] = []
    tested = 0
    for endpoint in endpoints:
        url = urljoin(target, endpoint.lstrip("/"))
        try:
            for method_index, method in enumerate(profile.methods):
                baseline = request_fn(session, method, url, None)
                if method_index == 0:
                    tested += 1
                if is_denied_response(baseline, denial_patterns):
                    protected.append(ProtectedEndpoint(endpoint, method, baseline.status_code))
                    break
                if baseline.status_code != 405:
                    break
        except ScanLimitReached:
            break
        except requests.RequestException as exc:
            errors.append(f"{target.rstrip('/')}{endpoint}: {type(exc).__name__}: {exc}")
    return protected, tested
