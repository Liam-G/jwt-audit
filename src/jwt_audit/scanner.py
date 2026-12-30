"""Active JWT scanner with discovery, confirmation, and bounded concurrency."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

from . import __version__
from .baseline import (
    DEFAULT_DENIAL_PATTERNS,
    DENIED_STATUSES,
    LOGIN_MARKERS,
    ProtectedEndpoint,
    discover_protected_endpoints,
    follow_same_origin_redirects,
    is_denied_response,
)
from .http_client import (
    ALLOWED_METHODS,
    RETRYABLE_STATUSES,
    ConfigurationError,
    HttpTransport,
    ScanLimitReached,
    normalize_endpoint,
    normalize_target,
    same_origin,
)
from .models import Finding, ScanReport
from .profiles import PROFILES, ScanProfile
from .tokens import (
    SecretCandidate,
    TokenCandidate,
    build_payloads,
    candidate_count,
    default_payloads,
    generate_candidates,
)

__all__ = [
    "ALLOWED_METHODS",
    "ConfigurationError",
    "DEFAULT_DENIAL_PATTERNS",
    "DENIED_STATUSES",
    "LOGIN_MARKERS",
    "ProtectedEndpoint",
    "RETRYABLE_STATUSES",
    "ScanLimitReached",
    "Scanner",
    "normalize_endpoint",
    "normalize_target",
]

_same_origin = same_origin


def _secret_fingerprint(secret: str) -> str:
    return f"sha256:{hashlib.sha256(secret.encode()).hexdigest()[:12]}"


class Scanner:
    """Discover protected endpoints and test forged JWT candidates."""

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
        max_candidates: int = 5_000,
        max_endpoints: int = 500,
        workers: int | None = None,
        user_agent: str = f"jwt-audit/{__version__} (+authorized-security-testing)",
        denial_patterns: Iterable[str] = (),
        headers: dict[str, str] | None = None,
        proxy: str | None = None,
        verify_tls: bool = True,
        token_cookie: str | None = None,
        session: requests.Session | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        progress: Callable[[str], None] | None = None,
    ) -> None:
        if max_candidates < 1:
            raise ConfigurationError("max-candidates must be greater than zero")
        if max_endpoints < 1:
            raise ConfigurationError("max-endpoints must be greater than zero")
        if workers is not None and not 1 <= workers <= 32:
            raise ConfigurationError("workers must be between 1 and 32")
        if any(not pattern.strip() for pattern in denial_patterns):
            raise ConfigurationError("denial patterns cannot be empty")
        self._transport = HttpTransport(
            timeout=timeout,
            delay=delay,
            rate=rate,
            retries=retries,
            backoff=backoff,
            max_requests=max_requests,
            max_runtime=max_runtime,
            user_agent=user_agent,
            headers=headers,
            proxy=proxy,
            verify_tls=verify_tls,
            token_cookie=token_cookie,
            session=session,
            sleeper=sleeper,
        )
        self.rate = rate
        self.retries = retries
        self.backoff = backoff
        self.max_requests = max_requests
        self.max_runtime = max_runtime
        self.max_candidates = max_candidates
        self.max_endpoints = max_endpoints
        self.workers = workers
        self.user_agent = user_agent
        self.headers = self._transport.headers
        self.proxy = proxy
        self.verify_tls = verify_tls
        self.token_cookie = token_cookie
        self.denial_patterns = tuple(
            dict.fromkeys((*DEFAULT_DENIAL_PATTERNS, *(p.lower() for p in denial_patterns)))
        )
        self._progress = progress or (lambda _: None)

    # The transport reads these on every request, so changing them after construction takes effect.
    @property
    def timeout(self) -> float:
        return self._transport.timeout

    @timeout.setter
    def timeout(self, value: float) -> None:
        self._transport.timeout = value

    @property
    def delay(self) -> float:
        return self._transport.delay

    @delay.setter
    def delay(self, value: float) -> None:
        self._transport.delay = value

    @property
    def requests_sent(self) -> int:
        return self._transport.requests_sent

    def _session(self) -> requests.Session:
        return self._transport.create_session()

    def _request(
        self,
        session: requests.Session,
        method: str,
        url: str,
        *,
        token: str | None = None,
    ) -> requests.Response:
        return self._transport.request(session, method, url, token=token)

    def _request_positional(
        self,
        session: requests.Session,
        method: str,
        url: str,
        token: str | None = None,
    ) -> requests.Response:
        return self._request(session, method, url, token=token)

    def _denied(self, response: requests.Response) -> bool:
        return is_denied_response(response, self.denial_patterns)

    def _follow_candidate(
        self,
        session: requests.Session,
        method: str,
        initial_url: str,
        response: requests.Response,
        token: str,
    ) -> tuple[requests.Response, str]:
        return follow_same_origin_redirects(
            self._request_positional,
            session,
            method,
            initial_url,
            response,
            token,
        )

    def _discover(
        self,
        session: requests.Session,
        target: str,
        endpoints: tuple[str, ...],
        profile: ScanProfile,
        errors: list[str],
    ) -> tuple[list[ProtectedEndpoint], int]:
        return discover_protected_endpoints(
            self._request_positional,
            session,
            target,
            endpoints,
            profile,
            self.denial_patterns,
            errors,
        )

    def _candidate_finding(
        self,
        *,
        target: str,
        protected: ProtectedEndpoint,
        candidate: TokenCandidate,
        response: requests.Response,
        final_url: str,
    ) -> Finding:
        secret = candidate.secret
        attack_class = candidate.attack_class
        return Finding(
            target=target.rstrip("/"),
            endpoint=protected.endpoint,
            method=protected.method,
            baseline_status=protected.status,
            authenticated_status=response.status_code,
            algorithm=candidate.algorithm,
            header_variant=candidate.header_variant,
            payload=candidate.payload,
            candidate_label=candidate.label,
            secret_fingerprint=_secret_fingerprint(secret.value) if secret else None,
            redirected_to=final_url
            if final_url != urljoin(target, protected.endpoint.lstrip("/"))
            else None,
            title=(
                {
                    "unsigned": "Unsigned JWT was accepted",
                    "algorithm-manipulation": "JWT algorithm-manipulation candidate was accepted",
                    "algorithm-confusion": "RSA/HMAC algorithm-confusion candidate was accepted",
                    "key-edge-case": "JWT signed with an empty/null key was accepted",
                    "weak-hmac-key": "JWT signed with a weak candidate secret was accepted",
                }[attack_class]
            ),
            severity="critical"
            if attack_class in {"unsigned", "algorithm-manipulation", "algorithm-confusion"}
            else "high",
            vulnerability_class=attack_class,
        )

    def _scan_target(
        self,
        target: str,
        endpoints: tuple[str, ...],
        secrets: tuple[SecretCandidate, ...],
        profile: ScanProfile,
        custom_payloads: tuple[dict[str, Any], ...],
        include_builtin_payloads: bool,
    ) -> tuple[list[Finding], int, int, list[str]]:
        session = self._session()
        errors: list[str] = []
        protected, endpoints_tested = self._discover(session, target, endpoints, profile, errors)
        self._progress(f"{target.rstrip('/')}: {len(protected)} protected endpoint(s)")
        host = urlsplit(target).hostname or "target"
        builtins: tuple[dict[str, Any], ...] = ()
        if include_builtin_payloads:
            builtins = (
                default_payloads()
                if profile.name == "safe"
                else build_payloads(host, deep=profile.deep_payloads)
            )
        payloads = (*builtins, *custom_payloads)
        candidates = generate_candidates(
            payloads,
            secrets,
            algorithms=profile.algorithms,
            header_variants=profile.header_variants,
            include_unsigned=profile.include_unsigned,
            include_key_edge_cases=profile.include_key_edge_cases,
            include_algorithm_mutations=profile.include_algorithm_mutations,
            limit=self.max_candidates,
        )
        findings: list[Finding] = []
        for item in protected:
            url = urljoin(target, item.endpoint.lstrip("/"))
            found_classes: set[str] = set()
            for candidate in candidates:
                finding_class = candidate.attack_class
                if finding_class in found_classes:
                    continue
                try:
                    response = self._request(session, item.method, url, token=candidate.token)
                    final_url = url
                    if profile.follow_same_origin_redirects and 300 <= response.status_code < 400:
                        response, final_url = self._follow_candidate(
                            session, item.method, url, response, candidate.token
                        )
                    if not 200 <= response.status_code < 300 or self._denied(response):
                        continue
                    if final_url != url:
                        redirected_baseline = self._request(session, item.method, final_url)
                        if not self._denied(redirected_baseline):
                            continue
                    confirmation = self._request(session, item.method, url)
                    if not self._denied(confirmation):
                        continue
                    findings.append(
                        self._candidate_finding(
                            target=target,
                            protected=item,
                            candidate=candidate,
                            response=response,
                            final_url=final_url,
                        )
                    )
                    found_classes.add(finding_class)
                    self._progress(f"finding: {item.method} {url} accepted {candidate.algorithm}")
                    expected: set[str] = set()
                    if any(secret.kind == "secret" for secret in secrets):
                        expected.add("weak-hmac-key")
                    if profile.include_unsigned:
                        expected.add("unsigned")
                    if profile.include_key_edge_cases:
                        expected.add("key-edge-case")
                    if profile.include_algorithm_mutations:
                        expected.add("algorithm-manipulation")
                    if any(secret.kind == "confusion-key" for secret in secrets):
                        expected.add("algorithm-confusion")
                    if found_classes == expected:
                        break
                except ScanLimitReached:
                    return findings, len(protected), endpoints_tested, errors
                except requests.RequestException as exc:
                    errors.append(f"{url}: {type(exc).__name__}: {exc}")
                    break
        return findings, len(protected), endpoints_tested, errors

    def scan(
        self,
        *,
        targets: Iterable[str],
        endpoints: Iterable[str] = (),
        secrets: Iterable[str | SecretCandidate] = (),
        profile: str = "standard",
        allow_insecure_http: bool = False,
        methods: Iterable[str] = (),
        algorithms: Iterable[str] = (),
        header_variants: Iterable[str] = (),
        include_unsigned: bool | None = None,
        include_key_edge_cases: bool | None = None,
        include_algorithm_mutations: bool | None = None,
        include_builtin_endpoints: bool = True,
        payloads: Iterable[dict[str, Any]] = (),
        include_builtin_payloads: bool = True,
    ) -> ScanReport:
        if profile not in PROFILES:
            raise ConfigurationError(f"unknown profile: {profile}")
        selected = PROFILES[profile]
        clean_methods = tuple(dict.fromkeys(method.upper() for method in methods))
        if any(method not in ALLOWED_METHODS for method in clean_methods):
            raise ConfigurationError("unsupported HTTP method")
        clean_algorithms = tuple(dict.fromkeys(algorithm.upper() for algorithm in algorithms))
        if any(algorithm not in {"HS256", "HS384", "HS512"} for algorithm in clean_algorithms):
            raise ConfigurationError("unsupported HMAC algorithm")
        clean_variants = tuple(dict.fromkeys(header_variants))
        if any(variant not in {"library", "alg-first", "typ-first"} for variant in clean_variants):
            raise ConfigurationError("unsupported JWT header variant")
        selected = replace(
            selected,
            methods=clean_methods or selected.methods,
            algorithms=clean_algorithms or selected.algorithms,
            header_variants=clean_variants or selected.header_variants,
            include_unsigned=(
                selected.include_unsigned if include_unsigned is None else include_unsigned
            ),
            include_key_edge_cases=(
                selected.include_key_edge_cases
                if include_key_edge_cases is None
                else include_key_edge_cases
            ),
            include_algorithm_mutations=(
                selected.include_algorithm_mutations
                if include_algorithm_mutations is None
                else include_algorithm_mutations
            ),
        )
        clean_targets = tuple(
            dict.fromkeys(
                normalize_target(target, allow_insecure_http=allow_insecure_http)
                for target in targets
            )
        )
        custom_endpoints = tuple(normalize_endpoint(endpoint) for endpoint in endpoints)
        built_in_endpoints = selected.endpoints if include_builtin_endpoints else ()
        clean_endpoints = tuple(dict.fromkeys((*custom_endpoints, *built_in_endpoints)))
        if len(clean_endpoints) > self.max_endpoints:
            raise ConfigurationError(
                f"endpoint count {len(clean_endpoints)} exceeds "
                f"--max-endpoints {self.max_endpoints}"
            )
        clean_payloads = tuple(payloads)
        clean_secrets: list[SecretCandidate] = []
        for index, secret in enumerate(secrets, start=1):
            if isinstance(secret, SecretCandidate):
                if secret.value.strip():
                    clean_secrets.append(secret)
            elif secret.strip():
                clean_secrets.append(SecretCandidate(secret.strip(), f"candidate:{index}"))
        if not clean_targets:
            raise ConfigurationError("at least one target is required")
        if not clean_endpoints:
            raise ConfigurationError("at least one endpoint is required")
        if not clean_secrets and not (
            selected.include_unsigned
            or selected.include_key_edge_cases
            or selected.include_algorithm_mutations
        ):
            raise ConfigurationError("at least one candidate secret or keyless attack is required")
        if not include_builtin_payloads and not clean_payloads:
            raise ConfigurationError("at least one payload is required")

        self._transport.reset_budget()

        findings: list[Finding] = []
        errors: list[str] = []
        protected_total = 0
        endpoints_tested = 0
        worker_count = min(self.workers or selected.workers, len(clean_targets))
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            jobs = {
                executor.submit(
                    self._scan_target,
                    target,
                    clean_endpoints,
                    tuple(clean_secrets),
                    selected,
                    clean_payloads,
                    include_builtin_payloads,
                ): target
                for target in clean_targets
            }
            for future in as_completed(jobs):
                try:
                    target_findings, protected_count, tested_count, target_errors = future.result()
                    findings.extend(target_findings)
                    protected_total += protected_count
                    endpoints_tested += tested_count
                    errors.extend(target_errors)
                except Exception as exc:  # pragma: no cover - defensive worker boundary
                    errors.append(f"{jobs[future]}: {type(exc).__name__}: {exc}")
        notes: list[str] = []
        if self._transport.limit_reason:
            notes.append(f"scan stopped early: {self._transport.limit_reason}")
        base_payload_count = (
            len(default_payloads())
            if profile == "safe"
            else len(build_payloads("target", deep=selected.deep_payloads))
        )
        payload_count = len(clean_payloads) + (
            base_payload_count if include_builtin_payloads else 0
        )
        uncapped_candidate_count = candidate_count(
            payload_count,
            len(clean_secrets),
            algorithms=selected.algorithms,
            header_variants=selected.header_variants,
            include_unsigned=selected.include_unsigned,
            include_key_edge_cases=selected.include_key_edge_cases,
            include_algorithm_mutations=selected.include_algorithm_mutations,
        )
        if uncapped_candidate_count > self.max_candidates:
            notes.append(
                f"candidate set truncated from {uncapped_candidate_count} "
                f"to {self.max_candidates}; "
                "raise --max-candidates to test the remainder"
            )
        return ScanReport.create(
            targets_scanned=len(clean_targets),
            endpoints_tested=endpoints_tested,
            protected_endpoints=protected_total,
            requests_sent=self.requests_sent,
            findings=findings,
            errors=errors,
            notes=notes,
            profile=profile,
        )
