from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from email.utils import formatdate
from typing import Any

import pytest
import requests

from jwt_audit.http_client import HttpTransport, parse_retry_after
from jwt_audit.profiles import PROFILES
from jwt_audit.scanner import ConfigurationError, Scanner, normalize_endpoint, normalize_target
from jwt_audit.tokens import SecretCandidate


class FakeResponse:
    def __init__(
        self, status_code: int, *, text: str = "", headers: dict[str, str] | None = None
    ) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


class FakeSession:
    def __init__(self, responses: list[FakeResponse | Exception]) -> None:
        self.headers: dict[str, str] = {}
        self._responses: Iterator[FakeResponse | Exception] = iter(responses)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((method, url, kwargs))
        item = next(self._responses)
        if isinstance(item, Exception):
            raise item
        return item


def test_normalizers_reject_ambiguous_scope() -> None:
    assert normalize_target("https://example.test/api") == "https://example.test/api/"
    assert normalize_target("http://localhost:8000") == "http://localhost:8000/"
    assert (
        normalize_target("http://example.test", allow_insecure_http=True) == "http://example.test/"
    )
    for bad_target in (
        "ftp://example.test",
        "https://user:pass@example.test",
        "https://example.test/?a=1",
        "https://example.test/#frag",
        "http://example.test",
    ):
        with pytest.raises(ConfigurationError):
            normalize_target(bad_target)
    for endpoint in ("users", "//evil.test/path", "/x?q=1", "/x#frag"):
        with pytest.raises(ConfigurationError):
            normalize_endpoint(endpoint)


def test_configuration_invariants() -> None:
    with pytest.raises(ConfigurationError):
        Scanner(timeout=0)
    with pytest.raises(ConfigurationError):
        Scanner(delay=-1)
    with pytest.raises(ConfigurationError):
        Scanner(workers=33)
    with pytest.raises(ConfigurationError):
        Scanner(headers={"Authorization": "Bearer existing"})
    with pytest.raises(ConfigurationError):
        Scanner(denial_patterns=[""])
    for options in (
        {"rate": 0},
        {"retries": 11},
        {"backoff": -1},
        {"max_requests": 0},
        {"max_runtime": 0},
        {"max_candidates": 0},
        {"max_endpoints": 0},
    ):
        with pytest.raises(ConfigurationError):
            Scanner(**options)  # type: ignore[arg-type]
    scanner = Scanner(delay=0, sleeper=lambda _: None)
    with pytest.raises(ConfigurationError):
        scanner.scan(targets=[], profile="safe")
    with pytest.raises(ConfigurationError):
        scanner.scan(targets=["https://example.test"], profile="unknown")
    with pytest.raises(ConfigurationError):
        scanner.scan(targets=["https://example.test"], profile="safe")
    with pytest.raises(ConfigurationError):
        scanner.scan(targets=["https://example.test"], endpoints=["/admin"], profile="safe")
    with pytest.raises(ConfigurationError):
        scanner.scan(
            targets=["https://example.test"],
            endpoints=["/admin"],
            secrets=["s"],
            profile="safe",
            methods=["TRACE"],
        )
    with pytest.raises(ConfigurationError):
        scanner.scan(
            targets=["https://example.test"],
            endpoints=["/admin"],
            secrets=["s"],
            profile="safe",
            algorithms=["RS256"],
        )
    with pytest.raises(ConfigurationError):
        scanner.scan(
            targets=["https://example.test"],
            endpoints=["/admin"],
            secrets=["s"],
            profile="safe",
            header_variants=["unknown"],
        )
    with pytest.raises(ConfigurationError):
        Scanner(max_endpoints=1, delay=0).scan(
            targets=["https://example.test"],
            endpoints=["/a", "/b"],
            secrets=["s"],
            profile="safe",
        )
    with pytest.raises(ConfigurationError):
        scanner.scan(
            targets=["https://example.test"],
            endpoints=["/a"],
            secrets=["s"],
            profile="safe",
            include_builtin_payloads=False,
        )


def test_scanner_confirms_accepted_candidate_and_redacts_secret() -> None:
    session = FakeSession([FakeResponse(401), FakeResponse(200), FakeResponse(401)])
    scanner = Scanner(session=session, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    report = scanner.scan(
        targets=["https://example.test"],
        endpoints=["/api/me"],
        secrets=["weak-secret"],
        profile="safe",
    )
    assert report.requests_sent == 3
    assert report.protected_endpoints == 1
    assert len(report.findings) == 1
    assert report.findings[0].algorithm == "HS256"
    assert "weak-secret" not in str(report.as_dict())
    assert all(call[2]["allow_redirects"] is False for call in session.calls)


def test_scanner_records_confusion_key_and_rejects_unconfirmed_acceptance() -> None:
    # First candidate gets 200 but confirmation returns 200 (not denied) -> skipped;
    # Second candidate gets 200 and confirmation returns 401 -> confirmed.
    session = FakeSession(
        [
            FakeResponse(401),
            FakeResponse(200),
            FakeResponse(200),
            FakeResponse(200),
            FakeResponse(401),
        ]
    )
    scanner = Scanner(session=session, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    report = scanner.scan(
        targets=["https://example.test"],
        endpoints=["/api/me"],
        secrets=[
            SecretCandidate("-----BEGIN PUBLIC KEY-----", "confusion-key:pub.pem", "confusion-key")
        ],
        profile="safe",
    )
    assert len(report.findings) == 1
    assert report.findings[0].vulnerability_class == "algorithm-confusion"


def test_public_endpoint_is_not_attacked() -> None:
    session = FakeSession([FakeResponse(200)])
    scanner = Scanner(session=session, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    report = scanner.scan(
        targets=["https://example.test"],
        endpoints=["/health"],
        secrets=["candidate"],
        profile="safe",
    )
    assert not report.findings
    assert report.requests_sent == 1


def test_denial_body_login_redirect_and_post_fallback_discovery() -> None:
    session = FakeSession(
        [
            FakeResponse(200, text="invalid token"),
            FakeResponse(302, headers={"Location": "/login"}),
            FakeResponse(405),
            FakeResponse(403),
            requests.ConnectionError("refused"),
        ]
    )
    scanner = Scanner(session=session, retries=0, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    errors: list[str] = []
    found, tested = scanner._discover(  # noqa: SLF001
        session,  # type: ignore[arg-type]
        "https://example.test/",
        ("/body-denial", "/login-redir", "/post-only", "/down"),
        PROFILES["standard"],
        errors,
    )
    assert [(item.endpoint, item.method) for item in found] == [
        ("/body-denial", "GET"),
        ("/login-redir", "GET"),
        ("/post-only", "POST"),
    ]
    assert tested == 3
    assert len(errors) == 1


def test_deep_profile_reports_unsigned_acceptance() -> None:
    session = FakeSession([FakeResponse(401), FakeResponse(200), FakeResponse(401)])
    scanner = Scanner(session=session, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    profile = replace(
        PROFILES["deep"], include_key_edge_cases=False, include_algorithm_mutations=False
    )
    findings, protected, tested, errors = scanner._scan_target(  # noqa: SLF001
        "https://example.test/", ("/admin",), (), profile, (), True
    )
    assert protected == 1
    assert tested == 1
    assert not errors
    assert [finding.algorithm for finding in findings] == ["none"]


def test_standard_profile_reports_empty_key_acceptance() -> None:
    session = FakeSession([FakeResponse(401), FakeResponse(200), FakeResponse(401)])
    scanner = Scanner(session=session, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    findings, _, _, errors = scanner._scan_target(  # noqa: SLF001
        "https://example.test/", ("/admin",), (), PROFILES["standard"], (), True
    )
    assert not errors
    assert len(findings) == 1
    assert findings[0].vulnerability_class == "key-edge-case"
    assert findings[0].candidate_label == "built-in:empty-key"
    assert findings[0].title == "JWT signed with an empty/null key was accepted"


def test_algorithm_mutation_has_its_own_finding_class() -> None:
    session = FakeSession([FakeResponse(401), FakeResponse(200), FakeResponse(401)])
    profile = replace(
        PROFILES["deep"],
        include_unsigned=False,
        include_key_edge_cases=False,
        include_algorithm_mutations=True,
    )
    scanner = Scanner(session=session, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    findings, _, _, errors = scanner._scan_target(  # noqa: SLF001
        "https://example.test/", ("/admin",), (), profile, (), True
    )
    assert not errors
    assert len(findings) == 1
    assert findings[0].vulnerability_class == "algorithm-manipulation"
    assert findings[0].header_variant == "alg-case-variant"


def test_redirects_are_limited_to_non_login_same_origin_locations() -> None:
    scanner = Scanner(delay=0, sleeper=lambda _: None)
    login_session = FakeSession([])
    login = FakeResponse(302, headers={"Location": "/login"})
    response, final_url = scanner._follow_candidate(  # noqa: SLF001
        login_session,  # type: ignore[arg-type]
        "GET",
        "https://example.test/admin",
        login,  # type: ignore[arg-type]
        "token",
    )
    assert response is login
    assert final_url == "https://example.test/admin"
    assert not login_session.calls

    # Missing location and cross-origin redirect stop immediately
    no_loc = FakeResponse(302, headers={})
    resp, url = scanner._follow_candidate(  # noqa: SLF001
        login_session,  # type: ignore[arg-type]
        "GET",
        "https://example.test/admin",
        no_loc,  # type: ignore[arg-type]
        "token",
    )
    assert resp is no_loc and url == "https://example.test/admin"

    cross_origin = FakeResponse(302, headers={"Location": "https://other.test/dashboard"})
    resp, url = scanner._follow_candidate(  # noqa: SLF001
        login_session,  # type: ignore[arg-type]
        "GET",
        "https://example.test/admin",
        cross_origin,  # type: ignore[arg-type]
        "token",
    )
    assert resp is cross_origin and url == "https://example.test/admin"

    redirect_session = FakeSession([FakeResponse(200)])
    dashboard = FakeResponse(302, headers={"Location": "/dashboard"})
    response, final_url = scanner._follow_candidate(  # noqa: SLF001
        redirect_session,  # type: ignore[arg-type]
        "GET",
        "https://example.test/admin",
        dashboard,  # type: ignore[arg-type]
        "token",
    )
    assert response.status_code == 200
    assert final_url == "https://example.test/dashboard"


def test_redirected_candidate_confirmation_and_public_target_skip() -> None:
    # Candidate 1 redirects to /public which is NOT denied on unauth baseline -> skipped
    # Candidate 2 redirects to /dashboard which IS denied -> confirmed finding with redirected_to
    session = FakeSession(
        [
            FakeResponse(401),  # discovery /admin
            FakeResponse(302, headers={"Location": "/public"}),  # cand 1
            FakeResponse(200),  # follow /public
            FakeResponse(200),  # baseline /public -> not denied!
            FakeResponse(302, headers={"Location": "/dashboard"}),  # cand 2
            FakeResponse(200),  # follow /dashboard
            FakeResponse(401),  # baseline /dashboard -> denied
            FakeResponse(401),  # confirm /admin -> denied
        ]
    )
    scanner = Scanner(session=session, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    profile = replace(
        PROFILES["safe"],
        follow_same_origin_redirects=True,
    )
    findings, _, _, errors = scanner._scan_target(  # noqa: SLF001
        "https://example.test/",
        ("/admin",),
        (SecretCandidate("secret", "cand:1"),),
        profile,
        (),
        True,
    )
    assert not errors
    assert len(findings) == 1
    assert findings[0].redirected_to == "https://example.test/dashboard"


def test_candidate_request_exception_records_error() -> None:
    session = FakeSession([FakeResponse(401), requests.Timeout("timed out")])
    scanner = Scanner(session=session, retries=0, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    report = scanner.scan(
        targets=["https://example.test"],
        endpoints=["/me"],
        secrets=["secret"],
        profile="safe",
    )
    assert not report.findings
    assert len(report.errors) == 1
    assert "Timeout" in report.errors[0]


def test_cookie_transport_does_not_send_authorization_header() -> None:
    session = FakeSession([FakeResponse(401)])
    transport_name = "access_token"
    candidate_value = "candidate"
    scanner = Scanner(session=session, token_cookie=transport_name, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    scanner._request(  # type: ignore[arg-type]  # noqa: SLF001
        session, "GET", "https://example.test/me", token=candidate_value
    )
    options = session.calls[0][2]
    assert options["headers"] is None
    assert options["cookies"] == {"access_token": "candidate"}


def test_request_budget_and_runtime_budget_stop_scan() -> None:
    session = FakeSession([FakeResponse(401), FakeResponse(200)])
    scanner = Scanner(  # type: ignore[arg-type]
        session=session, max_requests=2, delay=0, sleeper=lambda _: None
    )
    report = scanner.scan(
        targets=["https://example.test"],
        endpoints=["/me"],
        secrets=["secret"],
        profile="safe",
    )
    assert report.requests_sent == 2
    assert not report.findings
    assert "maximum request budget" in report.notes[0]

    # Runtime deadline exceeded immediately when delay >= max_runtime
    runtime_scanner = Scanner(  # type: ignore[arg-type]
        session=FakeSession([]),
        max_runtime=0.05,
        delay=1.0,
        sleeper=lambda _: None,
    )
    rt_report = runtime_scanner.scan(
        targets=["https://example.test"],
        endpoints=["/me"],
        secrets=["secret"],
        profile="safe",
    )
    assert "maximum runtime" in rt_report.notes[0]


def test_retryable_response_and_connection_error_retries() -> None:
    session = FakeSession([FakeResponse(429, headers={"Retry-After": "2"}), FakeResponse(401)])
    sleeps: list[float] = []
    scanner = Scanner(  # type: ignore[arg-type]
        session=session, retries=1, delay=0, sleeper=sleeps.append
    )
    response = scanner._request(session, "GET", "https://example.test/me")  # type: ignore[arg-type]  # noqa: SLF001
    assert response.status_code == 401
    assert scanner.requests_sent == 2
    assert sleeps == [2.0]

    # Connection error retried then succeeds
    flaky = FakeSession([requests.ConnectionError("reset"), FakeResponse(200)])
    flaky_sleeps: list[float] = []
    transport = HttpTransport(
        session=flaky,  # type: ignore[arg-type]
        retries=1,
        backoff=0.25,
        delay=0,
        sleeper=flaky_sleeps.append,
    )
    assert transport.request(flaky, "GET", "https://example.test/me").status_code == 200  # type: ignore[arg-type]
    assert flaky_sleeps == [0.25]

    # Retry-After HTTP-date and invalid value parsing
    http_date = formatdate(usegmt=True)
    assert (
        0.0
        <= parse_retry_after(
            FakeResponse(429, headers={"Retry-After": http_date}), backoff=0.5, attempt=0
        )
        <= 60.0
    )  # type: ignore[arg-type]
    assert (
        parse_retry_after(
            FakeResponse(429, headers={"Retry-After": "not-a-date"}),  # type: ignore[arg-type]
            backoff=0.5,
            attempt=1,
        )
        == 1.0
    )


def test_create_session_configures_headers_proxy_and_rate_sleep() -> None:
    sleeps: list[float] = []
    transport = HttpTransport(
        delay=0.01,
        rate=1000.0,
        headers={"X-Test": "1"},
        proxy="http://127.0.0.1:8080",
        sleeper=sleeps.append,
    )
    created = transport.create_session()
    assert created.headers["X-Test"] == "1"
    assert created.proxies["https"] == "http://127.0.0.1:8080"
    transport.acquire_request_slot()
    assert len(sleeps) == 1 and sleeps[0] >= 0.01


def test_explicit_method_override_is_used() -> None:
    session = FakeSession([FakeResponse(200)])
    scanner = Scanner(session=session, delay=0, sleeper=lambda _: None)  # type: ignore[arg-type]
    scanner.scan(
        targets=["https://example.test"],
        endpoints=["/me"],
        secrets=["secret"],
        profile="safe",
        methods=["PATCH"],
    )
    assert session.calls[0][0] == "PATCH"


def test_candidate_cap_is_reported() -> None:
    session = FakeSession([FakeResponse(200)])
    scanner = Scanner(  # type: ignore[arg-type]
        session=session, max_candidates=1, delay=0, sleeper=lambda _: None
    )
    report = scanner.scan(
        targets=["https://example.test"],
        endpoints=["/me"],
        secrets=["one", "two"],
        profile="safe",
    )
    assert "candidate set truncated" in report.notes[0]


def test_delay_and_timeout_can_be_changed_after_construction() -> None:
    session = FakeSession([FakeResponse(200)])
    slept: list[float] = []
    scanner = Scanner(session=session, delay=0.25, sleeper=slept.append)  # type: ignore[arg-type]
    scanner.delay = 0
    scanner.timeout = 99
    scanner._request(session, "GET", "https://example.test/me")  # type: ignore[arg-type]
    assert slept == []
    assert session.calls[0][2]["timeout"] == 99
    assert (scanner.delay, scanner.timeout) == (0, 99)
