from __future__ import annotations

import json

from jwt_audit.inspector import inspect_token
from jwt_audit.models import Finding, ScanReport
from jwt_audit.reporting import (
    render_inspection,
    render_inspection_sarif,
    render_sarif,
    render_scan,
    render_text,
)
from jwt_audit.tokens import encode_unsigned


def sample_report() -> ScanReport:
    finding = Finding(
        target="https://example.test",
        endpoint="/admin",
        method="GET",
        baseline_status=401,
        authenticated_status=200,
        algorithm="HS256",
        header_variant="typ-first",
        payload={"sub": "admin"},
        candidate_label="wordlist:2",
        secret_fingerprint="sha256:123456789abc",  # noqa: S106
    )
    return ScanReport.create(
        targets_scanned=1,
        endpoints_tested=1,
        protected_endpoints=1,
        requests_sent=3,
        findings=[finding],
        errors=["one recoverable error"],
        notes=["scan stopped early: budget"],
        profile="standard",
    )


def test_text_report_contains_evidence() -> None:
    report = sample_report()
    rendered = render_text(report)
    assert "401 -> 200" in rendered
    assert "wordlist:2" in rendered
    assert "one recoverable error" in rendered
    assert "scan stopped early: budget" in rendered
    assert render_scan(report, "text") == rendered


def test_json_and_sarif_reports_are_valid() -> None:
    report = sample_report()
    assert json.loads(render_scan(report, "json"))["summary"]["findings"] == 1
    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "JWT-WEAK-SECRET"
    assert json.loads(render_scan(report, "sarif"))["version"] == "2.1.0"


def test_sarif_uses_dedicated_rule_for_algorithm_mutations() -> None:
    finding = Finding(
        target="https://example.test",
        endpoint="/admin",
        method="GET",
        baseline_status=401,
        authenticated_status=200,
        algorithm="null",
        header_variant="null-alg",
        payload={"sub": "admin"},
        candidate_label="null-algorithm",
        vulnerability_class="algorithm-manipulation",
    )
    report = ScanReport.create(targets_scanned=1, requests_sent=3, findings=[finding])
    sarif = json.loads(render_sarif(report))
    assert sarif["runs"][0]["results"][0]["ruleId"] == "JWT-ALG-MANIPULATION"


def test_inspection_text_json_and_sarif_renderers() -> None:
    result = inspect_token(encode_unsigned({"sub": "admin"}))
    result["verification"] = {
        "status": "failed",
        "source": "jwks:jwks.json",
        "algorithm": "none",
        "kid": None,
        "matched_kid": None,
        "detail": "Cannot verify signature of an unsigned token.",
    }
    text = render_inspection(result, "text", explain=True)
    assert "signature verification: failed" in text
    assert "references:" in text
    assert "remediation:" in text

    parsed_json = json.loads(render_inspection(result, "json"))
    assert parsed_json["summary"]["algorithm"] == "none"

    sarif = json.loads(render_inspection(result, "sarif", artifact_uri="token.jwt"))
    assert sarif["version"] == "2.1.0"
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "JWT001" in rule_ids
    assert "JWT-SIGNATURE-VERIFICATION" in rule_ids
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ] == ("token.jwt")
    assert render_inspection_sarif(result, artifact_uri="token.jwt") == render_inspection(
        result, "sarif", artifact_uri="token.jwt"
    )
