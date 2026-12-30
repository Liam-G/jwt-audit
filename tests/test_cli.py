from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import jwt
import pytest

from jwt_audit import cli
from jwt_audit.models import Finding, ScanReport
from jwt_audit.tokens import encode_unsigned


def test_scan_requires_authorization_acknowledgement() -> None:
    assert cli.run(["scan", "--target", "https://example.test"]) == 1


class FakeScanner:
    last_init: dict[str, Any] = {}
    last_scan: dict[str, Any] = {}
    findings: list[Finding] = []

    def __init__(self, **kwargs: Any) -> None:
        FakeScanner.last_init = kwargs

    def scan(self, **kwargs: Any) -> ScanReport:
        FakeScanner.last_scan = kwargs
        if kwargs.get("progress") is not None:
            pass
        if FakeScanner.last_init.get("progress") is not None:
            FakeScanner.last_init["progress"]("scanning")
        return ScanReport.create(
            targets_scanned=1,
            endpoints_tested=38,
            protected_endpoints=len(FakeScanner.findings),
            requests_sent=38,
            findings=list(FakeScanner.findings),
            profile=kwargs.get("profile", "standard"),
        )


def test_standard_scan_uses_defaults(monkeypatch: Any, capsys: Any) -> None:
    FakeScanner.findings = []
    monkeypatch.setattr(cli, "Scanner", FakeScanner)
    result = cli.run(
        [
            "scan",
            "--target",
            "https://example.test",
            "--format",
            "json",
            "--acknowledge-authorization",
            cli.AUTHORIZATION_ACK,
        ]
    )
    assert result == 0
    assert '"profile": "standard"' in capsys.readouterr().out


def test_scan_full_options_and_exit_code_2_with_findings(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    FakeScanner.findings = [
        Finding(
            target="https://example.test",
            endpoint="/admin",
            method="GET",
            baseline_status=401,
            authenticated_status=200,
            algorithm="HS256",
            header_variant="alg-first",
            payload={"sub": "admin"},
            candidate_label="secrets.txt:1",
        )
    ]
    monkeypatch.setattr(cli, "Scanner", FakeScanner)

    openapi = tmp_path / "openapi.json"
    openapi.write_text(json.dumps({"paths": {"/api/orders": {}}}), encoding="utf-8")
    fuzz_words = tmp_path / "words.txt"
    fuzz_words.write_text("# comment\n\nstatus\n", encoding="utf-8")
    confusion_key = tmp_path / "pub.pem"
    confusion_key.write_text("-----BEGIN PUBLIC KEY-----\nTEST\n", encoding="utf-8")
    payload_file = tmp_path / "payloads.json"
    payload_file.write_text(json.dumps({"role": "staff"}), encoding="utf-8")
    base_token = tmp_path / "base.jwt"
    base_token.write_text(encode_unsigned({"sub": "base-user"}), encoding="utf-8")
    report_out = tmp_path / "report.json"

    result = cli.run(
        [
            "scan",
            "--target",
            "https://example.test",
            "--endpoint-pack",
            "admin",
            "--openapi",
            str(openapi),
            "--fuzz",
            "--fuzz-wordlist",
            str(fuzz_words),
            "--confusion-key",
            str(confusion_key),
            "--payload-file",
            str(payload_file),
            "--base-token-file",
            str(base_token),
            "--claim",
            "tenant_id=7",
            "--quiet",
            "--format",
            "json",
            "--output",
            str(report_out),
            "--acknowledge-authorization",
            cli.AUTHORIZATION_ACK,
        ]
    )
    assert result == 2
    assert report_out.exists()
    assert "Report written to" in capsys.readouterr().out
    assert "/api/orders" in FakeScanner.last_scan["endpoints"]
    assert any(p.get("tenant_id") == 7 for p in FakeScanner.last_scan["payloads"])
    FakeScanner.findings = []


def test_scan_handles_errors_and_unwritable_output(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    # Missing file triggers error exit 1
    assert (
        cli.run(
            [
                "scan",
                "--target",
                "https://example.test",
                "--secret-file",
                str(tmp_path / "does-not-exist.txt"),
                "--acknowledge-authorization",
                cli.AUTHORIZATION_ACK,
            ]
        )
        == 1
    )
    assert "error:" in capsys.readouterr().err

    # Unwritable output path (directory) returns 1
    FakeScanner.findings = []
    monkeypatch.setattr(cli, "Scanner", FakeScanner)
    assert (
        cli.run(
            [
                "scan",
                "--target",
                "https://example.test",
                "--output",
                str(tmp_path),
                "--acknowledge-authorization",
                cli.AUTHORIZATION_ACK,
            ]
        )
        == 1
    )
    assert "could not write report" in capsys.readouterr().err


def test_header_parser() -> None:
    assert cli._parse_headers(["X-API-Key: value"]) == {"X-API-Key": "value"}
    for invalid in ("invalid", ": value"):
        with pytest.raises(cli.ConfigurationError):
            cli._parse_headers([invalid])


def test_claim_parser_handles_json_types_and_errors() -> None:
    assert cli._parse_claims(["admin=true", "sub=1", 'roles=["admin"]']) == {
        "admin": True,
        "sub": 1,
        "roles": ["admin"],
    }
    for invalid in ("missing-separator", "=true", "sub=not-json"):
        with pytest.raises(cli.ConfigurationError):
            cli._parse_claims([invalid])


def test_dry_run_prints_fuzzed_bounded_plan(capsys: Any) -> None:
    result = cli.run(
        [
            "scan",
            "--target",
            "https://example.test",
            "--profile",
            "safe",
            "--secret-file",
            "/dev/null",
            "--common-secrets",
            "--no-builtin-endpoints",
            "--fuzz-template",
            "/api/FUZZ",
            "--max-endpoints",
            "20",
            "--dry-run",
            "--format",
            "json",
            "--acknowledge-authorization",
            cli.AUTHORIZATION_ACK,
        ]
    )
    assert result == 0
    output = capsys.readouterr().out
    assert '"dry_run": true' in output
    assert '"endpoints_per_target": 11' in output


def test_dry_run_text_and_validation_errors(capsys: Any) -> None:
    result = cli.run(
        [
            "scan",
            "--target",
            "https://example.test",
            "--endpoint",
            "/me",
            "--profile",
            "safe",
            "--common-secrets",
            "--dry-run",
            "--format",
            "text",
            "--acknowledge-authorization",
            cli.AUTHORIZATION_ACK,
        ]
    )
    assert result == 0
    assert "jwt-audit dry-run plan" in capsys.readouterr().out

    # SARIF dry run rejected
    assert (
        cli.run(
            [
                "scan",
                "--target",
                "https://example.test",
                "--endpoint",
                "/me",
                "--profile",
                "safe",
                "--common-secrets",
                "--dry-run",
                "--format",
                "sarif",
                "--acknowledge-authorization",
                cli.AUTHORIZATION_ACK,
            ]
        )
        == 1
    )

    # No target, no endpoint, max_endpoints exceeded, no payloads, no secrets
    for extra in (
        ["--endpoint", "/me", "--common-secrets"],
        ["--target", "https://example.test", "--profile", "safe", "--common-secrets"],
        [
            "--target",
            "https://example.test",
            "--endpoint",
            "/a",
            "--endpoint",
            "/b",
            "--max-endpoints",
            "1",
            "--profile",
            "safe",
            "--common-secrets",
        ],
        [
            "--target",
            "https://example.test",
            "--endpoint",
            "/a",
            "--profile",
            "safe",
            "--no-builtin-payloads",
            "--common-secrets",
        ],
        ["--target", "https://example.test", "--endpoint", "/a", "--profile", "safe"],
    ):
        assert (
            cli.run(
                [
                    "scan",
                    *extra,
                    "--dry-run",
                    "--acknowledge-authorization",
                    cli.AUTHORIZATION_ACK,
                ]
            )
            == 1
        )


def test_dry_run_supports_keyless_attack_families(capsys: Any) -> None:
    result = cli.run(
        [
            "scan",
            "--target",
            "https://example.test",
            "--endpoint",
            "/me",
            "--profile",
            "safe",
            "--no-common-secrets",
            "--include-key-edge-cases",
            "--include-algorithm-mutations",
            "--dry-run",
            "--format",
            "json",
            "--acknowledge-authorization",
            cli.AUTHORIZATION_ACK,
        ]
    )
    assert result == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["candidate_tokens_uncapped"] == 22


def test_inspect_command_reads_token_file_and_stdin(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    token_file = tmp_path / "token.txt"
    token_file.write_text(encode_unsigned({"sub": "test"}), encoding="utf-8")
    assert cli.run(["inspect", "--token-file", str(token_file), "--format", "json"]) == 2
    assert '"JWT001"' in capsys.readouterr().out

    # Stdin + text + explain
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO(encode_unsigned({"sub": "test"})))
    assert cli.run(["inspect", "--explain", "--format", "text"]) == 2
    out = capsys.readouterr().out
    assert "remediation:" in out

    # Invalid token returns 1
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO("not-a-jwt"))
    assert cli.run(["inspect"]) == 1
    assert "error:" in capsys.readouterr().err


def test_inspect_command_with_jwks_key_and_sarif(tmp_path: Path, capsys: Any) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = "k1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"

    import time

    now = int(time.time())
    token = jwt.encode(
        {
            "iss": "https://issuer.example.test",
            "aud": "https://api.example.test",
            "sub": "u1",
            "iat": now - 5,
            "nbf": now - 5,
            "exp": now + 600,
            "jti": "id-1",
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "k1", "typ": "at+jwt"},
    )
    token_file = tmp_path / "clean.jwt"
    token_file.write_text(token, encoding="utf-8")
    jwks_file = tmp_path / "jwks.json"
    jwks_file.write_text(json.dumps({"keys": [jwk_dict]}), encoding="utf-8")
    pem_file = tmp_path / "pub.pem"
    pem_file.write_bytes(public_pem)
    sarif_file = tmp_path / "out.sarif"

    # Clean token + valid JWKS -> exit 0
    rc = cli.run(
        [
            "inspect",
            "--token-file",
            str(token_file),
            "--jwks",
            str(jwks_file),
            "--require-asymmetric",
            "--strict",
            "--expected-typ",
            "at+jwt",
            "--format",
            "sarif",
            "--output",
            str(sarif_file),
        ]
    )
    assert rc == 0
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"] == []

    # Valid PEM key -> exit 0
    assert cli.run(["inspect", "--token-file", str(token_file), "--key", str(pem_file)]) == 0
    assert "signature verification: verified" in capsys.readouterr().out

    # Tampered token with JWKS -> exit 2 even when payload claims are clean
    tampered_file = tmp_path / "tampered.jwt"
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    tampered_file.write_text(tampered, encoding="utf-8")
    assert (
        cli.run(
            [
                "inspect",
                "--token-file",
                str(tampered_file),
                "--jwks",
                str(jwks_file),
                "--format",
                "sarif",
            ]
        )
        == 2
    )
    assert "JWT-SIGNATURE-VERIFICATION" in capsys.readouterr().out

    # Unwritable output path returns 1
    assert cli.run(["inspect", "--token-file", str(token_file), "--output", str(tmp_path)]) == 1


def test_rules_and_explain_commands(capsys: Any) -> None:
    assert cli.run(["rules"]) == 0
    text_out = capsys.readouterr().out
    assert "JWT001" in text_out and "JWT014" in text_out

    assert cli.run(["rules", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["rules"]) == 14

    assert cli.run(["explain", "jwt011"]) == 0
    explain_out = capsys.readouterr().out
    assert "JWT011" in explain_out and "RFC 7515 §4.1.11" in explain_out

    assert cli.run(["explain", "JWT014", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["id"] == "JWT014"

    assert cli.run(["explain", "JWT999"]) == 1
    assert "unknown rule ID" in capsys.readouterr().err
