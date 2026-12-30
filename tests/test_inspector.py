from __future__ import annotations

import base64
import datetime
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jwt
import pytest

from jwt_audit import inspector
from jwt_audit.inspector import inspect_token
from jwt_audit.rules import (
    RULES,
    get_rule,
    list_rules,
    render_rule_explanation,
    render_rules,
)
from jwt_audit.tokens import SecretCandidate, encode_unsigned

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import rsa


def _make_raw_jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "sig") -> str:
    def b64(data: dict[str, Any]) -> str:
        raw = json.dumps(data, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{b64(header)}.{b64(payload)}.{sig}"


def _clean_payload(now: int = 1_700_000_000) -> dict[str, Any]:
    return {
        "iss": "https://issuer.example.test",
        "aud": "https://api.example.test",
        "sub": "user-123",
        "iat": now - 10,
        "nbf": now - 10,
        "exp": now + 600,
        "jti": "tok-001",
    }


def _generate_rsa_pair() -> tuple[rsa.RSAPrivateKey, bytes, dict[str, Any]]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = "rsa-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, public_pem, jwk_dict


def _generate_self_signed_cert(private_key: rsa.RSAPrivateKey) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "jwt-audit.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(private_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_inspector_finds_unsigned_missing_claims() -> None:
    result = inspect_token(encode_unsigned({"sub": "admin"}))
    identifiers = {issue["id"] for issue in result["issues"]}
    assert {"JWT001", "JWT002", "JWT004", "JWT005"}.issubset(identifiers)


def test_inspector_clean_token_has_zero_issues() -> None:
    now = 1_700_000_000
    token = jwt.encode(
        _clean_payload(now),
        "a-sufficiently-long-test-signing-key-32bytes",
        algorithm="HS256",
        headers={"typ": "JWT"},
    )
    result = inspect_token(token, strict=True, expected_typ="JWT", now=now)
    assert result["issues"] == []
    assert result["summary"]["highest_severity"] == "none"


def test_inspector_verifies_candidate_secret_without_returning_it() -> None:
    token = jwt.encode({"sub": "test", "exp": 9_999_999_999}, "weak", algorithm="HS256")
    result = inspect_token(
        token,
        (SecretCandidate("wrong", "wordlist:1"), SecretCandidate("weak", "wordlist:2")),
    )
    assert result["matched_candidate"] == {"label": "wordlist:2"}
    assert "weak" not in str(result)


def test_inspector_rejects_non_jwt_and_flags_long_sensitive_payload() -> None:
    with pytest.raises(ValueError):
        inspect_token("not-a-jwt")
    with pytest.raises(ValueError):
        inspect_token("bad.bad.bad")
    with pytest.raises(ValueError):
        inspect_token("a.b.c", clock_skew=-1)
    token = jwt.encode(
        {"iat": 1, "exp": 90_000, "password": "example"},
        "strong-enough-for-test-only",
        algorithm="HS256",
    )
    identifiers = {issue["id"] for issue in inspect_token(token)["issues"]}
    assert {"JWT003", "JWT006"}.issubset(identifiers)


def test_inspector_flags_key_selection_headers() -> None:
    token = jwt.encode(
        {"sub": "test"},
        "strong-enough-for-test-only",
        algorithm="HS256",
        headers={"jku": "https://example.test/jwks", "jwk": {"kty": "oct"}, "kid": "../key"},
    )
    identifiers = {issue["id"] for issue in inspect_token(token)["issues"]}
    assert {"JWT008", "JWT009", "JWT010"}.issubset(identifiers)


def test_jwt011_crit_header_checks() -> None:
    now = 1_700_000_000
    payload = _clean_payload(now)

    # Non-list crit
    res_non_list = inspect_token(_make_raw_jwt({"alg": "RS256", "crit": "exp"}, payload), now=now)
    assert any(i["id"] == "JWT011" and "array" in i["detail"] for i in res_non_list["issues"])

    # Empty crit
    res_empty = inspect_token(_make_raw_jwt({"alg": "RS256", "crit": []}, payload), now=now)
    assert any(i["id"] == "JWT011" and "empty" in i["detail"] for i in res_empty["issues"])

    # Missing header, reserved header, duplicate, invalid item, unknown extension
    res_bad = inspect_token(
        _make_raw_jwt(
            {"alg": "RS256", "crit": ["", "alg", "x-missing", "x-ext", "x-ext"], "x-ext": True},
            payload,
        ),
        now=now,
    )
    jwt011 = [i for i in res_bad["issues"] if i["id"] == "JWT011"]
    assert len(jwt011) == 1
    for snippet in ("non-string", "duplicate", "standard JOSE", "absent", "unsupported"):
        assert snippet in jwt011[0]["detail"]

    # Supported crit extension present in header passes cleanly
    res_ok = inspect_token(
        _make_raw_jwt({"alg": "RS256", "typ": "JWT", "crit": ["b64"], "b64": True}, payload),
        supported_crit=("b64",),
        now=now,
    )
    assert not any(i["id"] == "JWT011" for i in res_ok["issues"])


def test_jwt012_timestamp_sanity() -> None:
    now = 1_700_000_000
    # Future iat beyond clock skew
    future_payload = {**_clean_payload(now), "iat": now + 600, "exp": now + 1200}
    res_future = inspect_token(_make_raw_jwt({"alg": "RS256"}, future_payload), now=now)
    assert any(i["id"] == "JWT012" and "in the future" in i["detail"] for i in res_future["issues"])

    # exp <= nbf and exp <= iat
    inverted_payload = {**_clean_payload(now), "iat": now - 10, "nbf": now + 100, "exp": now - 20}
    res_inv = inspect_token(_make_raw_jwt({"alg": "RS256"}, inverted_payload), now=now)
    jwt012 = [i for i in res_inv["issues"] if i["id"] == "JWT012"]
    assert len(jwt012) == 1
    assert "nbf" in jwt012[0]["detail"] and "iat" in jwt012[0]["detail"]


def test_jwt013_weak_algorithm_asymmetric_and_jti() -> None:
    now = 1_700_000_000
    payload = _clean_payload(now)

    # Weak/deprecated RS1 and HS1
    for weak_alg in ("RS1", "HS1"):
        res = inspect_token(_make_raw_jwt({"alg": weak_alg}, payload), now=now)
        assert any(i["id"] == "JWT013" and i["severity"] == "high" for i in res["issues"])

    # Symmetric HS256 disallowed when require_asymmetric=True
    res_sym = inspect_token(
        _make_raw_jwt({"alg": "HS256"}, payload), require_asymmetric=True, now=now
    )
    assert any(
        i["id"] == "JWT013" and "--require-asymmetric" in i["detail"] for i in res_sym["issues"]
    )

    # Blank jti flagged in strict mode
    blank_jti = {**payload, "jti": "   "}
    res_jti = inspect_token(_make_raw_jwt({"alg": "RS256"}, blank_jti), strict=True, now=now)
    assert any(i["id"] == "JWT013" and "jti" in i["detail"] for i in res_jti["issues"])


def test_jwt014_typ_header_checks() -> None:
    now = 1_700_000_000
    payload = _clean_payload(now)

    # Malformed typ
    res_malformed = inspect_token(_make_raw_jwt({"alg": "RS256", "typ": ""}, payload), now=now)
    assert any(i["id"] == "JWT014" and "non-empty" in i["detail"] for i in res_malformed["issues"])

    # Expected typ mismatch and normalized application/at+jwt match
    res_mismatch = inspect_token(
        _make_raw_jwt({"alg": "RS256", "typ": "JWT"}, payload),
        expected_typ="at+jwt",
        now=now,
    )
    assert any(
        i["id"] == "JWT014" and "Expected typ" in i["detail"] for i in res_mismatch["issues"]
    )

    res_match = inspect_token(
        _make_raw_jwt({"alg": "RS256", "typ": "application/at+jwt"}, payload),
        expected_typ="at+jwt",
        now=now,
    )
    assert not any(i["id"] == "JWT014" for i in res_match["issues"])

    # Strict mode: missing typ and unrecognized typ
    res_missing = inspect_token(_make_raw_jwt({"alg": "RS256"}, payload), strict=True, now=now)
    assert any(i["id"] == "JWT014" and "Missing" in i["title"] for i in res_missing["issues"])

    res_unrec = inspect_token(
        _make_raw_jwt({"alg": "RS256", "typ": "custom+weird"}, payload),
        strict=True,
        now=now,
    )
    assert any(i["id"] == "JWT014" and "Unrecognized" in i["title"] for i in res_unrec["issues"])

    # Suspicious characters even outside strict mode
    res_susp = inspect_token(
        _make_raw_jwt({"alg": "RS256", "typ": "JWT bad value"}, payload), now=now
    )
    assert any(i["id"] == "JWT014" and "unexpected" in i["detail"] for i in res_susp["issues"])

    # at+jwt access token with nonce claim
    res_nonce = inspect_token(
        _make_raw_jwt({"alg": "RS256", "typ": "at+jwt"}, {**payload, "nonce": "abc"}),
        now=now,
    )
    assert any(i["id"] == "JWT014" and "nonce" in i["detail"] for i in res_nonce["issues"])


def test_offline_jwks_verification_rsa_ec_oct_and_failures(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import ec

    now = 1_700_000_000
    payload = _clean_payload(now)
    rsa_priv, _, rsa_jwk = _generate_rsa_pair()

    # EC key without kid
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(ec_priv.public_key()))

    # Symmetric oct key
    oct_secret = b"0123456789abcdef0123456789abcdef"
    oct_jwk = {
        "kty": "oct",
        "kid": "hmac-1",
        "alg": "HS256",
        "use": "sig",
        "k": base64.urlsafe_b64encode(oct_secret).rstrip(b"=").decode(),
    }

    jwks_path = tmp_path / "jwks.json"
    jwks_path.write_text(
        json.dumps({"keys": [rsa_jwk, ec_jwk, oct_jwk]}),
        encoding="utf-8",
    )

    # RS256 with matching kid succeeds
    rsa_token = jwt.encode(payload, rsa_priv, algorithm="RS256", headers={"kid": "rsa-1"})
    res_rsa = inspect_token(rsa_token, jwks_path=jwks_path, now=now)
    assert res_rsa["verification"]["status"] == "verified"
    assert res_rsa["verification"]["matched_kid"] == "rsa-1"

    # ES256 without kid succeeds
    ec_token = jwt.encode(payload, ec_priv, algorithm="ES256")
    res_ec = inspect_token(ec_token, jwks_path=jwks_path, now=now)
    assert res_ec["verification"]["status"] == "verified"

    # HS256 oct JWK succeeds
    oct_token = jwt.encode(payload, oct_secret, algorithm="HS256", headers={"kid": "hmac-1"})
    res_oct = inspect_token(oct_token, jwks_path=jwks_path, now=now)
    assert res_oct["verification"]["status"] == "verified"

    # Wrong kid fails
    wrong_kid_token = jwt.encode(payload, rsa_priv, algorithm="RS256", headers={"kid": "missing"})
    res_wrong_kid = inspect_token(wrong_kid_token, jwks_path=jwks_path, now=now)
    assert res_wrong_kid["verification"]["status"] == "failed"
    assert "matches kid" in res_wrong_kid["verification"]["detail"]

    # Tampered signature fails
    tampered = rsa_token[:-4] + ("AAAA" if not rsa_token.endswith("AAAA") else "BBBB")
    res_tampered = inspect_token(tampered, jwks_path=jwks_path, now=now)
    assert res_tampered["verification"]["status"] == "failed"

    # Unsigned token fails
    res_none = inspect_token(encode_unsigned(payload), jwks_path=jwks_path, now=now)
    assert res_none["verification"]["status"] == "failed"

    # Non-sig use, alg mismatch, kty mismatch, empty keys
    bad_jwks = tmp_path / "bad_jwks.json"
    bad_jwks.write_text(
        json.dumps(
            {
                "keys": [
                    {**rsa_jwk, "kid": "enc-key", "use": "enc"},
                    {**rsa_jwk, "kid": "alg-mismatch", "alg": "RS512"},
                    {**ec_jwk, "kid": "kty-mismatch"},
                ]
            }
        ),
        encoding="utf-8",
    )
    for kid_val, expected_text in (
        ("enc-key", "use"),
        ("alg-mismatch", "does not match"),
        ("kty-mismatch", "incompatible"),
    ):
        tok = jwt.encode(payload, rsa_priv, algorithm="RS256", headers={"kid": kid_val})
        res = inspect_token(tok, jwks_path=bad_jwks, now=now)
        assert res["verification"]["status"] == "failed"
        assert expected_text in res["verification"]["detail"]

    empty_jwks = tmp_path / "empty.json"
    empty_jwks.write_text('{"keys": []}', encoding="utf-8")
    assert inspect_token(rsa_token, jwks_path=empty_jwks, now=now)["verification"]["status"] == (
        "failed"
    )

    # Invalid JWKS file formats
    broken = tmp_path / "broken.json"
    broken.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JWKS"):
        inspect_token(rsa_token, jwks_path=broken, now=now)
    no_keys = tmp_path / "no_keys.json"
    no_keys.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="keys"):
        inspect_token(rsa_token, jwks_path=no_keys, now=now)


def test_offline_key_file_verification_and_guards(tmp_path: Path, monkeypatch: Any) -> None:
    pytest.importorskip("cryptography")
    now = 1_700_000_000
    payload = _clean_payload(now)
    rsa_priv, public_pem, _ = _generate_rsa_pair()
    cert_pem = _generate_self_signed_cert(rsa_priv)

    pem_path = tmp_path / "pub.pem"
    pem_path.write_bytes(public_pem)
    cert_path = tmp_path / "cert.pem"
    cert_path.write_bytes(cert_pem)
    bad_cert_path = tmp_path / "bad_cert.pem"
    bad_cert_path.write_bytes(
        b"-----BEGIN CERTIFICATE-----\nnot-valid\n-----END CERTIFICATE-----\n"
    )
    sym_path = tmp_path / "hmac.key"
    sym_secret = b"my-symmetric-key-for-verification-32b"
    sym_path.write_bytes(sym_secret)

    rsa_token = jwt.encode(payload, rsa_priv, algorithm="RS256")
    assert inspect_token(rsa_token, key_path=pem_path, now=now)["verification"]["status"] == (
        "verified"
    )
    assert inspect_token(rsa_token, key_path=cert_path, now=now)["verification"]["status"] == (
        "verified"
    )
    assert inspect_token(rsa_token, key_path=bad_cert_path, now=now)["verification"]["status"] == (
        "failed"
    )

    # Tampered signature fails
    tampered = rsa_token[:-4] + ("AAAA" if not rsa_token.endswith("AAAA") else "BBBB")
    assert inspect_token(tampered, key_path=pem_path, now=now)["verification"]["status"] == "failed"

    # Symmetric key verifies HS256; PEM public key REFUSES HS256 (algorithm confusion guard)
    hs_token = jwt.encode(payload, sym_secret, algorithm="HS256")
    assert inspect_token(hs_token, key_path=sym_path, now=now)["verification"]["status"] == (
        "verified"
    )
    refused = inspect_token(hs_token, key_path=pem_path, now=now)
    assert refused["verification"]["status"] == "failed"
    assert "Refused" in refused["verification"]["detail"]

    # Unsigned token fails
    assert (
        inspect_token(encode_unsigned(payload), key_path=pem_path, now=now)["verification"][
            "status"
        ]
        == "failed"
    )

    # Passing both jwks and key raises ValueError
    jwks_path = tmp_path / "jwks.json"
    jwks_path.write_text('{"keys": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="not both"):
        inspect_token(rsa_token, jwks_path=jwks_path, key_path=pem_path, now=now)

    # Graceful message when cryptography backend is unavailable
    monkeypatch.setattr(inspector, "jwt_has_crypto", False)
    unavail_key = inspect_token(rsa_token, key_path=pem_path, now=now)
    assert unavail_key["verification"]["status"] == "unavailable"
    assert "pip install 'cryptography>=42'" in unavail_key["verification"]["detail"]

    unavail_jwks = inspect_token(rsa_token, jwks_path=jwks_path, now=now)
    assert unavail_jwks["verification"]["status"] == "unavailable"
    assert "pip install 'cryptography>=42'" in unavail_jwks["verification"]["detail"]


def test_rules_catalog_and_explanations() -> None:
    rules = list_rules()
    assert len(rules) == 14
    assert [r.id for r in rules] == [f"JWT{i:03d}" for i in range(1, 15)]
    assert set(RULES) == {r.id for r in rules}

    rule = get_rule("jwt011")
    assert rule.id == "JWT011"
    assert "RFC 7515 §4.1.11" in rule.references

    with pytest.raises(ValueError, match="unknown rule ID"):
        get_rule("JWT999")

    assert "JWT014" in render_rules("text")
    assert len(json.loads(render_rules("json"))["rules"]) == 14
    assert "remediation:" in render_rule_explanation(rule, "text")
    assert json.loads(render_rule_explanation(rule, "json"))["id"] == "JWT011"

    explained = inspect_token(encode_unsigned({"sub": "a"}), include_explanations=True)
    assert all("references" in issue and "remediation" in issue for issue in explained["issues"])
