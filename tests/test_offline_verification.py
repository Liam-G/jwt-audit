"""Regression tests for offline signature verification and hostile inspection input."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from offline_helpers import (
    CLEAN,
    HMAC_KEY,
    NOW,
    b64,
    hs256,
    issue_ids,
    make_token,
    oct_jwk,
    write_jwks,
)

from jwt_audit import cli
from jwt_audit.inspector import inspect_token
from jwt_audit.reporting import render_inspection
from jwt_audit.tokens import SecretCandidate

FAR_FUTURE = 4_000_000_000  # later than the real clock, which PyJWT consults


@pytest.fixture(scope="module")
def rsa_material() -> dict[str, Any]:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.private_numbers()

    def integer(value: int) -> str:
        return b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))

    public_jwk = {
        "kty": "RSA",
        "kid": "k1",
        "n": integer(numbers.public_numbers.n),
        "e": integer(numbers.public_numbers.e),
    }
    return {
        "sign": lambda data: private.sign(data, padding.PKCS1v15(), hashes.SHA256()),
        "public_jwk": public_jwk,
        "private_jwk": {
            **public_jwk,
            "d": integer(numbers.d),
            "p": integer(numbers.p),
            "q": integer(numbers.q),
            "dp": integer(numbers.dmp1),
            "dq": integer(numbers.dmq1),
            "qi": integer(numbers.iqmp),
        },
        "public_pem": private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        "public_der": private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        "pkcs1_der": private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.PKCS1
        ),
        "private_pem": private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    }


def verify_both(
    tmp_path: Path, material: dict[str, Any], header: dict[str, Any], payload: dict[str, Any]
) -> list[dict[str, Any]]:
    token = make_token({"alg": "RS256", "typ": "JWT", **header}, payload, material["sign"])
    jwks = write_jwks(tmp_path / "jwks.json", material["public_jwk"])
    pem = tmp_path / "key.pem"
    pem.write_bytes(material["public_pem"])
    return [
        inspect_token(token, now=NOW, supported_crit=("x-ext",), **source)["verification"]
        for source in ({"jwks_path": jwks}, {"key_path": pem})
    ]


# --- finding 1: key material must never reach a report -------------------------------------------


@pytest.mark.parametrize("algorithm", ["XX", "Ed25519", "foo", "HS999", "RS999"])
@pytest.mark.parametrize("output_format", ["text", "json", "sarif"])
def test_unsupported_algorithm_never_prints_jwks_secrets(
    tmp_path: Path, algorithm: str, output_format: str
) -> None:
    private_like = {"kty": "RSA", "n": "bW9k", "e": "AQAB", "d": "UFJJVkFURS1FWFBPTkVOVA"}
    jwks = write_jwks(tmp_path / "jwks.json", oct_jwk(), private_like)
    token = make_token({"alg": algorithm, "typ": "JWT"}, CLEAN, hs256(HMAC_KEY))
    result = inspect_token(token, jwks_path=jwks, now=NOW)
    assert result["verification"]["status"] == "unsupported"
    rendered = render_inspection(result, output_format)
    assert b64(HMAC_KEY) not in rendered
    assert private_like["d"] not in rendered


@pytest.mark.parametrize("field", ["alg", "use", "kty"])
def test_malformed_jwk_fields_are_not_echoed(tmp_path: Path, field: str) -> None:
    jwks = write_jwks(tmp_path / "jwks.json", {**oct_jwk(), field: {"k": b64(HMAC_KEY)}})
    token = make_token({"alg": "HS256", "typ": "JWT"}, CLEAN, hs256(HMAC_KEY))
    result = inspect_token(token, jwks_path=jwks, now=NOW)
    assert result["verification"]["status"] == "failed"
    assert b64(HMAC_KEY) not in json.dumps(result)


# --- finding 3: a requested verification that did not succeed is never clean ----------------------


def test_unsupported_verification_is_nonzero_and_in_sarif(tmp_path: Path, capsys: Any) -> None:
    now_payload = {**CLEAN, "iat": 1, "exp": 100}
    token_file = tmp_path / "t.jwt"
    token_file.write_text(make_token({"alg": "XX", "typ": "JWT"}, now_payload, hs256(HMAC_KEY)))
    jwks = write_jwks(tmp_path / "jwks.json", oct_jwk())
    arguments = ["inspect", "--token-file", str(token_file), "--jwks", str(jwks)]
    assert cli.run([*arguments, "--format", "sarif"]) == 2
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert [item["ruleId"] for item in results] == ["JWT-SIGNATURE-VERIFICATION"]
    assert results[0]["level"] == "error"


def test_sarif_locations_have_a_region(tmp_path: Path) -> None:
    jwks = write_jwks(tmp_path / "jwks.json", oct_jwk())
    token = make_token({"alg": "none", "typ": "JWT"}, CLEAN, lambda _: b"")
    sarif = json.loads(
        render_inspection(inspect_token(token, jwks_path=jwks, now=NOW), "sarif", artifact_uri="t")
    )
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    for item in results:
        assert item["locations"][0]["physicalLocation"]["region"] == {"startLine": 1}


# --- finding 6: the verdict is about the signature, nothing else ---------------------------------


@pytest.mark.parametrize(
    ("header", "claims"),
    [
        ({}, {"sub": 123}),
        ({}, {"jti": 7}),
        ({}, {"iat": "yesterday"}),
        ({}, {"nbf": FAR_FUTURE}),
        ({"crit": ["x-ext"], "x-ext": 1}, {}),
    ],
)
def test_valid_signature_is_verified_whatever_the_claims(
    tmp_path: Path, rsa_material: dict[str, Any], header: dict[str, Any], claims: dict[str, Any]
) -> None:
    for verification in verify_both(tmp_path, rsa_material, header, {**CLEAN, **claims}):
        assert verification["status"] == "verified", verification["detail"]


@pytest.mark.parametrize("kid", [123, None, ["k1"], True])
def test_non_string_kid_is_rejected(tmp_path: Path, rsa_material: dict[str, Any], kid: Any) -> None:
    for verification in verify_both(tmp_path, rsa_material, {"kid": kid}, CLEAN):
        assert verification["status"] == "failed"
        assert "kid" in verification["detail"]
        assert verification["matched_kid"] is None


def test_non_string_kid_is_reported_without_a_key() -> None:
    token = make_token({"alg": "HS256", "typ": "JWT", "kid": 5}, CLEAN, hs256(HMAC_KEY))
    assert "JWT010" in issue_ids(inspect_token(token, now=NOW))


def test_ec_curve_must_match_the_algorithm(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    for curve, name, size, expected in (
        (ec.SECP256R1(), "P-256", 32, "verified"),
        (ec.SECP384R1(), "P-384", 48, "failed"),
    ):
        private = ec.generate_private_key(curve)
        numbers = private.public_key().public_numbers()

        def sign(data: bytes, key: Any = private, width: int = size) -> bytes:
            r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
            return bytes(r.to_bytes(width, "big") + s.to_bytes(width, "big"))

        token = make_token({"alg": "ES256", "typ": "JWT"}, CLEAN, sign)
        jwks = write_jwks(
            tmp_path / "jwks.json",
            {
                "kty": "EC",
                "crv": name,
                "x": b64(numbers.x.to_bytes(size, "big")),
                "y": b64(numbers.y.to_bytes(size, "big")),
            },
        )
        pem = tmp_path / "ec.pem"
        pem.write_bytes(
            private.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        for source in ({"jwks_path": jwks}, {"key_path": pem}):
            status = inspect_token(token, now=NOW, **source)["verification"]["status"]
            assert status == expected, (name, source)


@pytest.mark.parametrize("encoding", ["public_pem", "public_der", "pkcs1_der", "private_pem"])
def test_hs256_refuses_asymmetric_key_files(
    tmp_path: Path, rsa_material: dict[str, Any], encoding: str
) -> None:
    key = tmp_path / "key"
    key.write_bytes(rsa_material[encoding])
    token = make_token({"alg": "HS256", "typ": "JWT"}, CLEAN, hs256(rsa_material[encoding]))
    verification = inspect_token(token, key_path=key, now=NOW)["verification"]
    assert verification["status"] == "failed"
    assert "Refused" in verification["detail"]


def test_empty_hmac_key_never_verifies(tmp_path: Path) -> None:
    token = make_token({"alg": "HS256", "typ": "JWT"}, CLEAN, hs256(b""))
    key = tmp_path / "empty.key"
    key.write_bytes(b"")
    jwks = write_jwks(tmp_path / "jwks.json", {"kty": "oct", "k": ""})
    assert inspect_token(token, key_path=key, now=NOW)["verification"]["status"] == "failed"
    assert inspect_token(token, jwks_path=jwks, now=NOW)["verification"]["status"] == "failed"


@pytest.mark.parametrize(
    ("header", "claims"),
    [
        ({}, {"sub": 1}),
        ({}, {"nbf": FAR_FUTURE}),
        ({}, {"iat": FAR_FUTURE, "exp": FAR_FUTURE + 60}),
        ({"kid": 5}, {}),
        ({"crit": ["x-ext"], "x-ext": 1}, {}),
    ],
)
def test_weak_secret_is_found_whatever_the_claims(
    header: dict[str, Any], claims: dict[str, Any]
) -> None:
    token = make_token(
        {"alg": "HS256", "typ": "JWT", **header}, {**CLEAN, **claims}, hs256(b"changeme")
    )
    result = inspect_token(token, (SecretCandidate("changeme", "list:1"),), now=NOW)
    assert "JWT007" in issue_ids(result)
    assert result["matched_candidate"] == {"label": "list:1"}


# --- finding 8: malformed keys and tokens are errors, not tracebacks -----------------------------


def test_private_keys_verify_with_their_public_half(
    tmp_path: Path, rsa_material: dict[str, Any]
) -> None:
    token = make_token({"alg": "RS256", "typ": "JWT"}, CLEAN, rsa_material["sign"])
    pem = tmp_path / "private.pem"
    pem.write_bytes(rsa_material["private_pem"])
    jwks = write_jwks(tmp_path / "jwks.json", rsa_material["private_jwk"])
    for source in ({"key_path": pem}, {"jwks_path": jwks}):
        result = inspect_token(token, now=NOW, **source)
        assert result["verification"]["status"] == "verified"
        assert rsa_material["private_jwk"]["d"] not in json.dumps(result)


@pytest.mark.parametrize("secret", [{}, {"k": 5}, {"k": None}, {"k": "é"}, {"k": "+/+/"}])
def test_malformed_oct_entry_does_not_hide_a_good_key(
    tmp_path: Path, secret: dict[str, Any]
) -> None:
    token = make_token({"alg": "HS256", "typ": "JWT"}, CLEAN, hs256(HMAC_KEY))
    bad = {"kty": "oct", **secret}
    only_bad = write_jwks(tmp_path / "bad.json", bad)
    assert inspect_token(token, jwks_path=only_bad, now=NOW)["verification"]["status"] == "failed"
    mixed = write_jwks(tmp_path / "mixed.json", bad, oct_jwk())
    assert inspect_token(token, jwks_path=mixed, now=NOW)["verification"]["status"] == "verified"


@pytest.mark.parametrize(
    ("original", "replacement"),
    [("a003020102", "a003020107"), ("06082a8648ce3d030107", "06082a8648ce3d030177")],
    ids=["x509-version", "unknown-curve"],
)
def test_hostile_certificate_is_a_failed_verification(
    tmp_path: Path, original: str, replacement: str
) -> None:
    pytest.importorskip("cryptography")
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    der = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(5)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3650))
        .sign(private, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    assert bytes.fromhex(original) in der
    der = der.replace(bytes.fromhex(original), bytes.fromhex(replacement), 1)
    pem = tmp_path / "cert.pem"
    pem.write_text(
        "-----BEGIN CERTIFICATE-----\n"
        f"{base64.encodebytes(der).decode()}-----END CERTIFICATE-----\n",
        encoding="ascii",
    )
    token = make_token({"alg": "ES256", "typ": "JWT"}, CLEAN, lambda _: b"\x01" * 64)
    assert inspect_token(token, key_path=pem, now=NOW)["verification"]["status"] == "failed"


def test_deeply_nested_json_is_a_clean_error(tmp_path: Path) -> None:
    nested = "[" * 200_000 + "]" * 200_000
    payload = b64(('{"a":' + nested + "}").encode())
    token = f"{b64(b'{}')}.{payload}."
    with pytest.raises(ValueError, match="invalid JWT payload"):
        inspect_token(token, now=NOW)
    jwks = tmp_path / "deep.json"
    jwks.write_text('{"keys":' + nested + "}", encoding="utf-8")
    good = make_token({"alg": "HS256", "typ": "JWT"}, CLEAN, hs256(HMAC_KEY))
    with pytest.raises(ValueError, match="invalid JWKS"):
        inspect_token(good, jwks_path=jwks, now=NOW)


def test_accepted_nesting_can_always_be_rendered() -> None:
    for depth, accepted in ((50, True), (900, False)):
        body = '{"a":' + "[" * depth + "]" * depth + "}"
        token = f"{b64(b'{}')}.{b64(body.encode())}."
        if accepted:
            render_inspection(inspect_token(token, now=NOW), "json")
        else:
            with pytest.raises(ValueError, match="nested too deeply"):
                inspect_token(token, now=NOW)


def test_extreme_numbers_do_not_crash() -> None:
    token = make_token(
        {"alg": "HS256", "typ": "JWT"}, {**CLEAN, "iat": 1.5, "exp": 10**400}, hs256(HMAC_KEY)
    )
    assert issue_ids(inspect_token(token, now=NOW)) == ["JWT003"]
    with pytest.raises(ValueError, match="clock_skew"):
        inspect_token(token, clock_skew=10**400, now=float(NOW))


# --- low findings --------------------------------------------------------------------------------


def test_key_file_does_not_claim_a_kid_match(tmp_path: Path) -> None:
    key = tmp_path / "hmac.key"
    key.write_bytes(HMAC_KEY)
    token = make_token(
        {"alg": "HS256", "typ": "JWT", "kid": "never-checked"}, CLEAN, hs256(HMAC_KEY)
    )
    verification = inspect_token(token, key_path=key, now=NOW)["verification"]
    assert verification["status"] == "verified"
    assert verification["kid"] == "never-checked"
    assert verification["matched_kid"] is None


@pytest.mark.parametrize("junk", ["%%%!!", "!!!!", "ab+/", "YWJj====", "YQ==", "A", "é"])
@pytest.mark.parametrize("position", [0, 1, 2])
def test_segments_must_be_unpadded_base64url(junk: str, position: int) -> None:
    parts = make_token({"alg": "HS256", "typ": "JWT"}, CLEAN, hs256(HMAC_KEY)).split(".")
    parts[position] = junk + parts[position] if position < 2 and len(junk) == 4 else junk
    label = ("header", "payload", "signature")[position]
    with pytest.raises(ValueError, match=f"invalid JWT {label}"):
        inspect_token(".".join(parts), now=NOW)


@pytest.mark.parametrize("claim", ["iat", "nbf", "exp"])
@pytest.mark.parametrize("value", ["1700000000", True, None, [], 1e999])
def test_dates_must_be_json_numbers(claim: str, value: Any) -> None:
    token = make_token(
        {"alg": "HS256", "typ": "JWT"}, {**CLEAN, claim: value}, hs256(HMAC_KEY)
    ).split(".")
    # json.dumps writes infinity as a non-standard literal; spell it as an overflowing number.
    body = json.dumps({**CLEAN, claim: value}).replace("Infinity", "1e999")
    issues = inspect_token(f"{token[0]}.{b64(body.encode())}.{token[2]}", now=NOW)["issues"]
    details = [issue["detail"] for issue in issues if issue["id"] == "JWT012"]
    assert len(details) == 1
    assert f"{claim} must be a finite JSON number" in details[0]


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_non_json_number_literals_are_rejected(literal: str) -> None:
    header = b64(b'{"alg":"HS256"}')
    payload = b64(('{"exp":' + literal + "}").encode())
    with pytest.raises(ValueError, match="invalid JWT payload"):
        inspect_token(f"{header}.{payload}.", now=NOW)


@pytest.mark.parametrize("typ", ["vc+jwt", "statuslist+jwt", "client-authentication+jwt"])
def test_strict_accepts_registered_jwt_media_types(typ: str) -> None:
    token = make_token({"alg": "HS256", "typ": typ}, CLEAN, hs256(HMAC_KEY))
    assert issue_ids(inspect_token(token, strict=True, now=NOW)) == []


def test_text_report_escapes_untrusted_header_values() -> None:
    hostile = "\x1b[2Jspoof\n[LOW] fake\ud800"
    token = make_token({"alg": hostile, "typ": "JWT", "crit": [hostile]}, CLEAN, hs256(HMAC_KEY))
    text = render_inspection(inspect_token(token, now=NOW), "text")
    text.encode("utf-8")
    assert "\x1b" not in text
    assert "\n[LOW] fake" not in text


# --- finding 9: jti is optional ------------------------------------------------------------------


def test_missing_jti_is_only_reported_in_strict_mode() -> None:
    claims = {key: value for key, value in CLEAN.items() if key != "jti"}
    token = make_token({"alg": "HS256", "typ": "JWT"}, claims, hs256(HMAC_KEY))
    assert issue_ids(inspect_token(token, now=NOW)) == []
    assert issue_ids(inspect_token(token, strict=True, now=NOW)) == ["JWT013"]


# --- finding 15: --expected-typ must not switch off other typ checks ------------------------------


def test_expected_typ_keeps_the_nonce_check() -> None:
    token = make_token({"alg": "HS256", "typ": "at+jwt"}, {**CLEAN, "nonce": "n"}, hs256(HMAC_KEY))
    for options in ({}, {"expected_typ": "at+jwt"}, {"expected_typ": "at+jwt", "strict": True}):
        assert issue_ids(inspect_token(token, now=NOW, **options)) == ["JWT014"], options
    custom = make_token({"alg": "HS256", "typ": "acme+jwt"}, CLEAN, hs256(HMAC_KEY))
    assert issue_ids(inspect_token(custom, now=NOW, expected_typ="acme+jwt", strict=True)) == []


# --- usage errors are configuration errors, not findings -----------------------------------------


@pytest.mark.parametrize(
    "arguments", [["inspect", "--clock-skew", "abc"], ["inspect", "--bogus"], ["inspect", "--jwks"]]
)
def test_usage_errors_exit_one(arguments: list[str], capsys: Any) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.run(arguments)
    assert caught.value.code == 1
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "header", [{}, {"alg": ""}, {"alg": None}, {"alg": ["HS256"]}, {"alg": " None "}]
)
def test_token_without_a_usable_algorithm_is_unsigned(header: dict[str, Any]) -> None:
    result = inspect_token(make_token(header, CLEAN, hs256(HMAC_KEY)), now=NOW)
    assert issue_ids(result) == ["JWT001"]


def test_token_with_an_empty_signature_is_unsigned() -> None:
    result = inspect_token(make_token({"alg": "RS256"}, CLEAN, lambda _: b""), now=NOW)
    assert issue_ids(result) == ["JWT001"]
