"""Offline JWT inspection, hygiene checks, and public-key/JWKS verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any, TypeGuard

import jwt
from jwt.algorithms import has_crypto as jwt_has_crypto

from .rules import RULES, RuleDefinition, get_rule, list_rules
from .tokens import SecretCandidate

__all__ = [
    "RULES",
    "RuleDefinition",
    "SENSITIVE_CLAIMS",
    "get_rule",
    "inspect_token",
    "list_rules",
]

SENSITIVE_CLAIMS = {"password", "passwd", "secret", "api_key", "apikey", "ssn", "credit_card"}

RESERVED_JWS_HEADERS = frozenset(
    {"alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit"}
)

WEAK_ALGORITHMS = frozenset({"HS1", "RS1", "PS1", "ES1"})

# Registered media types whose subtype names a JWT (IANA media types registry), plus the
# JOSE serialisations. Values are compared after lowercasing and dropping "application/".
KNOWN_TYP_VALUES = frozenset(
    {
        "jwt",
        "at+jwt",
        "client-authentication+jwt",
        "dc+sd-jwt",
        "dpop+jwt",
        "eat+jwt",
        "entity-statement+jwt",
        "explicit-registration-response+jwt",
        "jose",
        "jose+json",
        "jwk-set+jwt",
        "kb+jwt",
        "logout+jwt",
        "oauth-authz-req+jwt",
        "provided-claims+jwt",
        "resolve-response+jwt",
        "sd-jwt",
        "sd-jwt+json",
        "secevent+jwt",
        "statuslist+jwt",
        "token-introspection+jwt",
        "trust-mark+jwt",
        "trust-mark-delegation+jwt",
        "trust-mark-status-response+jwt",
        "vc+jwt",
        "vc+sd-jwt",
        "vnd.ga4gh.passport+jwt",
        "vnd.verifier-attestation+jwt",
        "vp+jwt",
        "vp+sd-jwt",
    }
)

HMAC_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
EC_CURVES = {
    "ES256": "secp256r1",
    "ES384": "secp384r1",
    "ES512": "secp521r1",
    "ES256K": "secp256k1",
}
# Every algorithm this tool can verify, with the JWK key type it requires.
ALGORITHM_KEY_TYPES = {
    **dict.fromkeys(HMAC_HASHES, "oct"),
    **dict.fromkeys(("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"), "RSA"),
    **dict.fromkeys(EC_CURVES, "EC"),
    "EdDSA": "OKP",
}
# Only public members are handed to the JWK loader, so a private JWK verifies like a public one
# and its private values cannot reach an error message.
PUBLIC_JWK_MEMBERS = ("kty", "n", "e", "crv", "x", "y")

MAX_KEY_FILE_BYTES = 10 * 1024 * 1024
MAX_JSON_DEPTH = 100
TYP_PATTERN = re.compile(r"^[A-Za-z0-9.+/_-]+$")
BASE64URL_PATTERN = re.compile(r"[A-Za-z0-9_-]*")


def _issue(
    identifier: str,
    title: str,
    severity: str,
    detail: str,
    *,
    include_explanations: bool = False,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": identifier,
        "title": title,
        "severity": severity,
        "detail": detail,
    }
    if include_explanations and identifier in RULES:
        rule = RULES[identifier]
        entry["references"] = list(rule.references)
        entry["remediation"] = rule.remediation
    return entry


def _is_number(value: Any) -> TypeGuard[int | float]:
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))


def _quoted(names: Iterable[str]) -> str:
    return ", ".join(repr(name) for name in sorted(set(names)))


def _normalize_typ(value: str) -> str:
    cleaned = value.strip().lower()
    if cleaned.startswith("application/"):
        return cleaned[len("application/") :]
    return cleaned


def _check_crit_header(
    header: dict[str, Any],
    *,
    supported_crit: frozenset[str],
    include_explanations: bool,
) -> list[dict[str, Any]]:
    if "crit" not in header:
        return []
    crit = header["crit"]
    if not isinstance(crit, list):
        return [
            _issue(
                "JWT011",
                "Invalid crit header",
                "high",
                "The crit header must be a non-empty array of header parameter names "
                "(RFC 7515 §4.1.11).",
                include_explanations=include_explanations,
            )
        ]
    if not crit:
        return [
            _issue(
                "JWT011",
                "Empty crit header",
                "high",
                "The crit header must not be empty (RFC 7515 §4.1.11).",
                include_explanations=include_explanations,
            )
        ]
    problems: list[str] = []
    seen: set[str] = set()
    duplicates: list[str] = []
    invalid_items = False
    reserved_items: list[str] = []
    missing_headers: list[str] = []
    unsupported_items: list[str] = []
    for item in crit:
        if not isinstance(item, str) or not item.strip():
            invalid_items = True
            continue
        if item in seen:
            duplicates.append(item)
        seen.add(item)
        if item in RESERVED_JWS_HEADERS:
            reserved_items.append(item)
        if item not in header:
            missing_headers.append(item)
        if item not in supported_crit:
            unsupported_items.append(item)
    if invalid_items:
        problems.append("crit contains non-string or empty entries.")
    if duplicates:
        problems.append(f"crit contains duplicate entries: {_quoted(duplicates)}.")
    if reserved_items:
        problems.append(f"crit must not list standard JOSE headers: {_quoted(reserved_items)}.")
    if missing_headers:
        problems.append(
            f"crit references headers absent from the JOSE header: {_quoted(missing_headers)}."
        )
    if unsupported_items:
        problems.append(
            f"crit lists unknown or unsupported critical extensions: {_quoted(unsupported_items)}."
        )
    if not problems:
        return []
    return [
        _issue(
            "JWT011",
            "Invalid or unsupported crit header",
            "high",
            " ".join(problems),
            include_explanations=include_explanations,
        )
    ]


def _check_timestamps(
    payload: dict[str, Any],
    *,
    now: float,
    clock_skew: int,
    include_explanations: bool,
) -> list[dict[str, Any]]:
    iat = payload.get("iat")
    nbf = payload.get("nbf")
    exp = payload.get("exp")
    problems = [
        f"{claim} must be a finite JSON number (RFC 7519 §2)."
        for claim in ("iat", "nbf", "exp")
        if claim in payload and not _is_number(payload[claim])
    ]
    if _is_number(iat) and iat > now + clock_skew:
        problems.append(f"iat ({iat}) is more than {clock_skew}s in the future.")
    if _is_number(exp) and _is_number(nbf) and exp <= nbf:
        problems.append(f"exp ({exp}) is less than or equal to nbf ({nbf}).")
    if _is_number(exp) and _is_number(iat) and exp <= iat:
        problems.append(f"exp ({exp}) is less than or equal to iat ({iat}).")
    if not problems:
        return []
    return [
        _issue(
            "JWT012",
            "Inconsistent timestamp claims",
            "medium",
            " ".join(problems),
            include_explanations=include_explanations,
        )
    ]


def _check_jti_and_algorithm(
    algorithm: str,
    payload: dict[str, Any],
    *,
    require_asymmetric: bool,
    strict: bool,
    include_explanations: bool,
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    alg_upper = algorithm.upper()
    is_weak = alg_upper in WEAK_ALGORITHMS or (
        alg_upper.startswith(("HS", "RS", "PS", "ES")) and alg_upper.endswith("1")
    )
    if is_weak:
        issues.append(
            _issue(
                "JWT013",
                "Weak or deprecated algorithm",
                "high",
                f"The header uses weak or deprecated algorithm {algorithm!r}.",
                include_explanations=include_explanations,
            )
        )
    elif require_asymmetric and alg_upper.startswith("HS"):
        issues.append(
            _issue(
                "JWT013",
                "Symmetric algorithm disallowed",
                "medium",
                f"Symmetric algorithm {algorithm!r} is disallowed when "
                "--require-asymmetric is enabled.",
                include_explanations=include_explanations,
            )
        )
    jti = payload.get("jti")
    if strict and ("jti" not in payload or (isinstance(jti, str) and not jti.strip())):
        issues.append(
            _issue(
                "JWT013",
                "Missing JWT ID",
                "low",
                "No jti claim is present; tokens cannot be individually tracked or revoked.",
                include_explanations=include_explanations,
            )
        )
    return issues


def _check_typ_header(
    header: dict[str, Any],
    payload: dict[str, Any],
    *,
    strict: bool,
    expected_typ: str | None,
    include_explanations: bool,
) -> list[dict[str, Any]]:
    raw_typ = header.get("typ")
    if "typ" in header and (not isinstance(raw_typ, str) or not raw_typ.strip()):
        return [
            _issue(
                "JWT014",
                "Malformed typ header",
                "medium",
                "The typ header must be a non-empty string.",
                include_explanations=include_explanations,
            )
        ]
    if expected_typ is not None:
        if not isinstance(raw_typ, str) or _normalize_typ(raw_typ) != _normalize_typ(expected_typ):
            return [
                _issue(
                    "JWT014",
                    "Token type mismatch",
                    "medium",
                    f"Expected typ {expected_typ!r}, found {raw_typ!r}.",
                    include_explanations=include_explanations,
                )
            ]
    elif strict and "typ" not in header:
        return [
            _issue(
                "JWT014",
                "Missing typ header",
                "low",
                "No typ header is present in strict inspection mode.",
                include_explanations=include_explanations,
            )
        ]
    elif isinstance(raw_typ, str):
        if not TYP_PATTERN.fullmatch(raw_typ.strip()):
            return [
                _issue(
                    "JWT014",
                    "Suspicious typ header",
                    "medium",
                    f"The typ header {raw_typ!r} contains unexpected characters.",
                    include_explanations=include_explanations,
                )
            ]
        if strict and _normalize_typ(raw_typ) not in KNOWN_TYP_VALUES:
            return [
                _issue(
                    "JWT014",
                    "Unrecognized typ header",
                    "medium",
                    f"The typ header {raw_typ!r} is not a standard JWT media type.",
                    include_explanations=include_explanations,
                )
            ]
    if isinstance(raw_typ, str) and _normalize_typ(raw_typ) == "at+jwt" and "nonce" in payload:
        return [
            _issue(
                "JWT014",
                "Token type mismatch",
                "medium",
                "Header declares typ=at+jwt (access token), but payload contains "
                "ID-token claim 'nonce'.",
                include_explanations=include_explanations,
            )
        ]
    return []


def _read_bounded_bytes(path: Path) -> bytes:
    if path.stat().st_size > MAX_KEY_FILE_BYTES:
        raise ValueError(f"key file is larger than 10 MiB: {path}")
    return path.read_bytes()


def _b64url_decode(value: str) -> bytes:
    """Decode unpadded base64url (RFC 7515 §2); the standard decoder skips foreign characters."""
    if BASE64URL_PATTERN.fullmatch(value) is None or len(value) % 4 == 1:
        raise ValueError("not unpadded base64url (RFC 7515 §2)")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _reject_constant(literal: str) -> Any:
    raise ValueError(f"{literal} is not valid JSON")


def _load_json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None


def _nested_deeper_than(value: Any, limit: int) -> bool:
    level = [value]
    for _ in range(limit):
        children: list[Any] = []
        for item in level:
            if isinstance(item, dict):
                children.extend(item.values())
            elif isinstance(item, list):
                children.extend(item)
        if not children:
            return False
        level = children
    return True


def _decode_json_segment(segment: str, label: str) -> dict[str, Any]:
    try:
        parsed = _load_json(_b64url_decode(segment))
        if _nested_deeper_than(parsed, MAX_JSON_DEPTH):
            raise ValueError("JSON is nested too deeply")
    except ValueError as exc:
        raise ValueError(f"invalid JWT {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"invalid JWT {label}: must be a JSON object")
    return parsed


def _hmac_matches(algorithm: str, key: bytes, signing_input: bytes, signature: bytes) -> bool:
    expected = hmac.new(key, signing_input, HMAC_HASHES[algorithm]).digest()
    return hmac.compare_digest(expected, signature)


def _looks_asymmetric(key: bytes) -> bool:
    """Recognise PEM, OpenSSH, and DER keys or certificates, which are never HMAC secrets."""
    if re.search(rb"-----BEGIN [A-Z0-9 ]+-----", key) or key.lstrip().startswith(
        (b"ssh-", b"ecdsa-sha2-", b"sk-ssh-", b"sk-ecdsa-sha2-")
    ):
        return True
    if len(key) < 4 or key[0] != 0x30:
        return False
    content = 2
    length = key[1]
    if length & 0x80:
        size = length & 0x7F
        content += size
        length = int.from_bytes(key[2:content], "big")
    # One DER SEQUENCE spanning the whole file and starting with a SEQUENCE (SPKI, certificate)
    # or an INTEGER (PKCS#1, PKCS#8, SEC 1).
    return content + length == len(key) and key[content : content + 1] in (b"\x30", b"\x02")


def _load_asymmetric_key(algorithm: Any, material: bytes | dict[str, Any]) -> Any:
    if isinstance(material, dict):
        public = {name: material[name] for name in PUBLIC_JWK_MEMBERS if name in material}
        return algorithm.from_jwk(public)
    if b"-----BEGIN CERTIFICATE-----" in material:
        from cryptography import x509

        # prepare_key also checks that a key object has the type the algorithm needs.
        return algorithm.prepare_key(x509.load_pem_x509_certificate(material).public_key())
    key = algorithm.prepare_key(material)
    return key.public_key() if hasattr(key, "public_key") else key


def _signature_problem(
    algorithm: str, material: bytes | dict[str, Any], signing_input: bytes, signature: bytes
) -> str | None:
    """Return None when the signature verifies, otherwise the reason it does not.

    Only the signature is judged: claims and header policy are reported as separate issues.
    Reasons never quote library exceptions, whose text can contain the key.
    """
    if algorithm in HMAC_HASHES:
        if isinstance(material, dict):
            encoded = material.get("k")
            try:
                material = _b64url_decode(encoded) if isinstance(encoded, str) else b""
            except ValueError:
                return "the oct key is not unpadded base64url"
        if not material:
            return "the symmetric key is missing or empty"
        if _looks_asymmetric(material):
            return (
                f"Refused to verify symmetric algorithm {algorithm!r} against "
                "an asymmetric key or certificate"
            )
        if _hmac_matches(algorithm, material, signing_input, signature):
            return None
        return "the signature does not match"

    backend = jwt.get_algorithm_by_name(algorithm)
    # Hostile keys and certificates raise far more than ValueError in cryptography.
    try:
        key = _load_asymmetric_key(backend, material)
        curve = EC_CURVES.get(algorithm)
        if curve is not None and key.curve.name != curve:
            return f"the key is not on the curve {algorithm!r} requires ({curve})"
    except Exception as exc:
        return f"the key could not be loaded for {algorithm!r} ({type(exc).__name__})"
    try:
        matches = backend.verify(signing_input, key, signature)
    except Exception as exc:
        return f"the key could not be used for {algorithm!r} ({type(exc).__name__})"
    return None if matches else "the signature does not match"


def _describe_member(value: Any) -> str:
    """Describe an untrusted JWK member without echoing anything but a short string."""
    if value is None:
        return "missing"
    if not isinstance(value, str):
        return f"a {type(value).__name__}"
    return repr(value if len(value) <= 40 else value[:40] + "...")


def _load_jwks(jwks_path: Path) -> list[dict[str, Any]]:
    raw = _read_bounded_bytes(jwks_path)
    try:
        document = _load_json(raw)
    except ValueError as exc:
        raise ValueError(f"invalid JWKS JSON in {jwks_path}: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise ValueError(f"JWKS file must contain a JSON object with a 'keys' list: {jwks_path}")
    return [entry for entry in document["keys"] if isinstance(entry, dict)]


def _match_jwks(
    name: str,
    entries: list[dict[str, Any]],
    algorithm: str,
    kid: str | None,
    signing_input: bytes,
    signature: bytes,
) -> tuple[dict[str, Any] | None, str]:
    """Return the entry that verifies the signature, or None with the reason."""
    if not entries:
        return None, f"JWKS {name} contains no key entries."
    if kid is not None:
        entries = [entry for entry in entries if entry.get("kid") == kid]
        if not entries:
            return None, f"No key in {name} matches kid {kid!r}."
    reasons: list[str] = []
    for entry in entries:
        use, key_algorithm, key_type = entry.get("use"), entry.get("alg"), entry.get("kty")
        if use is not None and use != "sig":
            reason: str | None = f"key use is {_describe_member(use)}, expected 'sig'"
        elif key_algorithm is not None and key_algorithm != algorithm:
            reason = (
                f"key alg {_describe_member(key_algorithm)} does not match token alg {algorithm!r}"
            )
        elif key_type != ALGORITHM_KEY_TYPES[algorithm]:
            reason = (
                f"key kty {_describe_member(key_type)} is incompatible with algorithm {algorithm!r}"
            )
        else:
            reason = _signature_problem(algorithm, entry, signing_input, signature)
        if reason is None:
            return entry, ""
        reasons.append(reason)
    summary = "; ".join(dict.fromkeys(reasons))
    return None, f"Signature verification against {name} failed: {summary}."


def _verify_signature(
    header: dict[str, Any],
    algorithm: str,
    signing_input: bytes,
    signature: bytes,
    *,
    jwks_path: Path | None,
    key_path: Path | None,
) -> dict[str, Any] | None:
    path = jwks_path or key_path
    if path is None:
        return None
    kid = header.get("kid")
    verification: dict[str, Any] = {
        "status": "failed",
        "source": f"{'jwks' if jwks_path is not None else 'key'}:{path.name}",
        "algorithm": algorithm,
        "kid": kid if isinstance(kid, str) else None,
        "matched_kid": None,
        "detail": "",
    }
    if not algorithm or algorithm.lower() == "none":
        verification["detail"] = "Cannot verify signature of an unsigned token."
        return verification
    if algorithm not in ALGORITHM_KEY_TYPES:
        verification["status"] = "unsupported"
        verification["detail"] = (
            f"Algorithm {algorithm!r} is not supported, so the signature was not checked."
        )
        return verification
    if algorithm not in HMAC_HASHES and not jwt_has_crypto:
        verification["status"] = "unavailable"
        verification["detail"] = (
            f"Algorithm {algorithm!r} requires the optional 'cryptography' backend, so the "
            "signature was not checked; run: pip install 'cryptography>=42'."
        )
        return verification
    if "kid" in header and not isinstance(kid, str):
        verification["detail"] = "The kid header must be a string (RFC 7515 §4.1.4)."
        return verification

    if jwks_path is not None:
        entry, detail = _match_jwks(
            path.name,
            _load_jwks(jwks_path),
            algorithm,
            verification["kid"],
            signing_input,
            signature,
        )
        if entry is None:
            verification["detail"] = detail
            return verification
        entry_kid = entry.get("kid")
        verification["matched_kid"] = entry_kid if isinstance(entry_kid, str) else None
    else:
        reason = _signature_problem(algorithm, _read_bounded_bytes(path), signing_input, signature)
        if reason is not None:
            verification["detail"] = f"Signature verification against {path.name} failed: {reason}."
            return verification
    matched_kid = verification["matched_kid"]
    suffix = f" (kid={matched_kid!r})" if matched_kid else ""
    verification["status"] = "verified"
    verification["detail"] = f"Signature verified with {path.name}{suffix}."
    return verification


def inspect_token(
    token: str,
    secrets: tuple[SecretCandidate, ...] = (),
    *,
    jwks_path: Path | None = None,
    key_path: Path | None = None,
    require_asymmetric: bool = False,
    strict: bool = False,
    expected_typ: str | None = None,
    supported_crit: Iterable[str] = (),
    clock_skew: int = 300,
    now: float | None = None,
    include_explanations: bool = False,
) -> dict[str, Any]:
    """Inspect a compact JWT without contacting a remote system."""
    if jwks_path is not None and key_path is not None:
        raise ValueError("specify either --jwks or --key, not both")
    if clock_skew < 0:
        raise ValueError("clock_skew cannot be negative")
    token = token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("input is not a three-part compact JWT")
    header = _decode_json_segment(parts[0], "header")
    payload = _decode_json_segment(parts[1], "payload")
    try:
        signature = _b64url_decode(parts[2])
    except ValueError as exc:
        raise ValueError(f"invalid JWT signature: {exc}") from exc
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

    current_time = time.time() if now is None else now
    try:
        current_time + clock_skew
    except OverflowError:
        raise ValueError("clock_skew is too large") from None
    issues: list[dict[str, Any]] = []
    raw_algorithm = header.get("alg", "")
    algorithm = str(raw_algorithm)
    unsigned = None
    if algorithm.strip().lower() == "none":
        unsigned = "The header selects alg=none."
    elif not isinstance(raw_algorithm, str) or not algorithm.strip():
        unsigned = "The header does not name a signing algorithm."
    elif not signature:
        unsigned = "The signature is empty."
    if unsigned is not None:
        issues.append(
            _issue(
                "JWT001",
                "Unsigned JWT",
                "critical",
                unsigned,
                include_explanations=include_explanations,
            )
        )
    if "exp" not in payload:
        issues.append(
            _issue(
                "JWT002",
                "Missing expiration",
                "medium",
                "The token has no exp claim.",
                include_explanations=include_explanations,
            )
        )
    elif _is_number(payload["exp"]):
        lifetime_start = payload.get("iat", int(current_time))
        # Compare instead of subtracting: JSON integers can be too large for a float.
        if _is_number(lifetime_start) and payload["exp"] > lifetime_start + 86400:
            issues.append(
                _issue(
                    "JWT003",
                    "Long token lifetime",
                    "medium",
                    "Token lifetime exceeds 24 hours.",
                    include_explanations=include_explanations,
                )
            )
    if "iss" not in payload:
        issues.append(
            _issue(
                "JWT004",
                "Missing issuer",
                "low",
                "No iss claim is present.",
                include_explanations=include_explanations,
            )
        )
    if "aud" not in payload:
        issues.append(
            _issue(
                "JWT005",
                "Missing audience",
                "low",
                "No aud claim is present.",
                include_explanations=include_explanations,
            )
        )
    remote_key_headers = sorted({"jku", "x5u"}.intersection(header))
    if remote_key_headers:
        issues.append(
            _issue(
                "JWT008",
                "Remote key reference",
                "high",
                f"Header references remote key material via: {', '.join(remote_key_headers)}.",
                include_explanations=include_explanations,
            )
        )
    if "jwk" in header:
        issues.append(
            _issue(
                "JWT009",
                "Embedded verification key",
                "high",
                "The header embeds a JWK; verifiers must not trust attacker-supplied keys.",
                include_explanations=include_explanations,
            )
        )
    key_id = header.get("kid")
    if "kid" in header and not isinstance(key_id, str):
        issues.append(
            _issue(
                "JWT010",
                "Malformed key identifier",
                "medium",
                "The kid header must be a string (RFC 7515 §4.1.4).",
                include_explanations=include_explanations,
            )
        )
    elif isinstance(key_id, str) and any(marker in key_id for marker in ("../", "..\\", "'", '"')):
        issues.append(
            _issue(
                "JWT010",
                "Suspicious key identifier",
                "high",
                "The kid header contains path traversal or quoting characters.",
                include_explanations=include_explanations,
            )
        )
    exposed = sorted(SENSITIVE_CLAIMS.intersection(str(key).lower() for key in payload))
    if exposed:
        issues.append(
            _issue(
                "JWT006",
                "Sensitive claim names",
                "high",
                f"Potentially sensitive claims are present: {', '.join(exposed)}.",
                include_explanations=include_explanations,
            )
        )

    issues.extend(
        _check_crit_header(
            header,
            supported_crit=frozenset(supported_crit),
            include_explanations=include_explanations,
        )
    )
    issues.extend(
        _check_timestamps(
            payload,
            now=current_time,
            clock_skew=clock_skew,
            include_explanations=include_explanations,
        )
    )
    issues.extend(
        _check_jti_and_algorithm(
            algorithm,
            payload,
            require_asymmetric=require_asymmetric,
            strict=strict,
            include_explanations=include_explanations,
        )
    )
    issues.extend(
        _check_typ_header(
            header,
            payload,
            strict=strict,
            expected_typ=expected_typ,
            include_explanations=include_explanations,
        )
    )

    matched: dict[str, str] | None = None
    if algorithm in HMAC_HASHES:
        for secret in secrets:
            candidate = secret.value.encode("utf-8", "surrogatepass")
            if not _hmac_matches(algorithm, candidate, signing_input, signature):
                continue
            matched = {"label": secret.label}
            issues.append(
                _issue(
                    "JWT007",
                    "Candidate HMAC secret matched",
                    "critical",
                    f"The signature verifies with {secret.label}.",
                    include_explanations=include_explanations,
                )
            )
            break

    verification = _verify_signature(
        header,
        algorithm,
        signing_input,
        signature,
        jwks_path=jwks_path,
        key_path=key_path,
    )

    return {
        "schema_version": "1.1",
        "header": header,
        "payload": payload,
        "matched_candidate": matched,
        "verification": verification,
        "issues": issues,
        "summary": {
            "algorithm": algorithm,
            "issues": len(issues),
            "verification_status": verification["status"] if verification is not None else None,
            "highest_severity": next(
                (
                    severity
                    for severity in ("critical", "high", "medium", "low")
                    if any(issue["severity"] == severity for issue in issues)
                ),
                "none",
            ),
        },
    }
