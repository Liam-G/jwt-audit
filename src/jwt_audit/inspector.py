"""Offline JWT inspection, hygiene checks, and public-key/JWKS verification."""

from __future__ import annotations

import base64
import json
import re
import time
import warnings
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

KNOWN_TYP_VALUES = frozenset(
    {
        "jwt",
        "at+jwt",
        "secevent+jwt",
        "logout+jwt",
        "dpop+jwt",
        "oauth-authz-req+jwt",
        "entity-statement+jwt",
        "token-introspection+jwt",
        "kb+jwt",
        "sd-jwt",
        "jose",
        "jose+json",
    }
)

ASYMMETRIC_ALG_PREFIXES = ("RS", "PS", "ES", "ED")

PEM_MARKERS = (
    b"-----BEGIN PUBLIC KEY-----",
    b"-----BEGIN RSA PUBLIC KEY-----",
    b"-----BEGIN EC PUBLIC KEY-----",
    b"-----BEGIN CERTIFICATE-----",
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
)

MAX_KEY_FILE_BYTES = 10 * 1024 * 1024
TYP_PATTERN = re.compile(r"^[A-Za-z0-9.+/_-]+$")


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
    return isinstance(value, (int, float)) and not isinstance(value, bool)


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
        problems.append(f"crit contains duplicate entries: {', '.join(sorted(set(duplicates)))}.")
    if reserved_items:
        problems.append(
            f"crit must not list standard JOSE headers: {', '.join(sorted(set(reserved_items)))}."
        )
    if missing_headers:
        problems.append(
            f"crit references headers absent from the JOSE header: "
            f"{', '.join(sorted(set(missing_headers)))}."
        )
    if unsupported_items:
        problems.append(
            f"crit lists unknown or unsupported critical extensions: "
            f"{', '.join(sorted(set(unsupported_items)))}."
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
    problems: list[str] = []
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
    if "jti" not in payload or (isinstance(jti, str) and not jti.strip()):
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
        return []
    if strict and "typ" not in header:
        return [
            _issue(
                "JWT014",
                "Missing typ header",
                "low",
                "No typ header is present in strict inspection mode.",
                include_explanations=include_explanations,
            )
        ]
    if isinstance(raw_typ, str):
        norm_typ = _normalize_typ(raw_typ)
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
        if strict and norm_typ not in KNOWN_TYP_VALUES:
            return [
                _issue(
                    "JWT014",
                    "Unrecognized typ header",
                    "medium",
                    f"The typ header {raw_typ!r} is not a standard JWT media type.",
                    include_explanations=include_explanations,
                )
            ]
        if norm_typ == "at+jwt" and "nonce" in payload:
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


def _expected_kty(algorithm: str) -> str | None:
    upper = algorithm.upper()
    if upper.startswith(("RS", "PS")):
        return "RSA"
    if upper.startswith("ES"):
        return "EC"
    if upper == "EDDSA":
        return "OKP"
    if upper.startswith("HS"):
        return "oct"
    return None


def _requires_asymmetric_backend(algorithm: str) -> bool:
    return algorithm.upper().startswith(ASYMMETRIC_ALG_PREFIXES)


def _read_bounded_bytes(path: Path) -> bytes:
    if path.stat().st_size > MAX_KEY_FILE_BYTES:
        raise ValueError(f"key file is larger than 10 MiB: {path}")
    return path.read_bytes()


def _verify_with_jwks(
    token: str,
    header: dict[str, Any],
    algorithm: str,
    jwks_path: Path,
) -> dict[str, Any]:
    kid = header.get("kid") if isinstance(header.get("kid"), str) else None
    source = f"jwks:{jwks_path.name}"
    if not algorithm or algorithm.lower() == "none":
        return {
            "status": "failed",
            "source": source,
            "algorithm": algorithm,
            "kid": kid,
            "matched_kid": None,
            "detail": "Cannot verify signature of an unsigned token.",
        }
    raw_bytes = _read_bounded_bytes(jwks_path)
    try:
        jwks_doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JWKS JSON in {jwks_path}: {exc}") from exc
    if not isinstance(jwks_doc, dict) or not isinstance(jwks_doc.get("keys"), list):
        raise ValueError(f"JWKS file must contain a JSON object with a 'keys' list: {jwks_path}")
    if _requires_asymmetric_backend(algorithm) and not jwt_has_crypto:
        return {
            "status": "unavailable",
            "source": source,
            "algorithm": algorithm,
            "kid": kid,
            "matched_kid": None,
            "detail": (
                f"Algorithm {algorithm} requires the optional 'cryptography' backend; "
                "install jwt-audit[asymmetric]."
            ),
        }
    all_keys = [entry for entry in jwks_doc["keys"] if isinstance(entry, dict)]
    if not all_keys:
        return {
            "status": "failed",
            "source": source,
            "algorithm": algorithm,
            "kid": kid,
            "matched_kid": None,
            "detail": f"JWKS {jwks_path.name} contains no key entries.",
        }
    if kid is not None:
        candidates = [entry for entry in all_keys if entry.get("kid") == kid]
        if not candidates:
            return {
                "status": "failed",
                "source": source,
                "algorithm": algorithm,
                "kid": kid,
                "matched_kid": None,
                "detail": f"No key in {jwks_path.name} matches kid {kid!r}.",
            }
    else:
        candidates = all_keys

    expected_kty = _expected_kty(algorithm)
    failure_reasons: list[str] = []
    for entry in candidates:
        entry_use = entry.get("use")
        if entry_use is not None and entry_use != "sig":
            failure_reasons.append(f"key use is {entry_use!r}, expected 'sig'")
            continue
        entry_alg = entry.get("alg")
        if entry_alg is not None and str(entry_alg) != algorithm:
            failure_reasons.append(f"key alg {entry_alg!r} does not match token alg {algorithm!r}")
            continue
        entry_kty = entry.get("kty")
        if expected_kty is not None and entry_kty != expected_kty:
            failure_reasons.append(
                f"key kty {entry_kty!r} is incompatible with algorithm {algorithm!r}"
            )
            continue
        try:
            jwk_obj = jwt.PyJWK.from_dict(entry, algorithm=algorithm)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                jwt.decode(
                    token,
                    jwk_obj.key,
                    algorithms=[algorithm],
                    options={
                        "verify_exp": False,
                        "verify_aud": False,
                        "verify_nbf": False,
                        "verify_iat": False,
                    },
                )
        except (jwt.PyJWTError, ValueError, TypeError) as exc:
            failure_reasons.append(str(exc))
            continue
        matched_kid = entry.get("kid") if isinstance(entry.get("kid"), str) else None
        suffix = f" (kid={matched_kid})" if matched_kid else ""
        return {
            "status": "verified",
            "source": source,
            "algorithm": algorithm,
            "kid": kid,
            "matched_kid": matched_kid,
            "detail": f"Signature verified with {jwks_path.name}{suffix}.",
        }
    reason = "; ".join(dict.fromkeys(failure_reasons)) or "Signature verification failed."
    return {
        "status": "failed",
        "source": source,
        "algorithm": algorithm,
        "kid": kid,
        "matched_kid": None,
        "detail": f"Signature verification against {jwks_path.name} failed: {reason}",
    }


def _verify_with_key_file(
    token: str,
    header: dict[str, Any],
    algorithm: str,
    key_path: Path,
) -> dict[str, Any]:
    kid = header.get("kid") if isinstance(header.get("kid"), str) else None
    source = f"key:{key_path.name}"
    if not algorithm or algorithm.lower() == "none":
        return {
            "status": "failed",
            "source": source,
            "algorithm": algorithm,
            "kid": kid,
            "matched_kid": None,
            "detail": "Cannot verify signature of an unsigned token.",
        }
    key_bytes = _read_bounded_bytes(key_path)
    is_pem = any(marker in key_bytes for marker in PEM_MARKERS)
    if is_pem and algorithm.upper().startswith("HS"):
        return {
            "status": "failed",
            "source": source,
            "algorithm": algorithm,
            "kid": kid,
            "matched_kid": None,
            "detail": (
                f"Refused to verify symmetric algorithm {algorithm!r} against "
                "an asymmetric PEM key or certificate."
            ),
        }
    if _requires_asymmetric_backend(algorithm) and not jwt_has_crypto:
        return {
            "status": "unavailable",
            "source": source,
            "algorithm": algorithm,
            "kid": kid,
            "matched_kid": None,
            "detail": (
                f"Algorithm {algorithm} requires the optional 'cryptography' backend; "
                "install jwt-audit[asymmetric]."
            ),
        }
    key_material: Any = key_bytes
    if b"-----BEGIN CERTIFICATE-----" in key_bytes and jwt_has_crypto:
        from cryptography import x509

        try:
            key_material = x509.load_pem_x509_certificate(key_bytes).public_key()
        except ValueError as exc:
            return {
                "status": "failed",
                "source": source,
                "algorithm": algorithm,
                "kid": kid,
                "matched_kid": None,
                "detail": f"Could not load PEM certificate {key_path.name}: {exc}",
            }
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            jwt.decode(
                token,
                key_material,
                algorithms=[algorithm],
                options={
                    "verify_exp": False,
                    "verify_aud": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        return {
            "status": "failed",
            "source": source,
            "algorithm": algorithm,
            "kid": kid,
            "matched_kid": None,
            "detail": f"Signature verification against {key_path.name} failed: {exc}",
        }
    return {
        "status": "verified",
        "source": source,
        "algorithm": algorithm,
        "kid": kid,
        "matched_kid": kid,
        "detail": f"Signature verified with {key_path.name}.",
    }


def _b64url_decode_json_object(segment: str, label: str) -> dict[str, Any]:
    padding = "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode((segment + padding).encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"invalid JWT {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"invalid JWT {label}: must be a JSON object")
    return parsed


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
    header = _b64url_decode_json_object(parts[0], "header")
    payload = _b64url_decode_json_object(parts[1], "payload")

    current_time = time.time() if now is None else now
    issues: list[dict[str, Any]] = []
    algorithm = str(header.get("alg", ""))
    if algorithm.lower() == "none":
        issues.append(
            _issue(
                "JWT001",
                "Unsigned JWT",
                "critical",
                "The header selects alg=none.",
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
        if _is_number(lifetime_start) and payload["exp"] - lifetime_start > 86400:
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
    if isinstance(key_id, str) and any(marker in key_id for marker in ("../", "..\\", "'", '"')):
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
    if algorithm in {"HS256", "HS384", "HS512"}:
        for secret in secrets:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    jwt.decode(
                        token,
                        secret.value,
                        algorithms=[algorithm],
                        options={"verify_exp": False, "verify_aud": False},
                    )
            except jwt.PyJWTError:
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

    verification: dict[str, Any] | None = None
    if jwks_path is not None:
        verification = _verify_with_jwks(token, header, algorithm, jwks_path)
    elif key_path is not None:
        verification = _verify_with_key_file(token, header, algorithm, key_path)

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
