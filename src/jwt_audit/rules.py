"""Catalog of offline JWT inspection rules (JWT001-JWT014) with RFC references."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RuleDefinition:
    id: str
    title: str
    default_severity: str
    summary: str
    references: tuple[str, ...]
    remediation: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "default_severity": self.default_severity,
            "summary": self.summary,
            "references": list(self.references),
            "remediation": self.remediation,
        }


_RULE_LIST: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        id="JWT001",
        title="Unsigned JWT",
        default_severity="critical",
        summary=(
            "The JOSE header selects alg=none or names no algorithm, or the signature is empty: "
            "the token has no cryptographic signature."
        ),
        references=("RFC 7515 §3.1", "RFC 8725 §3.2"),
        remediation=(
            "Reject alg=none on all security-sensitive verifiers and enforce an explicit "
            "allowlist of approved signing algorithms."
        ),
    ),
    RuleDefinition(
        id="JWT002",
        title="Missing expiration",
        default_severity="medium",
        summary="The JWT payload omits the exp (Expiration Time) claim, allowing indefinite reuse.",
        references=("RFC 7519 §4.1.4", "RFC 8725 §3.11"),
        remediation=(
            "Include a short-lived numeric exp claim in every issued token and configure "
            "verifiers to require and validate exp."
        ),
    ),
    RuleDefinition(
        id="JWT003",
        title="Long token lifetime",
        default_severity="medium",
        summary="The token validity window (exp - iat or remaining TTL) exceeds 24 hours.",
        references=("RFC 7519 §4.1.4", "OWASP JWT Cheat Sheet"),
        remediation=(
            "Shorten access-token lifetimes (typically 5-60 minutes) and use rotating "
            "refresh tokens or session re-authentication for longer sessions."
        ),
    ),
    RuleDefinition(
        id="JWT004",
        title="Missing issuer",
        default_severity="low",
        summary="The JWT payload omits the iss (Issuer) claim, weakening multi-issuer isolation.",
        references=("RFC 7519 §4.1.1", "RFC 8725 §3.8"),
        remediation=(
            "Set a canonical iss claim when minting tokens and require exact issuer "
            "matching during verification."
        ),
    ),
    RuleDefinition(
        id="JWT005",
        title="Missing audience",
        default_severity="low",
        summary=(
            "The JWT payload omits the aud (Audience) claim, increasing cross-service "
            "token replay risk."
        ),
        references=("RFC 7519 §4.1.3", "RFC 8725 §3.9"),
        remediation=(
            "Populate aud with the intended resource server identifier and validate "
            "that every verifier accepts only tokens targeting its own audience."
        ),
    ),
    RuleDefinition(
        id="JWT006",
        title="Sensitive claim names",
        default_severity="high",
        summary=(
            "The unencrypted JWS payload contains claim names commonly associated with "
            "secrets or regulated personal data."
        ),
        references=("RFC 7519 §11", "OWASP JWT Cheat Sheet"),
        remediation=(
            "Remove secrets, passwords, API keys, and sensitive PII from signed JWT payloads, "
            "or use JWE encryption when confidentiality is strictly required."
        ),
    ),
    RuleDefinition(
        id="JWT007",
        title="Candidate HMAC secret matched",
        default_severity="critical",
        summary=(
            "The HMAC signature verified against a weak placeholder or operator-supplied "
            "candidate secret."
        ),
        references=("RFC 7518 §3.2", "RFC 8725 §3.5"),
        remediation=(
            "Rotate the signing key immediately to a high-entropy secret (>= 256 bits) or "
            "migrate to asymmetric signing (RS256/ES256/EdDSA) with JWKS rotation."
        ),
    ),
    RuleDefinition(
        id="JWT008",
        title="Remote key reference",
        default_severity="high",
        summary=(
            "The JOSE header includes jku or x5u, which can lead to SSRF or untrusted "
            "key fetching if dereferenced blindly."
        ),
        references=("RFC 7515 §4.1.2", "RFC 7515 §4.1.5", "RFC 8725 §3.10"),
        remediation=(
            "Ignore untrusted jku/x5u headers and load verification keys exclusively from "
            "pre-configured issuer metadata or pinned local trust stores."
        ),
    ),
    RuleDefinition(
        id="JWT009",
        title="Embedded verification key",
        default_severity="high",
        summary=(
            "The JOSE header embeds a jwk parameter; verifiers that trust inline keys "
            "accept attacker-signed tokens."
        ),
        references=("RFC 7515 §4.1.3", "RFC 8725 §3.10"),
        remediation=(
            "Do not use embedded jwk headers to verify token signatures; bind verification "
            "keys out-of-band via trusted issuer JWKS or local key configuration."
        ),
    ),
    RuleDefinition(
        id="JWT010",
        title="Suspicious key identifier",
        default_severity="high",
        summary=(
            "The kid header contains path traversal or quoting characters that may target "
            "filesystem or database key lookups, or it is not a string."
        ),
        references=("RFC 7515 §4.1.4", "OWASP JWT Cheat Sheet"),
        remediation=(
            "Validate kid against a strict allowlist or opaque identifier format and look "
            "up keys in an in-memory map rather than constructing file paths or queries."
        ),
    ),
    RuleDefinition(
        id="JWT011",
        title="Invalid or unsupported crit header",
        default_severity="high",
        summary=(
            "The crit (Critical) header is malformed, empty, references missing or "
            "predefined headers, or lists unsupported extensions."
        ),
        references=("RFC 7515 §4.1.11",),
        remediation=(
            "Ensure crit is a non-empty array of non-standard header names that are all "
            "present in the JOSE header, and reject tokens containing any critical "
            "extension the verifier does not explicitly understand."
        ),
    ),
    RuleDefinition(
        id="JWT012",
        title="Inconsistent timestamp claims",
        default_severity="medium",
        summary=(
            "Temporal claims (iat, nbf, exp) are not finite JSON numbers or are inconsistent, "
            "such as a future iat beyond clock skew or exp <= nbf / exp <= iat."
        ),
        references=("RFC 7519 §4.1.4", "RFC 7519 §4.1.5", "RFC 7519 §4.1.6", "RFC 8725 §3.11"),
        remediation=(
            "Synchronize issuer and verifier clocks (NTP), enforce bounded clock skew, "
            "and verify that iat <= exp and nbf < exp before accepting tokens."
        ),
    ),
    RuleDefinition(
        id="JWT013",
        title="Missing jti or weak/disallowed algorithm",
        default_severity="medium",
        summary=(
            "The token uses a weak/deprecated algorithm (such as RS1/HS1), uses symmetric "
            "HS* when asymmetric signing is required, or, in strict mode only, omits the "
            "optional jti unique identifier claim."
        ),
        references=("RFC 7519 §4.1.7", "RFC 7518 §3.1", "RFC 8725 §3.1"),
        remediation=(
            "Use modern approved algorithms (ES256, EdDSA, RS256, or PS256 for multi-party "
            "verification) and include a unique jti claim when replay detection or token "
            "revocation is needed."
        ),
    ),
    RuleDefinition(
        id="JWT014",
        title="Missing, malformed, or mismatched typ header",
        default_severity="medium",
        summary=(
            "The typ header is malformed, missing in strict mode, unrecognized, or "
            "mismatched against the expected token type or payload claims."
        ),
        references=("RFC 7515 §4.1.9", "RFC 8725 §3.11", "RFC 9068 §2.1"),
        remediation=(
            "Set explicit, distinct typ headers per token purpose (e.g., at+jwt for OAuth "
            "access tokens, JWT for ID tokens, logout+jwt for back-channel logout) and "
            "enforce exact typ validation in every verifier."
        ),
    ),
)

RULES: dict[str, RuleDefinition] = {rule.id: rule for rule in _RULE_LIST}


def list_rules() -> tuple[RuleDefinition, ...]:
    """Return all offline inspection rules in stable ID order."""
    return _RULE_LIST


def get_rule(rule_id: str) -> RuleDefinition:
    """Look up a rule definition by ID (case-insensitive)."""
    normalized = rule_id.strip().upper()
    if normalized not in RULES:
        known = ", ".join(RULES)
        raise ValueError(f"unknown rule ID {rule_id!r}; available rules: {known}")
    return RULES[normalized]


def render_rules(output_format: str = "text") -> str:
    """Render the full rule catalog as text or JSON."""
    if output_format == "json":
        return json.dumps({"rules": [rule.as_dict() for rule in _RULE_LIST]}, indent=2) + "\n"
    lines = ["jwt-audit offline inspection rules", ""]
    for rule in _RULE_LIST:
        refs = ", ".join(rule.references)
        lines.append(f"{rule.id}  [{rule.default_severity.upper():<8}]  {rule.title} ({refs})")
    return "\n".join(lines) + "\n"


def render_rule_explanation(rule: RuleDefinition, output_format: str = "text") -> str:
    """Render a detailed rule explanation as text or JSON."""
    if output_format == "json":
        return json.dumps(rule.as_dict(), indent=2) + "\n"
    lines = [
        f"{rule.id}: {rule.title}",
        f"severity: {rule.default_severity}",
        f"references: {', '.join(rule.references)}",
        "",
        f"summary: {rule.summary}",
        "",
        f"remediation: {rule.remediation}",
    ]
    return "\n".join(lines) + "\n"
