"""Text, JSON, and SARIF report renderers for active scans and offline inspections."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import ScanReport
from .rules import RULES

SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def _printable(text: str) -> str:
    """Escape control, bidirectional, and surrogate characters taken from an untrusted token."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def _artifact_location(uri: str) -> dict[str, Any]:
    # GitHub code scanning lists region.startLine as required.
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": 1},
        }
    }


def render_text(report: ScanReport) -> str:
    lines = [
        "jwt-audit scan report",
        f"profile: {report.profile}",
        f"targets: {report.targets_scanned}",
        f"endpoints tested: {report.endpoints_tested}",
        f"protected endpoints: {report.protected_endpoints}",
        f"requests: {report.requests_sent}",
        f"findings: {len(report.findings)}",
    ]
    for finding in report.findings:
        lines.extend(
            [
                "",
                f"[{finding.severity.upper()}] {finding.title}",
                f"  target: {finding.target}{finding.endpoint}",
                f"  method: {finding.method}",
                f"  algorithm/header: {finding.algorithm}/{finding.header_variant}",
                f"  baseline -> candidate: {finding.baseline_status} -> "
                f"{finding.authenticated_status}",
                f"  candidate: {finding.candidate_label}",
                f"  fingerprint: {finding.secret_fingerprint or 'n/a'}",
                f"  payload: {json.dumps(finding.payload, sort_keys=True)}",
            ]
        )
    if report.errors:
        lines.extend(("", f"errors: {len(report.errors)}"))
        lines.extend(f"  - {error}" for error in report.errors)
    if report.notes:
        lines.extend(("", f"notes: {len(report.notes)}"))
        lines.extend(f"  - {note}" for note in report.notes)
    return "\n".join(lines) + "\n"


def render_sarif(report: ScanReport) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        rule_id = {
            "unsigned": "JWT-ALG-NONE",
            "algorithm-manipulation": "JWT-ALG-MANIPULATION",
            "algorithm-confusion": "JWT-ALG-CONFUSION",
            "key-edge-case": "JWT-EMPTY-NULL-KEY",
            "weak-hmac-key": "JWT-WEAK-SECRET",
        }.get(finding.vulnerability_class, "JWT-FORGED-TOKEN")
        rules[rule_id] = {
            "id": rule_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "help": {
                "text": (
                    "Require an explicit algorithm allowlist, strong signing keys, "
                    "and strict claim validation."
                )
            },
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {
                    "text": f"{finding.method} {finding.target}{finding.endpoint} accepted "
                    f"a forged {finding.algorithm} token ({finding.candidate_label})."
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"{finding.target}{finding.endpoint}"}
                        }
                    }
                ],
                "properties": finding.as_dict(),
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "jwt-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/Liam-G/jwt-audit",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render_scan(report: ScanReport, output_format: str) -> str:
    if output_format == "text":
        return render_text(report)
    if output_format == "sarif":
        return render_sarif(report)
    return json.dumps(report.as_dict(), indent=2) + "\n"


def render_inspection_text(result: dict[str, Any], *, explain: bool = False) -> str:
    lines = [
        "jwt-audit offline inspection",
        f"algorithm: {result['summary']['algorithm']}",
        f"issues: {result['summary']['issues']}",
        f"highest severity: {result['summary']['highest_severity']}",
    ]
    verification = result.get("verification")
    if isinstance(verification, dict):
        lines.append(f"signature verification: {verification['status']} ({verification['source']})")
        lines.append(f"  {verification['detail']}")
    for issue in result["issues"]:
        lines.extend(
            (
                "",
                f"[{issue['severity'].upper()}] {issue['id']} {issue['title']}",
                f"  {issue['detail']}",
            )
        )
        if explain and issue["id"] in RULES:
            rule = RULES[issue["id"]]
            lines.append(f"  references: {', '.join(rule.references)}")
            lines.append(f"  remediation: {rule.remediation}")
    return "\n".join(_printable(line) for line in lines) + "\n"


def render_inspection_sarif(result: dict[str, Any], *, artifact_uri: str = "jwt-token") -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for issue in result["issues"]:
        rule_id = issue["id"]
        rule_def = RULES.get(rule_id)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_def.title if rule_def else issue["title"],
                "shortDescription": {"text": rule_def.title if rule_def else issue["title"]},
                "fullDescription": {"text": rule_def.summary if rule_def else issue["detail"]},
                "help": {
                    "text": (
                        f"{rule_def.remediation} References: {', '.join(rule_def.references)}."
                        if rule_def
                        else issue["detail"]
                    )
                },
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL_MAP.get(issue["severity"], "warning"),
                "message": {"text": f"{issue['title']}: {issue['detail']}"},
                "locations": [_artifact_location(artifact_uri)],
                "properties": {
                    "severity": issue["severity"],
                    "algorithm": result["summary"]["algorithm"],
                },
            }
        )
    verification = result.get("verification")
    if isinstance(verification, dict) and verification["status"] != "verified":
        rule_id = "JWT-SIGNATURE-VERIFICATION"
        rules[rule_id] = {
            "id": rule_id,
            "name": "Requested signature verification did not succeed",
            "shortDescription": {"text": "Requested signature verification did not succeed"},
            "help": {
                "text": (
                    "Verify that the token was signed with the expected key, algorithm, "
                    "and key identifier (kid) in the configured JWKS or public key. The "
                    "statuses 'unavailable' and 'unsupported' mean the signature was not "
                    "checked at all."
                )
            },
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": str(verification["detail"])},
                "locations": [_artifact_location(artifact_uri)],
                "properties": verification,
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "jwt-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/Liam-G/jwt-audit",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render_inspection(
    result: dict[str, Any],
    output_format: str,
    *,
    explain: bool = False,
    artifact_uri: str = "jwt-token",
) -> str:
    if output_format == "json":
        return json.dumps(result, indent=2) + "\n"
    if output_format == "sarif":
        return render_inspection_sarif(result, artifact_uri=artifact_uri)
    return render_inspection_text(result, explain=explain)
