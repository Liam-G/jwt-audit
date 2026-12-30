"""Behaviour of a base install without the optional cryptography backend.

This module must not import cryptography: it also runs where the extra is absent.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from offline_helpers import CLEAN, HMAC_KEY, NOW, hs256, make_token, oct_jwk, write_jwks

from jwt_audit import cli, inspector
from jwt_audit.inspector import inspect_token


@pytest.fixture(autouse=True)
def no_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inspector, "jwt_has_crypto", False)


@pytest.mark.parametrize("algorithm", ["RS256", "PS256", "ES256", "EdDSA"])
def test_verification_that_cannot_run_is_not_clean(
    tmp_path: Path, capsys: Any, algorithm: str
) -> None:
    token_file = tmp_path / "t.jwt"
    payload = {**CLEAN, "iat": 1, "exp": 100}
    token_file.write_text(make_token({"alg": algorithm, "typ": "JWT"}, payload, lambda _: b"x"))
    jwks = write_jwks(tmp_path / "jwks.json", {"kty": "RSA", "n": "bW9k", "e": "AQAB"})
    arguments = ["inspect", "--token-file", str(token_file), "--jwks", str(jwks)]
    assert cli.run([*arguments, "--format", "sarif"]) == 2
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert [item["ruleId"] for item in results] == ["JWT-SIGNATURE-VERIFICATION"]
    assert "pip install 'cryptography>=42'" in results[0]["message"]["text"]


def test_symmetric_verification_needs_no_backend(tmp_path: Path) -> None:
    token = make_token({"alg": "HS256", "typ": "JWT"}, CLEAN, hs256(HMAC_KEY))
    key = tmp_path / "hmac.key"
    key.write_bytes(HMAC_KEY)
    jwks = write_jwks(tmp_path / "jwks.json", oct_jwk())
    for source in ({"key_path": key}, {"jwks_path": jwks}):
        assert inspect_token(token, now=NOW, **source)["verification"]["status"] == "verified"


def test_unknown_algorithm_is_unsupported_not_unavailable(tmp_path: Path) -> None:
    jwks = write_jwks(tmp_path / "jwks.json", oct_jwk())
    token = make_token({"alg": "RS999", "typ": "JWT"}, CLEAN, hs256(HMAC_KEY))
    verification = inspect_token(token, jwks_path=jwks, now=NOW)["verification"]
    assert verification["status"] == "unsupported"
