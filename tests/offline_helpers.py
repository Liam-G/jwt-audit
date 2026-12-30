"""Token and JWKS builders for offline tests; must not import cryptography."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

NOW = 1_700_000_000
HMAC_KEY = b"0123456789abcdef0123456789abcdef"
CLEAN = {
    "iss": "https://issuer.example.test",
    "aud": "https://api.example.test",
    "sub": "user-123",
    "iat": NOW - 10,
    "exp": NOW + 600,
    "jti": "tok-001",
}

Signer = Callable[[bytes], bytes]


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(header: dict[str, Any], payload: dict[str, Any], sign: Signer) -> str:
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    return f"{signing_input}.{b64(sign(signing_input.encode()))}"


def hs256(key: bytes) -> Signer:
    return lambda data: hmac.new(key, data, hashlib.sha256).digest()


def write_jwks(path: Path, *keys: Any) -> Path:
    path.write_text(json.dumps({"keys": list(keys)}), encoding="utf-8")
    return path


def oct_jwk(**extra: Any) -> dict[str, Any]:
    return {"kty": "oct", "k": b64(HMAC_KEY), **extra}


def issue_ids(result: dict[str, Any]) -> list[str]:
    return [issue["id"] for issue in result["issues"]]
