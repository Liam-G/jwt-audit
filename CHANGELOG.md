# Changelog

All notable changes are documented here. This project follows semantic versioning.

## Unreleased

- The message about the missing optional dependency suggested installing the extra of this
  package, which is not on PyPI. It now names `cryptography` itself.
- Release files carry a build provenance attestation (`gh attestation verify`).

## 0.4.1 - 2026-12-30

This release corrects the offline inspection and release tooling written for 0.4.0. Version 0.4.0
was never tagged or published, so 0.4.1 is the first release that contains either.

### Security

- `inspect --jwks` could print the whole matching JWK, including the symmetric secret `k` or the
  private member `d`, in text, JSON, and SARIF reports when the token used an algorithm the JWT
  library does not support. Reports no longer contain library error text or non-string JWK members.
- Text reports no longer pass terminal control characters from the token's `alg` and `crit` through
  to the terminal.

### Fixed

- A requested signature verification that was not carried out (status `unavailable`) exited `0` and
  was missing from SARIF. Every status other than `verified` now exits `2` and is a SARIF result.
  Algorithms the tool cannot verify have the new status `unsupported` instead of `failed`.
- Valid signatures were reported as `failed` because of unrelated claims or headers (a numeric
  `sub` or `jti`, a future `nbf`, a supported `crit` extension), depending on the PyJWT version.
  For the same reason `JWT007` could miss a token signed with a weak secret. The signature is now
  checked on its own.
- With older PyJWT versions, `ES256` signatures by keys on another curve and tokens with a
  non-string `kid` were reported as `verified`. Both now fail with every supported PyJWT version.
  A non-string `kid` is also reported as `JWT010`.
- `HS*` tokens could be verified against a DER-encoded public key, private key, or certificate;
  only PEM was refused. An empty HMAC key is now refused too.
- Private keys, malformed `oct` JWKs, hostile certificates, deeply nested JSON, and very large
  numbers caused tracebacks. One unusable JWKS entry no longer prevents the others from being tried.
- A token without a usable `alg`, or with an empty signature, was not reported. It is now `JWT001`.
- Token segments that are not unpadded base64url, and the literals `NaN` and `Infinity`, were
  accepted. They are now rejected as invalid input, in the signature as well.
- `iat`, `nbf`, and `exp` values that are not finite numbers were ignored. They are now `JWT012`.
- `--expected-typ` switched off the check for a `nonce` in an access token.
- `--strict` rejected registered `typ` values such as `vc+jwt` and `statuslist+jwt`.
- `matched_kid` repeated the token's `kid` when verifying with `--key`, which has no key ID. It is
  now `null`.
- Assigning `Scanner.delay` or `Scanner.timeout` after construction had no effect in 0.4.0.
- Inspection SARIF results now have a `region`, which GitHub code scanning requires.
- The GitHub Action ignored boolean typos such as `strict: "True"` and did not upload reports
  written outside the workspace.
- The release workflow could not create a GitHub Release, and tried only after publishing to PyPI.
- The Debian package did not build-depend on `python3-cryptography`, which its tests need, and
  `uv.lock` was out of date.

### Changed

- A missing `jti` is reported only with `--strict`, because the claim is optional. In 0.4.0 it made
  otherwise clean tokens exit `2`.
- Usage errors exit `1`, as documented for configuration errors, instead of `2`, which means that
  findings exist. This applies to every subcommand.
- The release workflow creates the GitHub Release with `SHA256SUMS` first. Publishing to PyPI is a
  separate job that runs only when the repository variable `PYPI_PUBLISH` is `true`, or later by
  hand for an existing tag. Both upload only files built from the tag in the same run.

## 0.4.0 - 2026-12-29

### Added

- Offline JWT inspection rules `JWT011` (`crit` header validation per RFC 7515 §4.1.11),
  `JWT012` (`nbf`/`iat`/`exp` timestamp consistency), `JWT013` (missing `jti`, weak/deprecated
  algorithms, and `--require-asymmetric` enforcement), and `JWT014` (malformed, missing in
  `--strict` mode, or mismatched `typ` header).
- Offline signature verification via `jwt-audit inspect --jwks <file>` and `--key <pem-file>`
  with algorithm/`kid` matching and optional `[asymmetric]` (`cryptography`) extra.
- `jwt-audit rules`, `jwt-audit explain <RULE_ID>`, and `jwt-audit inspect --explain` for
  browsing all `JWT001`–`JWT014` rule definitions, RFC references, and remediation guidance.
- SARIF 2.1.0 output for `jwt-audit inspect --format sarif`.
- Composite GitHub Action (`action.yml`) for offline JWT inspection with Code Scanning SARIF upload.
- PyPI Trusted Publishing and GitHub Release workflow (`.github/workflows/release.yml`).
- Active tests for empty, null-byte, and literal-null HMAC signing keys.
- Algorithm/parser mutations covering non-canonical `none` casing, empty signatures,
  missing or JSON-null algorithms, and conflicting duplicate `alg` header members.
- Independent CLI switches for enabling or disabling key edge cases and algorithm mutations.
- Stable vulnerability classes and dedicated SARIF rule IDs for the new attack families.

### Changed

- Extracted HTTP transport, rate-limiting, and retry helpers into `jwt_audit.http_client` and
  baseline denial/redirect/discovery helpers into `jwt_audit.baseline`, while preserving all
  public re-exports from `jwt_audit.scanner`.
- Replaced `assert` in retry handling with explicit error handling and enabled Ruff `S101`
  enforcement for `src/`.
- Cleaned legacy local-artifact exclusions from `pyproject.toml`.

## 0.3.0 - 2026-10-15

### Added

- OpenAPI JSON/YAML path import, curated endpoint packs, and bounded `FUZZ` template expansion.
- Custom JSON/YAML/JSONL payload corpora, typed CLI claims, and base-token claim seeding.
- Explicit HTTP method, algorithm, header-layout, and unsigned-token controls.
- Global request-rate, request-count, runtime, endpoint, and candidate limits.
- Retry/backoff handling for connection failures, timeouts, `429`, and transient gateway failures.
- No-traffic dry-run plans and partial-result notes when a hard limit stops a scan.

### Changed

- Discovery now tries each configured method in order after `405 Method Not Allowed`.
- Reports count endpoints actually tested when a scan stops early.

## 0.2.0 - 2026-10-15

### Added

- Safe, standard, and deep active-scan profiles.
- 28 standard and 33 deep identity/privilege payload mutations.
- HS256, HS384, HS512, alternate header ordering, and `alg=none` candidates.
- Optional RSA/HMAC algorithm-confusion candidates using supplied public keys.
- Common endpoint and placeholder-secret dictionaries.
- GET discovery, POST-on-405 fallback, denial-body matching, same-origin redirect handling, and confirmation requests.
- Concurrent multi-target scanning with bounded workers and request delay.
- Offline token inspection and candidate-secret verification.
- Text, JSON, and SARIF 2.1.0 reports.
- Debian-family packaging, manual page, and autopkgtest metadata.

### Changed

- Findings identify wordlist source lines and secret fingerprints without storing working tokens or raw secrets.
- Active scan results require a repeatable unauthenticated denial baseline.

## 0.1.0 - 2026-10-15

- Initial authorization-first weak-secret validator.
