"""Run the shell of the GitHub Action and release workflow, and check release metadata."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

from jwt_audit import __version__

ROOT = Path(__file__).resolve().parents[1]
ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")
BASH = shutil.which("bash")
needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not installed")


def release_workflow() -> str:
    return (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")


def shell_block(text: str, marker: str) -> str:
    """Return the first `run: |` block after marker."""
    lines = text[text.index(marker) :].splitlines()
    start = next(index for index, line in enumerate(lines) if line.strip() == "run: |")
    indent = len(lines[start]) - len(lines[start].lstrip())
    body: list[str] = []
    for line in lines[start + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body))


def job(text: str, name: str) -> str:
    match = re.search(rf"^  {re.escape(name)}:\n(?:(?:    .*)?\n)+", text + "\n", re.MULTILINE)
    assert match is not None, name
    return match.group(0)


def run_shell(
    script: str, cwd: Path, env: dict[str, str], **stubs: str
) -> subprocess.CompletedProcess[str]:
    """Run a block the way GitHub runs `shell: bash`, with stubs first on PATH."""
    assert BASH is not None
    bin_dir = cwd / "stub-bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in stubs.items():
        stub = bin_dir / name.replace("_", "-")
        stub.write_text(f"#!{BASH}\n{body}\n", encoding="utf-8")
        stub.chmod(0o755)
    return subprocess.run(
        [BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=cwd,
        env={"PATH": f"{bin_dir}:{os.environ['PATH']}", **env},
        capture_output=True,
        text=True,
        timeout=60,
    )


# --- composite action ----------------------------------------------------------------------------


def run_action(tmp_path: Path, *, exit_code: int = 0, **overrides: str) -> tuple[int, str, str]:
    output = tmp_path / "github-output"
    output.touch()
    env = {
        "GITHUB_OUTPUT": str(output),
        "JWT_TOKEN_FILE": "token.jwt",
        "JWT_JWKS": "",
        "JWT_KEY": "",
        "JWT_SECRET_FILE": "",
        "JWT_COMMON_SECRETS": "false",
        "JWT_REQUIRE_ASYMMETRIC": "false",
        "JWT_STRICT": "false",
        "JWT_EXPECTED_TYP": "",
        "JWT_SARIF_OUTPUT": "report.sarif",
        "JWT_UPLOAD_SARIF": "true",
        **overrides,
    }
    stub = f'printf "%s\\n" "$@" > args; exit {exit_code}'
    done = run_shell(shell_block(ACTION, "id: inspect"), tmp_path, env, jwt_audit=stub)
    arguments = tmp_path / "args"
    return (
        done.returncode,
        output.read_text(encoding="utf-8"),
        arguments.read_text(encoding="utf-8") if arguments.exists() else "",
    )


@needs_bash
@pytest.mark.parametrize(
    "name",
    ["JWT_COMMON_SECRETS", "JWT_REQUIRE_ASYMMETRIC", "JWT_STRICT", "JWT_UPLOAD_SARIF"],
)
@pytest.mark.parametrize("value", ["True", "yes", "1", ""])
def test_action_rejects_boolean_typos(tmp_path: Path, name: str, value: str) -> None:
    code, output, arguments = run_action(tmp_path, **{name: value})
    assert code == 1
    assert "exit-code=1" in output
    assert arguments == ""


@needs_bash
def test_action_passes_enabled_booleans(tmp_path: Path) -> None:
    _, _, arguments = run_action(tmp_path, JWT_STRICT="true", JWT_COMMON_SECRETS="true")
    assert "--strict" in arguments.splitlines()
    assert "--common-secrets" in arguments.splitlines()
    assert "--require-asymmetric" not in arguments


@needs_bash
@pytest.mark.parametrize(("exit_code", "ready"), [(0, True), (2, True), (1, False)])
def test_action_uploads_only_a_report_it_wrote(tmp_path: Path, exit_code: int, ready: bool) -> None:
    code, output, _ = run_action(tmp_path, exit_code=exit_code)
    assert code == 0
    assert f"exit-code={exit_code}" in output
    assert ("sarif-ready=true" in output) is ready
    # hashFiles() only sees the workspace, so a report written elsewhere was never uploaded.
    assert "hashFiles" not in ACTION


# --- release workflow ----------------------------------------------------------------------------


@needs_bash
@pytest.mark.parametrize(
    ("tag", "expected"), [(f"v{__version__}", 0), ("v9.9.9", 1), (__version__, 1)]
)
def test_release_requires_the_tag_to_match_the_version(
    tmp_path: Path, tag: str, expected: int
) -> None:
    pytest.importorskip("tomllib")
    shutil.copy(ROOT / "pyproject.toml", tmp_path)
    package = tmp_path / "src/jwt_audit"
    package.mkdir(parents=True)
    shutil.copy(ROOT / "src/jwt_audit/__init__.py", package)
    block = shell_block(job(release_workflow(), "build"), "name: Check that the tag")
    done = run_shell(block, tmp_path, {"TAG_NAME": tag})
    assert done.returncode == expected, done.stdout + done.stderr


def test_github_release_does_not_depend_on_pypi() -> None:
    release = job(release_workflow(), "github-release")
    assert "needs: build\n" in release
    assert "pypi" not in release.lower()
    # The job has no checkout, so gh cannot infer the repository.
    assert "GH_REPO: ${{ github.repository }}" in release


def test_pypi_is_optional_and_can_run_later() -> None:
    workflow = release_workflow()
    publish = job(workflow, "pypi-publish")
    assert "vars.PYPI_PUBLISH == 'true'" in publish
    assert "github.event_name == 'workflow_dispatch'" in publish
    assert re.search(r"workflow_dispatch:\n    inputs:\n      tag:", workflow)
    assert "github.event_name == 'push'" in job(workflow, "build")
    # A dispatch input inside a script would be shell injection.
    assert "${{" not in shell_block(publish, "steps:")


@needs_bash
def test_release_files_and_checksums_reach_pypi_unchanged(tmp_path: Path) -> None:
    workflow = release_workflow()
    build = tmp_path / "build"
    (build / "dist").mkdir(parents=True)
    wheel, sdist = "jwt_audit-1-py3-none-any.whl", "jwt_audit-1.tar.gz"
    (build / "dist" / wheel).write_text("wheel")
    (build / "dist" / sdist).write_text("sdist")
    checksums = shell_block(job(workflow, "build"), "name: Write checksums")
    assert run_shell(checksums, build, {}).returncode == 0
    assets = build / "dist"
    assert {path.name for path in assets.iterdir()} == {wheel, sdist, "SHA256SUMS"}

    script = shell_block(job(workflow, "pypi-publish"), "steps:")
    # gh release download TAG --dir DIR
    stub = f'mkdir -p "$5" && cp {assets}/* "$5"/'

    def publish(name: str, tag: str) -> tuple[int, set[str]]:
        directory = tmp_path / name
        directory.mkdir()
        done = run_shell(script, directory, {"TAG_NAME": tag}, gh=stub)
        dist = directory / "dist"
        return done.returncode, {path.name for path in dist.iterdir()} if dist.exists() else set()

    assert publish("good", "v1") == (0, {wheel, sdist})
    for index, bad_tag in enumerate(("--repo=evil/x", "main", "v1; id", "")):
        assert publish(f"bad-tag-{index}", bad_tag) == (1, set())
    (assets / "extra-1-py3-none-any.whl").write_text("not in SHA256SUMS")
    assert publish("extra", "v1") == (1, set())
    (assets / "extra-1-py3-none-any.whl").rename(tmp_path / "moved")
    (assets / wheel).write_text("tampered")
    assert publish("tampered", "v1") == (1, set())


# --- metadata ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "pattern"),
    [
        ("pyproject.toml", r'^version = "([^"]+)"'),
        ("uv.lock", r'^name = "jwt-audit"\nversion = "([^"]+)"'),
        ("docs/jwt-audit.1", r'"jwt-audit ([^"]+)"'),
        ("debian/changelog", r"\Ajwt-audit \((.+)-\d+\)"),
        ("README.md", r"Liam-G/jwt-audit@v(\S+)"),
        ("CHANGELOG.md", r"^## (\S+) - "),
    ],
)
def test_every_version_reference_is_current(path: str, pattern: str) -> None:
    match = re.search(pattern, (ROOT / path).read_text(encoding="utf-8"), re.MULTILINE)
    assert match is not None
    assert match.group(1) == __version__


def test_debian_builds_and_tests_with_cryptography() -> None:
    build_depends = (ROOT / "debian/control").read_text(encoding="utf-8").split("\n\n")[0]
    assert "python3-cryptography" in build_depends
    assert "python3-cryptography" in (ROOT / "debian/tests/control").read_text(encoding="utf-8")
