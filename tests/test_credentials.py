from __future__ import annotations

import dataclasses
import os
import re
import string
import subprocess
import time
from pathlib import Path

import pytest

from agent_sandbox import credentials, proxyctl
from agent_sandbox.config import CredentialSpec, ProjectConfig, UserConfig
from agent_sandbox.egress import Event
from agent_sandbox.project import Project, project_for
from agent_sandbox.util import SandboxError

from .fakes import FakeEngine

REAL = "ghp_" + "aB3" * 12


def spec(name: str = "github", **changes: object) -> CredentialSpec:
    base = CredentialSpec(
        name=name,
        hosts=("api.github.com", "github.com"),
        source=("env", "REAL_TOKEN"),
        env=("GH_TOKEN",),
    )
    return dataclasses.replace(base, **changes)


@pytest.fixture
def project(repo: Path, monkeypatch: pytest.MonkeyPatch) -> Project:
    monkeypatch.setenv("REAL_TOKEN", REAL)
    return project_for(repo)


@pytest.mark.parametrize(
    ("value", "prefix", "pattern"),
    [(REAL, None, r"ghp_[A-Za-z0-9]{36}"),
     ("sk-ant-api03-" + "x_Y-z" * 10, None, r"sk-ant-api03-[a-zA-Z_-]{50}"),
     ("github_pat_" + "A1_" * 20, None, r"github_pat_[A-Z0-9_]{60}"),
     ("0123456789abcdef" * 2, None, r"[0-9a-f]{32}"),
     ("tok." + "Ab1" * 8, "tok.", r"tok\.[A-Za-z0-9]{24}"),
     ("abc" + "Q" * 20, "zzz", r"zzz[A-Z]{20}")],
)  # fmt: skip
def test_placeholders_look_like_the_value(value: str, prefix: str | None, pattern: str) -> None:
    placeholder = credentials.make_placeholder(value, prefix)
    assert len(placeholder) == len(value) and placeholder != value
    assert re.fullmatch(pattern, placeholder), placeholder


def test_short_values_get_no_placeholder() -> None:
    with pytest.raises(SandboxError, match="too short"):
        credentials.make_placeholder("ghp_" + "a" * 11)


def test_read_value(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("T", f" {REAL}\n")
    assert credentials.read_value(spec(source=("env", "T"))) == REAL
    (tmp_path / "t").write_text(REAL + "\n")
    assert credentials.read_value(spec(source=("file", str(tmp_path / "t")))) == REAL
    assert credentials.read_value(spec(source=("cmd", "echo", REAL))) == REAL
    for source, message in [
        (("env", "UNSET_TOKEN"), "not set"),
        (("file", str(tmp_path / "missing")), "cannot read"),
        (("cmd", "false"), "exit code 1"),
        (("cmd", "/no/such/command"), "failed"),
        (("cmd", "printf", "a\\nb"), "single non-empty line"),
    ]:
        with pytest.raises(SandboxError, match=message):
            credentials.read_value(spec(source=source))


def test_check() -> None:
    passthrough, reserved = (".corp.example",), ("SSL_CERT_FILE",)
    credentials.check([spec()], ProjectConfig(), passthrough, reserved)
    for bad, config, message in [
        (spec(), ProjectConfig(env_pass=["GH_TOKEN"]), "also set by"),
        (spec(env=("SSL_CERT_FILE",)), ProjectConfig(), "also set by"),
        (spec(source=("env", "TOKEN")), ProjectConfig(env_pass=["TOKEN"]), "real value"),
        (spec(hosts=("git.corp.example",)), ProjectConfig(), "passthrough"),
    ]:
        with pytest.raises(SandboxError, match=message):
            credentials.check([bad], config, passthrough, reserved)


def test_placeholders_are_kept_and_the_risk_is_told_once(
    project: Project, capsys: pytest.CaptureFixture[str]
) -> None:
    (first,) = credentials.load(project, [spec()])
    assert first.value == REAL and first.placeholder != REAL and len(first.placeholder) == len(REAL)
    assert first.hosts == ("api.github.com", "github.com")
    assert "can do ANYTHING the token allows" in capsys.readouterr().err
    os.environ["REAL_TOKEN"] = "ghp_" + "rotated" * 6
    (again,) = credentials.load(project, [spec()])
    assert again.placeholder == first.placeholder and again.value.endswith("rotated")
    assert capsys.readouterr().err == ""
    store = Path(os.environ["AGENT_SANDBOX_STATE_DIR"]) / "credentials" / f"{project.id}.json"
    assert oct(store.stat().st_mode & 0o777) == "0o600" and REAL not in store.read_text()
    credentials.forget(project.id)
    assert credentials.stored(project) == {}


def test_what_the_sandbox_gets(project: Project) -> None:
    specs = [spec(git=True), spec("other", env=(), source=("env", "REAL_TOKEN"))]
    assert credentials.sandbox_env(project, specs) == {}  # nothing before the first load
    loaded = credentials.load(project, specs)
    placeholder = loaded[0].placeholder
    assert credentials.sandbox_env(project, specs) == {"GH_TOKEN": placeholder}
    entries = credentials.git_config(project, specs)
    assert [key for key, _ in entries] == [
        "credential.https://api.github.com.helper",
        "credential.https://api.github.com.helper",
        "credential.https://github.com.helper",
        "credential.https://github.com.helper",
    ]
    assert entries[0][1] == "" and placeholder in entries[1][1]


def test_git_asks_the_helper(project: Project, tmp_path: Path) -> None:
    """The helper as git runs it: through the shell, with "get" (and nothing for "store")."""
    credentials.load(project, [spec(git=True)])
    entries = credentials.git_config(project, [spec(git=True)])
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_CONFIG_COUNT": str(len(entries) + 1),
        "GIT_CONFIG_KEY_0": "credential.helper",  # one the image might configure
        "GIT_CONFIG_VALUE_0": "!echo password=from-the-image",
        "GIT_TERMINAL_PROMPT": "0",
    }
    for index, (key, value) in enumerate(entries, start=1):
        env[f"GIT_CONFIG_KEY_{index}"], env[f"GIT_CONFIG_VALUE_{index}"] = key, value
    answer = subprocess.run(
        ["git", "credential", "fill"],
        input="protocol=https\nhost=github.com\n\n",
        capture_output=True, text=True, env=env, check=True,
    ).stdout  # fmt: skip
    placeholder = credentials.stored(project)["github"]
    assert f"username=x-access-token\npassword={placeholder}\n" in answer


def test_misdirected_placeholders_are_reported_at_the_next_start(
    project: Project, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = FakeEngine()
    engine.on(("inspect",), lambda args: "")
    engine.on(("container", "inspect"), lambda args: '[{"State": {"Status": "running"}}]')
    seen: list[float] = []

    def events(engine: FakeEngine, project: Project, since: float) -> list[Event]:
        seen.append(since)
        return [Event("evil.com", 443, "misdirected", "github")] * 2 + [
            Event("evil.com", 443, "refused")
        ]

    monkeypatch.setattr(proxyctl, "events_since", events)
    credentials.report_misdirected(engine, project)  # the first start only records the time
    assert seen == [] and capsys.readouterr().err == ""
    before = time.time()
    credentials.report_misdirected(engine, project)
    assert seen and seen[0] <= before
    assert "'github' to evil.com (2x)" in capsys.readouterr().err


def test_applicable(repo: Path) -> None:
    user = UserConfig(credentials=[spec(), spec("work", workspaces=("/elsewhere",), env=())])
    assert [s.name for s in credentials.applicable(user, project_for(repo))] == ["github"]


def test_alphabet_keeps_the_kinds_of_characters() -> None:
    assert set(credentials._alphabet("abcXYZ-")) == set(
        string.ascii_lowercase + string.ascii_uppercase + "-"
    )
