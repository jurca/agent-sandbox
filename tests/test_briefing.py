from __future__ import annotations

from pathlib import Path

import pytest

from agent_sandbox import briefing, trust
from agent_sandbox.config import CredentialSpec
from agent_sandbox.engine import EngineError
from agent_sandbox.project import Project, project_for

from .fakes import FakeEngine

GITHUB = CredentialSpec(
    "github", ("api.github.com", "github.com", ".githubusercontent.com"), ("env", "T"),
    env=("GH_TOKEN",), git=True,
)  # fmt: skip
CLAUDE = "/etc/claude-code/CLAUDE.md"


@pytest.fixture
def project(repo: Path) -> Project:
    return project_for(repo)


def test_render_without_credentials() -> None:
    text = briefing.render(Path("/w"), "ro", [], [])
    assert text.startswith(briefing.MARKER + "\n")
    assert "`/w` is the user's working tree" in text
    assert "`.agent-sandbox/` (the sandbox's configuration) is read-only" in text
    assert "`.git` is read-only" in text and "/etc/agent-sandbox/ca-bundle.pem" in text
    assert "## Credentials" not in text


def test_render_without_git() -> None:
    text = briefing.render(Path("/w"), "ro", [], [], repo=False)
    assert "not a git repository" in text and "`git init` fails" in text
    assert "repositories inside" not in text  # none there
    text = briefing.render(Path("/w"), "rw", [], [], repo=False)
    assert "not a git repository" in text and "read-only directory" not in text


def test_render_with_repositories_inside() -> None:
    names = [f"r{i}" for i in range(7)]
    text = briefing.render(Path("/w"), "ro", [], [], repositories=names, inside=[".git", ".vscode"])
    assert (
        "In the repositories inside the workspace (`r0`, `r1`, `r2`, `r3`, `r4` and 2 more), "
        "`.git`, `.vscode` are read-only as well: history" in text
    )
    text = briefing.render(Path("/w"), "rw", [], [], repositories=["r"], inside=[".vscode"])
    assert "(`r`), `.vscode` are read-only as well.\n" in text


def test_render_with_git_rw_protected_paths_and_credentials() -> None:
    other = CredentialSpec("hidden", ("x.io",), ("env", "T"), headers=("X-Key",))
    text = briefing.render(Path("/w"), "rw", [".env", "secrets/"], [GITHUB, other])
    assert "`.agent-sandbox/`, `.env`, `secrets/` are read-only" in text
    assert "`.git` is read-only" not in text
    assert (
        "- `github`: `$GH_TOKEN`, git (https://api.github.com, https://github.com); works on "
        "api.github.com, github.com, githubusercontent.com and its subdomains, in the "
        "Authorization header." in text
    )
    assert (
        "- `hidden`: no variable (you cannot use it); works on x.io, in the X-Key header." in text
    )


def test_update_reports_changes(project: Project) -> None:
    assert briefing.update(project, "ro", [], [])
    assert not briefing.update(project, "ro", [], [])
    assert briefing.update(project, "ro", [], [GITHUB])
    target = trust.host_dir(project) / "AGENTS.md"
    assert "## Credentials" in target.read_text() and target.stat().st_mode & 0o777 == 0o644


def test_install_for_claude(project: Project, capsys: pytest.CaptureFixture[str]) -> None:
    engine, container = FakeEngine(), project.workspace_container
    briefing.update(project, "ro", [], [])
    briefing.install_for_claude(engine, project)
    assert engine.files[(container, CLAUDE)].startswith(briefing.MARKER)
    briefing.update(project, "ro", [], [GITHUB])
    briefing.install_for_claude(engine, project)  # ours: replaced
    assert "## Credentials" in engine.files[(container, CLAUDE)]
    assert capsys.readouterr().err == ""
    engine.files[(container, CLAUDE)] = "the image's own\n"
    briefing.install_for_claude(engine, project)
    assert engine.files[(container, CLAUDE)] == "the image's own\n"
    assert "has its own /etc/claude-code/CLAUDE.md" in capsys.readouterr().err


def test_install_for_claude_only_warns_on_failure(
    project: Project, capsys: pytest.CaptureFixture[str]
) -> None:
    class Failing(FakeEngine):
        def read_file(self, container: str, path: str) -> bytes | None:
            raise EngineError("no such container")

    briefing.update(project, "ro", [], [])
    briefing.install_for_claude(Failing(), project)
    assert "was not written: no such container" in capsys.readouterr().err
