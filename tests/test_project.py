from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from agent_sandbox import project
from agent_sandbox.project import (
    ensure_git_placeholder,
    find_project,
    git_layout,
    make_id,
    project_for,
)
from agent_sandbox.util import SandboxError

from .conftest import git, make_repo


def test_make_id() -> None:
    root = Path("/home/u/My Repo")
    digest = hashlib.sha256(b"/home/u/My Repo").hexdigest()[:8]
    assert make_id(root) == f"my-repo-{digest}"


def test_resource_names(repo: Path) -> None:
    p = project_for(repo)
    assert p.workspace_container == f"agent-sandbox-{p.id}"
    assert p.proxy_container == f"agent-sandbox-{p.id}-proxy"
    assert p.network == f"agent-sandbox-{p.id}-net"
    assert p.state_volume("per-workspace", ".claude") == f"agent-sandbox-state-{p.id}-claude"
    assert p.state_volume("per-workspace", ".config/x") == f"agent-sandbox-state-{p.id}-config-x"
    assert p.state_volume("login", ".claude") == "agent-sandbox-state-shared-login-claude"
    labels = p.labels("workspace")
    assert labels[project.LABEL_ROLE] == "workspace"
    assert labels[project.LABEL_WORKSPACE] == str(repo)


def test_find_project(repo: Path, tmp_path: Path) -> None:
    assert find_project(repo).root == repo
    (repo / "sub").mkdir()
    with pytest.raises(SandboxError, match="repository root"):
        find_project(repo / "sub")
    outside = tmp_path / "plain"
    outside.mkdir()
    with pytest.raises(project.NotARepositoryError, match="require_repo = false"):
        find_project(outside)


def test_find_project_without_repo(repo: Path, tmp_path: Path) -> None:
    assert find_project(repo, require_repo=False).repo  # a repository root stays one
    (repo / "sub").mkdir()
    sub = find_project(repo / "sub", require_repo=False)
    assert (sub.root, sub.repo) == (repo / "sub", False)
    plain = tmp_path / "plain"
    (plain / ".git").mkdir(parents=True)  # the empty placeholder of an earlier start
    assert not find_project(plain, require_repo=False).repo


@pytest.mark.parametrize("kind", ["file", "full", "symlink"])
def test_git_placeholder_refuses_a_stray_git(tmp_path: Path, kind: str) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    if kind == "file":
        (plain / ".git").write_text("gitdir: /nowhere\n")
    elif kind == "full":
        (plain / ".git").mkdir()
        (plain / ".git" / "config").write_text("[core]\n\tfsmonitor = evil\n")
    else:
        (tmp_path / "elsewhere").mkdir()
        (plain / ".git").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(SandboxError, match="git does not use it"):
        ensure_git_placeholder(plain)


def test_git_placeholder_is_an_empty_directory(tmp_path: Path) -> None:
    ensure_git_placeholder(tmp_path)
    ensure_git_placeholder(tmp_path)  # an existing empty one is fine
    assert (tmp_path / ".git").is_dir() and not any((tmp_path / ".git").iterdir())


def test_find_project_without_repo_refuses_git_directories(repo: Path) -> None:
    with pytest.raises(SandboxError, match="inside a git directory"):
        find_project(repo / ".git" / "refs", require_repo=False)


def test_find_project_without_repo_refuses_home_and_above(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home" / "me"
    (home / "work").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    for path in (home, home.parent, Path("/"), Path("/home")):
        with pytest.raises(SandboxError, match="holds a home directory"):
            find_project(path, require_repo=False)
    assert find_project(home / "work", require_repo=False).root == (home / "work").resolve()


def test_git_layout_plain_clone(repo: Path) -> None:
    layout = git_layout(repo)
    assert layout.git_path == repo / ".git" and not layout.is_file
    assert layout.external_dirs == ()


def test_git_layout_linked_worktree(repo: Path, tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    git(repo, "worktree", "add", "-q", str(tree))
    layout = git_layout(tree.resolve())
    assert layout.is_file
    assert layout.external_dirs == (repo / ".git",)


def test_git_layout_worktree_with_separate_git_dir(tmp_path: Path) -> None:
    main = tmp_path / "main"
    git(tmp_path, "init", "-q", "--separate-git-dir", str(tmp_path / "store.git"), str(main))
    layout = git_layout(main.resolve())
    assert layout.is_file
    assert layout.external_dirs == ((tmp_path / "store.git").resolve(),)


def test_git_layout_submodule(repo: Path, tmp_path: Path) -> None:
    make_repo(tmp_path / "lib")
    git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q",
        str(tmp_path / "lib"), "lib")  # fmt: skip
    layout = git_layout(repo / "lib")
    assert layout.is_file
    assert layout.external_dirs == (repo / ".git" / "modules" / "lib",)


def test_git_layout_rejects_symlink(tmp_path: Path, repo: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    (other / ".git").symlink_to(repo / ".git")
    with pytest.raises(SandboxError, match="symlink"):
        git_layout(other)
