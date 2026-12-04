from __future__ import annotations

import time
from pathlib import Path

import pytest

from agent_sandbox import manage, proxyctl
from agent_sandbox.egress import Policy, Upstream
from agent_sandbox.project import Project, project_for
from agent_sandbox.proxy import ProxySettings
from agent_sandbox.util import SandboxError

from .fakes import FakeEngine, done
from .test_sandbox import IMAGE

CONFIG = ProxySettings()


@pytest.fixture
def project(repo: Path) -> Project:
    manage.init_project(project_for(repo), IMAGE)
    return project_for(repo)


def pushed(engine: FakeEngine, project: Project, name: str) -> str:
    return engine.files[(project.proxy_container, f"/var/lib/asb/{name}")]


def policy(engine: FakeEngine, project: Project, tier: str) -> Policy:
    return Policy.from_json(pushed(engine, project, f"{tier}.json"))


def test_base_tier_is_pushed_with_a_copy_as_net_tier(
    project: Project, monkeypatch: pytest.MonkeyPatch, isolated_dirs: Path
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://user:secret@corp:3128")
    monkeypatch.setenv("NO_PROXY", ".corp.example")
    engine = FakeEngine()
    entries = proxyctl.write_base_tier(engine, project, CONFIG, "172.18.0.0/16")
    assert "api.anthropic.com" in entries and "pypi.org" not in entries
    assert engine.copies == [(project.proxy_container, ["base.json", "net.json"])]
    base = policy(engine, project, "base")
    assert base.allowlist == tuple(entries) and not base.allow_all
    assert base.upstream == Upstream("http", "corp", 3128, "user", "secret")
    assert base.no_proxy == (".corp.example",)
    assert base.clients == "172.18.0.0/16" and base.connect_ports == (443,)
    assert policy(engine, project, "net") == base
    assert not any("user:secret" in p.read_text() for p in isolated_dirs.rglob("*") if p.is_file())


def test_settings_go_into_every_tier(project: Project) -> None:
    engine = FakeEngine()
    settings = ProxySettings((443, 8443), passthrough=(".bank.example",), trusted_cas="PEM")
    proxyctl.write_base_tier(engine, project, settings, None)
    for tier in ("base", "net"):
        assert policy(engine, project, tier).connect_ports == (443, 8443)
        assert policy(engine, project, tier).passthrough == (".bank.example",)
        assert policy(engine, project, tier).trusted_cas == "PEM"


def test_no_proxy_star_means_no_upstream(project: Project, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://corp:3128")
    monkeypatch.setenv("NO_PROXY", "*")
    engine = FakeEngine()
    proxyctl.write_base_tier(engine, project, CONFIG, None)
    assert policy(engine, project, "base").upstream is None


def test_base_tier_does_not_clobber_running_session(project: Project) -> None:
    engine = FakeEngine()
    proxyctl.write_net_tier(engine, project, CONFIG, None, ["pypi.org"], allow_all=False)
    proxyctl.write_deadline(engine, project, time.time() + 60)
    proxyctl.write_base_tier(engine, project, CONFIG, None)
    assert engine.copies[-1][1] == ["base.json"]
    assert "pypi.org" in policy(engine, project, "net").allowlist


def test_net_tier_allow_all(project: Project) -> None:
    engine = FakeEngine()
    entries = proxyctl.write_net_tier(engine, project, CONFIG, None, ["10.1.2.3"], allow_all=True)
    assert engine.copies == [(project.proxy_container, ["net.json"])]
    net = policy(engine, project, "net")
    assert net.allow_all and "10.1.2.3" in net.allowlist and "10.1.2.3" in entries


def test_denylist_is_in_every_tier(project: Project) -> None:
    cfg = project.root / ".agent-sandbox"
    (cfg / "allow.extra").write_text(".example.com\n")
    (cfg / "deny").write_text("ads.example.com  # tracking\n")
    engine = FakeEngine()
    proxyctl.write_base_tier(engine, project, CONFIG, None)
    assert policy(engine, project, "base").denylist == ("ads.example.com",)
    for allow_all in (False, True):
        proxyctl.write_net_tier(engine, project, CONFIG, None, [], allow_all=allow_all)
        assert policy(engine, project, "net").denylist == ("ads.example.com",)


def test_allowlists_may_not_name_denied_hosts(project: Project) -> None:
    cfg = project.root / ".agent-sandbox"
    (cfg / "deny").write_text(".tracker.io\n")
    engine = FakeEngine()
    with pytest.raises(SandboxError, match=r"--allow: x\.tracker\.io \(denied by \.tracker\.io\)"):
        proxyctl.write_net_tier(engine, project, CONFIG, None, ["x.tracker.io"], allow_all=True)
    (cfg / "allow.extra").write_text("tracker.io\n")
    with pytest.raises(SandboxError, match=r"\.agent-sandbox/allow\.extra: tracker\.io"):
        proxyctl.write_base_tier(engine, project, CONFIG, None)
    assert engine.copies == []


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("block", r"\.agent-sandbox/block was renamed to .*/deny"),
        ("tinyproxy.conf", r"tinyproxy\.conf is no longer read.*connect_ports"),
    ],
)
def test_retired_files_are_refused(project: Project, name: str, message: str) -> None:
    (project.root / ".agent-sandbox" / name).write_text("ads.example.com\n")
    engine = FakeEngine()
    with pytest.raises(SandboxError, match=message):
        proxyctl.write_base_tier(engine, project, CONFIG, None)
    assert engine.copies == []


def test_deadline_is_pushed_and_mirrored(project: Project) -> None:
    engine = FakeEngine()
    engine.add("container", project.proxy_container, {})
    assert proxyctl.active_deadline(project) is None
    proxyctl.write_deadline(engine, project, time.time() - 5)
    assert proxyctl.read_deadline(project) is not None
    assert proxyctl.active_deadline(project) is None
    soon = time.time() + 5
    proxyctl.write_deadline(engine, project, soon)
    assert proxyctl.active_deadline(project) == int(soon)
    assert pushed(engine, project, "deadline") == f"{int(soon)}\n"
    proxyctl.clear_deadline(engine, project)
    assert proxyctl.read_deadline(project) is None
    assert pushed(engine, project, "deadline") == "0\n"


def test_clear_deadline_without_proxy(project: Project) -> None:
    engine = FakeEngine()
    proxyctl.clear_deadline(engine, project)
    assert engine.copies == []


def test_status_and_reload(project: Project) -> None:
    engine = FakeEngine()
    state = {"text": "base 1\n"}
    engine.on(("exec", project.proxy_container, "cat"), lambda args: state["text"])
    assert proxyctl.proxy_status(engine, project) == ("base", "1")
    assert proxyctl.proxy_state(engine, project) == "base"
    assert proxyctl.wait_for_state(engine, project, "base", timeout=1)
    assert not proxyctl.wait_for_state(engine, project, "net", timeout=0.4)

    def acknowledge(args: tuple[str, ...]) -> str:
        nonce = pushed(engine, project, "reload").strip()
        return f"net {nonce}\n"

    engine.on(("exec", project.proxy_container, "cat"), acknowledge)
    assert proxyctl.request_reload(engine, project, timeout=2)
    engine.on(("exec", project.proxy_container, "cat"), lambda args: done(args, "", 1))
    assert proxyctl.proxy_status(engine, project) is None
    assert not proxyctl.request_reload(engine, project, timeout=0.4)


def test_start_waits_for_this_runs_state(project: Project) -> None:
    engine = FakeEngine()
    state = {"text": "base 1\n"}  # left by the previous run
    engine.on(("exec", project.proxy_container, "cat"), lambda args: state["text"])

    def start(args: tuple[str, ...]) -> str:
        state["text"] = f"base {pushed(engine, project, 'reload')}"
        return ""

    engine.on(("start", project.proxy_container), start)
    proxyctl.start_and_wait(engine, project, timeout=2)
    engine.on(("start", project.proxy_container), lambda args: "")
    with pytest.raises(SandboxError, match="did not become ready"):
        proxyctl.start_and_wait(engine, project, timeout=0.4)


def test_read_proxy_ca(project: Project) -> None:
    engine = FakeEngine()
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    engine.on(("exec", project.proxy_container, "cat", "/var/lib/asb/ca.pem"), lambda args: pem)
    assert proxyctl.read_proxy_ca(engine, project) == pem
