from __future__ import annotations

import io
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from agent_sandbox import approval, manage, net, proxyctl
from agent_sandbox.egress import Event, Policy
from agent_sandbox.net import LogTail, Observed, render_bar, set_title
from agent_sandbox.project import project_for
from agent_sandbox.sandbox import Context
from agent_sandbox.util import SandboxError

from .fakes import FakeEngine
from .test_sandbox import IMAGE, make_ctx


def test_render_bar() -> None:
    assert render_bar(10, 10, width=4) == "[████]"
    assert render_bar(5, 10, width=4) == "[██░░]"
    assert render_bar(0, 10, width=4) == "[░░░░]"
    assert render_bar(20, 10, width=4) == "[████]"
    assert render_bar(1, 0, width=2) == "[░░]"


def test_set_title() -> None:
    assert set_title("agent-sandbox net - 04:59 remaining") == (
        "\x1b]2;agent-sandbox net - 04:59 remaining\x07"
    )


@pytest.mark.skipif(not Path("/proc/self/cmdline").exists(), reason="needs Linux /proc")
def test_process_name_rewrites_and_restores_the_command_line() -> None:
    cmdline = Path("/proc/self/cmdline")
    before = cmdline.read_bytes()
    name = net.ProcessName()
    assert name.area is not None
    name.set("agent-sandbox net - 04:59 remaining")
    argv0 = cmdline.read_bytes().split(b"\0")[0].decode()  # cut short if pytest's was shorter
    assert argv0
    assert "agent-sandbox\u00a0net\u00a0-\u00a004:59\u00a0remaining".startswith(argv0)
    name.restore()
    assert cmdline.read_bytes() == before


def test_log_tail_parses_process_output() -> None:
    script = (
        "printf '%s\\n' "
        '\'agent-sandbox-event {"host": "new.com", "port": 443, "outcome": "refused"}\''
        " '[12:00:00.000] some mitmproxy warning'"
        ' \'agent-sandbox-event {"host": "a.org", "port": 80, "outcome": "allowed"}\' >&2'
    )
    tail = LogTail(
        subprocess.Popen(
            ["sh", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
    )
    events: list[Event] = []
    end = time.monotonic() + 5
    while len(events) < 2 and time.monotonic() < end:
        events += tail.poll()
        time.sleep(0.05)
    tail.close()
    assert events == [Event("new.com", 443, "refused"), Event("a.org", 80, "allowed")]
    assert tail.poll() == []


def test_log_tail_close_stops_a_follower() -> None:
    tail = LogTail(subprocess.Popen(["sleep", "30"], stdout=subprocess.PIPE, text=True))
    tail.close()
    assert tail.process.returncode is not None


def test_observed_filtered_mode() -> None:
    seen = Observed(["api.anthropic.com"], allow_all=False)
    assert seen.add(Event("api.anthropic.com", 443, "allowed")) is None
    assert seen.add(Event("pypi.org", 443, "refused")) == "blocked: pypi.org"
    assert seen.add(Event("pypi.org", 443, "refused")) is None
    seen.add(Event("a.org", 443, "refused"))
    assert seen.add(Event("example.com", 22, "port")) == "blocked (port 22): example.com"
    misdirected = seen.add(Event("evil.com", 443, "misdirected", "github"))
    assert misdirected is not None and "credential 'github' was sent to evil.com" in misdirected
    untrusted = seen.add(Event("jdk.example", 443, "untrusted"))
    assert untrusted is not None and untrusted.startswith("TLS refused by the client: jdk.example")
    unresolved = seen.add(Event("pypi.corp", 443, "unresolved", "Name or service not known"))
    assert (
        unresolved
        == "unknown host: pypi.corp (the proxy cannot resolve it: Name or service not known)"
    )
    unverified = seen.add(Event("pypi.corp", 443, "unverified", "self-signed certificate"))
    assert unverified is not None and "pypi.corp (self-signed certificate;" in unverified
    assert "[tls] ca_files" in unverified
    assert seen.candidates() == [("pypi.org", 2), ("a.org", 1)]


def test_observed_allow_all_mode() -> None:
    seen = Observed([".github.com"], allow_all=True)
    assert seen.add(Event("api.github.com", 443, "allowed")) is None
    assert seen.add(Event("pypi.org", 443, "allowed")) == "outside allowlists: pypi.org"
    assert seen.add(Event("pypi.org", 443, "allowed")) is None
    internal = Event("git.corp.example", 443, "internal")
    assert seen.add(internal) == "blocked (internal): git.corp.example"
    assert seen.add(internal) is None
    assert seen.candidates() == [("pypi.org", 2)]


def test_observed_path_refusals_are_shown_but_never_candidates() -> None:
    seen = Observed(["github.com/myorg"], allow_all=True)
    assert seen.add(Event("github.com", 443, "allowed")) is None  # listed, for some paths
    path = Event("github.com", 443, "refused", "/other/repo")
    assert seen.add(path) == "blocked (path rules): github.com/other/repo"
    assert seen.add(path) is None
    assert seen.add(Event("github.com", 443, "refused", "/third")) is not None
    denied = Event("github.com", 443, "denied", "/myorg/secret")
    assert seen.add(denied) == "blocked (denylist): github.com/myorg/secret"
    assert seen.candidates() == []


def test_observed_denylist_is_reported_but_never_a_candidate() -> None:
    for allow_all in (False, True):
        seen = Observed([".example.com"], allow_all=allow_all)
        ads = Event("ads.example.com", 443, "denied")
        assert seen.add(ads) == "blocked (denylist): ads.example.com"
        assert seen.add(ads) is None
        assert seen.candidates() == []


@pytest.fixture
def configured(repo: Path) -> Path:
    manage.init_project(project_for(repo), IMAGE)
    return repo


def test_append_to_extra_updates_approval(configured: Path) -> None:
    ctx = make_ctx(configured)
    path = configured / ".agent-sandbox" / "allow.extra"
    path.write_text(path.read_text() + "pypi.org")  # no trailing newline
    approval.record(ctx.project)
    net.append_to_extra(ctx, ["pypi.org", "files.pythonhosted.org", ".npmjs.org"])
    text = path.read_text()
    assert "pypi.org\n\n# added by `agent-sandbox net`" in text
    assert text.endswith("files.pythonhosted.org\n.npmjs.org\n")
    assert approval.is_approved(ctx.project)
    net.append_to_extra(ctx, ["pypi.org"])
    assert path.read_text() == text


def running_ctx(configured: Path) -> Context:
    engine = FakeEngine()
    ctx = make_ctx(configured, engine)
    engine.add("container", ctx.project.proxy_container, {}, State={"Status": "running"})
    engine.add("network", ctx.project.network, {}, IPAM={"Config": [{"Subnet": "172.30.0.0/16"}]})
    return ctx


def test_net_needs_running_proxy(configured: Path) -> None:
    ctx = make_ctx(configured)
    with pytest.raises(SandboxError, match="not running"):
        net.run_net(ctx, duration=60, allow=[], allow_all=False, extend=False)


def test_net_rejects_bad_hosts_and_missing_duration(configured: Path) -> None:
    ctx = running_ctx(configured)
    with pytest.raises(SandboxError, match="wildcards"):
        net.run_net(ctx, duration=60, allow=["*.x.com"], allow_all=False, extend=False)
    with pytest.raises(SandboxError, match="duration is required"):
        net.run_net(ctx, duration=None, allow=[], allow_all=False, extend=False)


def test_second_session_needs_extend(configured: Path) -> None:
    ctx = running_ctx(configured)
    proxyctl.write_deadline(ctx.engine, ctx.project, time.time() + 300)
    with pytest.raises(SandboxError, match="--extend"):
        net.run_net(ctx, duration=60, allow=[], allow_all=False, extend=False)


def test_allow_all_needs_tty(configured: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = running_ctx(configured)
    monkeypatch.setattr(net, "is_tty", lambda: False)
    with pytest.raises(SandboxError, match="interactive"):
        net.run_net(ctx, duration=60, allow=[], allow_all=True, extend=False)
    assert proxyctl.read_deadline(ctx.project) is None


def test_net_session_starts_without_runtime_dir(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = running_ctx(configured)
    monkeypatch.setattr(proxyctl, "wait_for_state", lambda engine, project, wanted: True)
    monkeypatch.setattr(net, "_watch", lambda ctx, entries, session, **_kw: 0)
    assert net.run_net(ctx, duration=30, allow=[], allow_all=False, extend=False) == 0
    assert proxyctl.active_deadline(ctx.project) is not None


def test_extend_with_live_owner_only_moves_deadline(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = running_ctx(configured)
    start = time.time() + 100
    proxyctl.write_deadline(ctx.engine, ctx.project, start)
    monkeypatch.setattr(proxyctl, "request_reload", lambda engine, project: True)
    monkeypatch.setattr(net, "owner_alive", lambda ctx: True)
    assert net.run_net(ctx, duration=60, allow=["pypi.org"], allow_all=False, extend=True) == 0
    assert proxyctl.read_deadline(ctx.project) == int(start + 60)
    engine, proxy_name = ctx.engine, ctx.project.proxy_container
    assert isinstance(engine, FakeEngine)
    policy = Policy.from_json(engine.files[(proxy_name, "/var/lib/asb/net.json")])
    assert "pypi.org" in policy.allowlist and policy.clients == "172.30.0.0/16"
    # the policy first, then the deadline that activates it
    assert [names for _, names in engine.copies[-2:]] == [["net.json"], ["deadline"]]


class _QuietLog:
    def __init__(self, process: object) -> None:
        pass

    def poll(self) -> list[Event]:
        return []

    def close(self) -> None:
        pass


@pytest.mark.parametrize(
    ("deadline", "interrupt", "message", "code"),
    [
        (lambda: time.time() - 1, False, "Network session expired.", 0),
        (lambda: None, False, "Network session stopped from another terminal.", 0),
        (lambda: time.time() + 100, True, "Network session ended early.", 130),
    ],
)
def test_watch_tells_how_the_session_ended(
    configured: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    deadline: Callable[[], float | None],
    interrupt: bool,
    message: str,
    code: int,
) -> None:
    ctx = running_ctx(configured)

    interrupts = [KeyboardInterrupt()] if interrupt else []

    def sleep(seconds: float) -> None:  # Ctrl-C arrives once, during the countdown
        if interrupts:
            raise interrupts.pop()

    monkeypatch.setattr(net, "_install_signal_handlers", lambda: None)
    monkeypatch.setattr(net, "LogTail", _QuietLog)
    monkeypatch.setattr(proxyctl, "follow_log", lambda engine, project, since: None)
    monkeypatch.setattr(proxyctl, "read_deadline", lambda project: deadline())
    monkeypatch.setattr(proxyctl, "wait_for_state", lambda engine, project, wanted: True)
    monkeypatch.setattr(net, "offer_promotion", lambda ctx, observed: None)
    monkeypatch.setattr(time, "sleep", sleep)
    assert net._watch(ctx, [], net.NetSession(), total=100, since=time.time()) == code
    assert message in capsys.readouterr().err


def test_stop_net(configured: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = running_ctx(configured)
    net.stop_net(ctx)  # nothing active: just a message
    proxyctl.write_deadline(ctx.engine, ctx.project, time.time() + 100)
    monkeypatch.setattr(
        proxyctl, "wait_for_state", lambda engine, project, wanted: wanted == "base"
    )
    net.stop_net(ctx)
    assert proxyctl.read_deadline(ctx.project) is None


class _TtyStderr(io.StringIO):
    encoding = "utf-8"

    def isatty(self) -> bool:
        return True


def test_watch_shows_the_time_left_in_the_terminal_title(
    configured: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = running_ctx(configured)
    stderr = _TtyStderr()
    interrupts = [KeyboardInterrupt()]

    def sleep(seconds: float) -> None:  # Ctrl-C arrives once, during the countdown
        if interrupts:
            raise interrupts.pop()

    monkeypatch.setattr(sys, "stderr", stderr)
    monkeypatch.setattr(net, "_install_signal_handlers", lambda: None)
    monkeypatch.setattr(net, "LogTail", _QuietLog)
    monkeypatch.setattr(proxyctl, "follow_log", lambda engine, project, since: None)
    monkeypatch.setattr(proxyctl, "read_deadline", lambda project: time.time() + 299.5)
    monkeypatch.setattr(proxyctl, "wait_for_state", lambda engine, project, wanted: True)
    monkeypatch.setattr(net, "offer_promotion", lambda ctx, observed: None)
    monkeypatch.setattr(time, "sleep", sleep)
    net._watch(ctx, [], net.NetSession(), total=300, since=time.time())
    out = stderr.getvalue()
    title = set_title("agent-sandbox net - 05:00 remaining")
    assert net.TITLE_PUSH in out
    assert out.index(net.TITLE_PUSH) < out.index(title) < out.index(net.TITLE_POP)
