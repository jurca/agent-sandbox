"""Talking to the proxy container: pushing tier configurations, deadline and reloads.

The proxy has no host mount. Files are copied in with `engine cp` (owned by the unprivileged
proxy user), its state is read with `engine exec`, and its log is the container log. The host
runtime directory only holds the CLI's own records (the deadline copy, the `net` session).
"""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

from . import proxy
from .config import ALLOW_BASE_FILE, ALLOW_EXTRA_FILE, DENY_FILE, PROJECT_DIR
from .egress import CA_FILE, PROXY_DIR, PROXY_UID, Event, parse_event
from .engine import Engine
from .project import Project
from .util import SandboxError, atomic_write, eprint, runtime_dir


def runtime_path(project: Project) -> Path:
    return runtime_dir() / project.id


def prepare_runtime(project: Project) -> Path:
    path = runtime_path(project)
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def push(engine: Engine, project: Project, files: dict[str, str]) -> None:
    engine.copy_in(project.proxy_container, PROXY_DIR, files, uid=PROXY_UID, gid=PROXY_UID)


def read_allowlist(project: Project, name: str) -> list[str]:
    path = project.root / PROJECT_DIR / name
    try:
        text = path.read_text()
    except FileNotFoundError:
        return []
    return proxy.parse_allow_text(text, f"{PROJECT_DIR}/{name}")


def read_allowlists(project: Project) -> tuple[list[str], list[str]]:
    """allow.base and allow.extra, checked against the denylist."""
    base = read_allowlist(project, ALLOW_BASE_FILE)
    extra = read_allowlist(project, ALLOW_EXTRA_FILE)
    proxy.check_denylist(
        read_denylist(project),
        {f"{PROJECT_DIR}/{ALLOW_BASE_FILE}": base, f"{PROJECT_DIR}/{ALLOW_EXTRA_FILE}": extra},
    )
    return base, extra


def read_denylist(project: Project) -> list[str]:
    check_retired_files(project)
    return read_allowlist(project, DENY_FILE)


def check_retired_files(project: Project) -> None:
    """Files that 0.4.0 renamed or retired. Ignoring them would silently change what the
    proxy lets through, so they are refused until the user acts."""
    directory = project.root / PROJECT_DIR
    if (directory / "block").exists():
        raise SandboxError(
            f"{PROJECT_DIR}/block was renamed to {PROJECT_DIR}/{DENY_FILE}. Rename the file "
            f"(merge it into {DENY_FILE} if both exist) and approve the change."
        )
    if (directory / "tinyproxy.conf").exists():
        raise SandboxError(
            f"{PROJECT_DIR}/tinyproxy.conf is no longer read: the proxy is mitmproxy now. "
            "Delete the file and approve the change; CONNECT ports other than 443 go into "
            "`[proxy] connect_ports` in config.toml."
        )


def render_tier(
    project: Project,
    settings: proxy.ProxySettings,
    tier: str,
    *,
    entries: list[str],
    subnet: str | None,
    allow_all: bool,
) -> dict[str, str]:
    env = proxy.read_proxy_env(os.environ)
    for warning in env.warnings:
        eprint(f"warning: {warning}")
    policy = proxy.tier_policy(
        env,
        entries=entries,
        allow_all=allow_all,
        denylist=read_denylist(project),
        settings=settings,
        subnet=subnet,
    )
    return {f"{tier}.json": policy.to_json()}


def write_base_tier(
    engine: Engine, project: Project, settings: proxy.ProxySettings, subnet: str | None
) -> list[str]:
    """Push the always-on tier (and a copy as the net tier while no `net` session runs)."""
    base, _ = read_allowlists(project)
    files = render_tier(project, settings, "base", entries=base, subnet=subnet, allow_all=False)
    if active_deadline(project) is None:
        files |= render_tier(project, settings, "net", entries=base, subnet=subnet, allow_all=False)
    push(engine, project, files)
    return base


def write_net_tier(
    engine: Engine,
    project: Project,
    settings: proxy.ProxySettings,
    subnet: str | None,
    extra_hosts: list[str],
    *,
    allow_all: bool,
) -> list[str]:
    base, extra = read_allowlists(project)
    proxy.check_denylist(read_denylist(project), {"--allow": extra_hosts})
    entries = proxy.merge_entries(base, extra, extra_hosts)
    files = render_tier(
        project, settings, "net", entries=entries, subnet=subnet, allow_all=allow_all
    )
    push(engine, project, files)
    return entries


# --- deadline: enforced by the proxy, mirrored on the host for the CLI ------------------


def read_deadline(project: Project) -> float | None:
    try:
        return float((runtime_path(project) / "deadline").read_text().strip())
    except (FileNotFoundError, ValueError):
        return None


def active_deadline(project: Project) -> float | None:
    deadline = read_deadline(project)
    return deadline if deadline is not None and deadline > time.time() else None


def write_deadline(engine: Engine, project: Project, deadline: float) -> None:
    push(engine, project, {"deadline": f"{int(deadline)}\n"})
    atomic_write(prepare_runtime(project) / "deadline", f"{int(deadline)}\n")


def clear_deadline(engine: Engine, project: Project) -> None:
    (runtime_path(project) / "deadline").unlink(missing_ok=True)
    if engine.exists("container", project.proxy_container):
        push(engine, project, {"deadline": "0\n"})


# --- proxy state ------------------------------------------------------------------------


def proxy_status(engine: Engine, project: Project) -> tuple[str, str] | None:
    """(tier, last reload nonce) as reported by the proxy, or None if it is not serving."""
    result = engine.run("exec", project.proxy_container, "cat", f"{PROXY_DIR}/state", check=False)
    if result.returncode != 0:
        return None
    tier, _, nonce = result.stdout.strip().partition(" ")
    return (tier, nonce) if tier else None


def proxy_state(engine: Engine, project: Project) -> str | None:
    status = proxy_status(engine, project)
    return status[0] if status else None


def wait_for_state(engine: Engine, project: Project, wanted: str, timeout: float = 8.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proxy_state(engine, project) == wanted:
            return True
        time.sleep(0.3)
    return False


def push_nonce(engine: Engine, project: Project) -> str:
    """A new reload nonce (pushed after the policies); the proxy reports it once applied."""
    nonce = str(time.time_ns())
    push(engine, project, {"reload": nonce + "\n"})
    return nonce


def wait_for_nonce(engine: Engine, project: Project, nonce: str, timeout: float) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        status = proxy_status(engine, project)
        if status and status[1] == nonce:
            return True
        time.sleep(0.3)
    return False


def request_reload(engine: Engine, project: Project, timeout: float = 8.0) -> bool:
    return wait_for_nonce(engine, project, push_nonce(engine, project), timeout)


def start_and_wait(engine: Engine, project: Project, timeout: float = 20.0) -> None:
    """Start the (stopped) proxy and wait until it serves. The nonce tells this run's state
    from what an earlier run left in the container."""
    nonce = push_nonce(engine, project)
    engine.run("start", project.proxy_container)
    if wait_for_nonce(engine, project, nonce, timeout):
        return
    logs = engine.run("logs", "--tail", "20", project.proxy_container, check=False)
    raise SandboxError(
        "The proxy container did not become ready.\n" + (logs.stdout + logs.stderr).strip()
    )


def read_proxy_ca(engine: Engine, project: Project) -> str:
    """The certificate of the running proxy's CA (new at every start of the proxy)."""
    result = engine.run("exec", project.proxy_container, "cat", f"{PROXY_DIR}/{CA_FILE}")
    if "BEGIN CERTIFICATE" not in result.stdout:
        raise SandboxError("The proxy did not publish its CA certificate.")
    return result.stdout


def events_since(engine: Engine, project: Project, since: float) -> list[Event]:
    """The proxy's decisions logged since `since` (lost when the container was replaced)."""
    result = engine.run("logs", "--since", f"{since:.3f}", project.proxy_container, check=False)
    lines = (result.stdout + result.stderr).splitlines() if result.returncode == 0 else []
    return [event for line in lines if (event := parse_event(line)) is not None]


def follow_log(engine: Engine, project: Project, since: float) -> subprocess.Popen[str]:
    """The proxy's container log (its decisions, see `egress.Event`) from `since` on."""
    cmd = [*engine.base_cmd(), "logs", "--follow", "--since", f"{since:.3f}"]
    cmd.append(project.proxy_container)
    return subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
