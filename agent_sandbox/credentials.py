"""Credentials: real tokens the sandbox never sees.

For each `[credentials.NAME]` of the user config that applies to the workspace, the sandbox
gets a placeholder of the same shape (the token's public prefix, then random characters of
the same kinds, the same length) in the variables of `env`, and, with `git = true`, from a git
credential helper. The proxy swaps the placeholder for the real value in the credential's
headers of HTTPS requests to its hosts, and refuses requests that carry it anywhere else.

Placeholders are made once per workspace and kept on the host, so that tokens the agent stored
(e.g. in a tool's config) keep working; the real values are read at every start and only
exist in the CLI's memory and in the proxy's policy.
"""

from __future__ import annotations

import json
import os
import secrets
import shlex
import string
import subprocess
import time
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from . import proxyctl
from .config import CredentialSpec, ProjectConfig, UserConfig
from .egress import Credential, overlaps
from .engine import Engine
from .project import Project
from .util import SandboxError, atomic_write, eprint, state_dir

COMMAND_TIMEOUT = 30  # seconds for a value_cmd
MIN_RANDOM = 12  # characters after the prefix, so that a placeholder is never found by chance
GIT_USER = "x-access-token"
# Public prefixes of common tokens, kept in placeholders (longest match wins).
KNOWN_PREFIXES = (
    "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
    "glpat-", "gldt-", "glrt-", "glptt-",
    "sk-ant-api03-", "sk-ant-oat01-", "sk-ant-admin01-",
    "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-",
    "xoxb-", "xoxp-", "xoxa-", "xapp-",
    "hf_", "npm_", "pypi-", "dop_v1_", "AKIA", "AIza",
)  # fmt: skip

WARNING = """\
The credential {name!r} is available in this sandbox{where}. The agent never sees the real
value, but it can do ANYTHING the token allows on {hosts}: including irreversible, destructive
actions, actions that run up unexpectedly high bills, and actions that can harm you or your
public image. Give it a token scoped to what the agent needs, nothing more."""


def applicable(user: UserConfig, project: Project) -> list[CredentialSpec]:
    return [spec for spec in user.credentials if spec.applies_to(project.root)]


def check(
    specs: Sequence[CredentialSpec],
    config: ProjectConfig,
    passthrough: Sequence[str],
    reserved: Sequence[str],
) -> None:
    """Refuse setups that would hand the real value to the sandbox or keep the proxy from
    injecting it."""
    for spec in specs:
        where = f"[credentials.{spec.name}]"
        if clash := sorted(set(spec.env) & {*config.env_pass, *config.env_set, *reserved}):
            raise SandboxError(
                f"{where}: {', '.join(clash)} is also set by [env] or by agent-sandbox itself; "
                "the credential's placeholder must be the only value."
            )
        if spec.source[0] == "env" and spec.source[1] in config.env_pass:
            raise SandboxError(
                f"{where}: value_env {spec.source[1]} is passed into the sandbox by [env] pass, "
                "which would hand it the real value."
            )
        for host in spec.hosts:
            if any(overlaps(host, other) for other in passthrough):
                raise SandboxError(
                    f"{where}: {host} is in [tls] passthrough, where the proxy cannot inject."
                )


def read_value(spec: CredentialSpec) -> str:
    where = f"[credentials.{spec.name}]"
    kind, *args = spec.source
    if kind == "env":
        value = os.environ.get(args[0], "")
        if not value:
            raise SandboxError(f"{where}: the variable {args[0]} is not set.")
    elif kind == "file":
        try:
            value = Path(args[0]).read_text()
        except OSError as exc:
            raise SandboxError(f"{where}: cannot read {args[0]}: {exc.strerror}") from None
    else:
        try:
            result = subprocess.run(
                args, capture_output=True, text=True, timeout=COMMAND_TIMEOUT, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxError(f"{where}: `{shlex.join(args)}` failed: {exc}") from None
        if result.returncode != 0:
            raise SandboxError(
                f"{where}: `{shlex.join(args)}` failed with exit code {result.returncode}."
            )
        value = result.stdout
    value = value.strip()
    if not value or any(c in value for c in "\r\n"):
        raise SandboxError(f"{where}: the value must be a single non-empty line.")
    return value


def make_placeholder(value: str, prefix: str | None = None) -> str:
    """The same length as `value`, its prefix, then random characters of the kinds the rest
    of `value` uses (only hex digits stay hex)."""
    if prefix is None:
        prefix = next((p for p in sorted(KNOWN_PREFIXES, key=len, reverse=True)
                       if value.startswith(p)), "")  # fmt: skip
    body = value[len(prefix) :]  # a configured prefix the value lacks keeps the length too
    if len(body) < MIN_RANDOM:
        raise SandboxError(
            f"The credential is too short: a placeholder needs at least {MIN_RANDOM} characters "
            "after the prefix, so that it is never found in a request by chance."
        )
    return prefix + "".join(secrets.choice(_alphabet(body)) for _ in body)


def _alphabet(body: str) -> str:
    for hexdigits in ("0123456789abcdef", "0123456789ABCDEF"):
        if set(body) <= set(hexdigits):
            return hexdigits
    alphabet = "".join(
        group
        for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits)
        if any(c in group for c in body)
    )
    others = sorted({c for c in body if c not in string.ascii_letters + string.digits})
    return alphabet + "".join(others)


MISDIRECTED = """\
The sandbox tried to send the placeholder of {what} (refused). Nothing it should do needs
that: something in the sandbox may be following instructions planted in what the agent read
(prompt injection). Check what the agent did, and consider revoking the token."""


def report_misdirected(engine: Engine, project: Project) -> None:
    """Warn about placeholders the proxy refused since the last check (outside `net`, which
    shows them live, nobody watches the proxy's log)."""
    mark = proxyctl.prepare_runtime(project) / "misdirected-checked"
    try:
        since: float | None = float(mark.read_text())
    except (FileNotFoundError, ValueError):
        since = None
    now = time.time()
    if since is not None and engine.container_status(project.proxy_container):
        found = Counter(
            (event.detail, event.host)
            for event in proxyctl.events_since(engine, project, since)
            if event.outcome == "misdirected"
        )
        if found:
            what = "; ".join(
                f"{name!r} to {host} ({count}x)" for (name, host), count in found.items()
            )
            eprint("WARNING: " + MISDIRECTED.format(what=what))
    atomic_write(mark, f"{now}\n")


# --- placeholders kept per workspace ------------------------------------------------------


def _store(project_id: str) -> Path:
    return state_dir() / "credentials" / f"{project_id}.json"


def stored(project: Project) -> dict[str, str]:
    try:
        data = json.loads(_store(project.id).read_text())
    except (FileNotFoundError, ValueError):
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def forget(sandbox_id: str) -> None:
    _store(sandbox_id).unlink(missing_ok=True)


def load(project: Project, specs: Sequence[CredentialSpec]) -> tuple[Credential, ...]:
    """The credentials for the proxy: real values read now, placeholders made on first use."""
    placeholders = stored(project)
    credentials: list[Credential] = []
    new: list[CredentialSpec] = []
    for spec in specs:
        value = read_value(spec)
        placeholder = placeholders.get(spec.name)
        if placeholder is None:
            try:
                placeholder = make_placeholder(value, spec.prefix)
            except SandboxError as exc:
                raise SandboxError(f"[credentials.{spec.name}]: {exc}") from None
            placeholders[spec.name] = placeholder
            new.append(spec)
        if placeholder == value:
            raise SandboxError(f"[credentials.{spec.name}]: the value is its own placeholder.")
        credentials.append(Credential(spec.name, spec.hosts, spec.headers, placeholder, value))
    if new:
        atomic_write(_store(project.id), json.dumps(placeholders, indent=1) + "\n", mode=0o600)
        for spec in new:
            where = f" as {', '.join(spec.env)}" if spec.env else ""
            where += " and to git" if spec.git else ""
            eprint(
                "warning: "
                + WARNING.format(name=spec.name, where=where, hosts=", ".join(spec.hosts))
            )
    return tuple(credentials)


def sandbox_env(project: Project, specs: Sequence[CredentialSpec]) -> dict[str, str]:
    """The variables that hand the placeholders to the sandbox."""
    placeholders = stored(project)
    return {
        variable: placeholders[spec.name]
        for spec in specs
        if spec.name in placeholders
        for variable in spec.env
    }


def git_config(project: Project, specs: Sequence[CredentialSpec]) -> list[tuple[str, str]]:
    """Credential helpers that answer git with the placeholder, for each exact host. An
    empty helper first drops the ones configured in the image or the home directory."""
    placeholders = stored(project)
    entries: list[tuple[str, str]] = []
    for spec in specs:
        if not spec.git or spec.name not in placeholders:
            continue
        answer = shlex.quote(f"username={GIT_USER}\npassword={placeholders[spec.name]}\n")
        helper = f'!f() {{ test "$1" = get && printf %s {answer}; }}; f'
        for host in spec.hosts:
            if not host.startswith("."):
                entries += [(f"credential.https://{host}.helper", ""),
                            (f"credential.https://{host}.helper", helper)]  # fmt: skip
    return entries
