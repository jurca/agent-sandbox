"""init, clone, ls, prune, rm-by-name, status, doctor and repair."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import approval, proxy, proxyctl, secretfiles, setup, templates, trust
from .config import (
    ALLOW_BASE_FILE,
    ALLOW_EXTRA_FILE,
    CONFIG_FILE,
    DENY_FILE,
    PROJECT_DIR,
    load_project_config,
    load_user_config,
)
from .egress import PROXY_UID
from .engine import Engine, Inspected, probe_engines
from .images import host_uid_for, parse_uid_map
from .mounts import has_workspace_acl, scan_for_root_files
from .net import owner_alive
from .project import (
    LABEL_HOME,
    LABEL_ID,
    LABEL_ROLE,
    LABEL_SPEC,
    LABEL_STATE_SCOPE,
    LABEL_WORKSPACE,
    Project,
    make_id,
)
from .sandbox import (
    NESTED_CONSEQUENCES,
    Context,
    base_ref,
    compute_spec,
    container_home,
    describe_path,
    lost_mounts,
    make_plan,
    reclaim_workspace,
    remove_by_id,
    reset_volume_ownership,
    share_workspace,
    shared_trees,
    spec_hash,
)
from .util import SandboxError, confirm, eprint, format_duration, is_tty

# --- init and clone ---------------------------------------------------------------------


def init_project(project: Project, image: str, *, force: bool = False) -> list[Path]:
    target = project.root / PROJECT_DIR
    files = {
        CONFIG_FILE: templates.render_config(image),
        ALLOW_BASE_FILE: templates.ALLOW_BASE,
        ALLOW_EXTRA_FILE: templates.ALLOW_EXTRA,
        DENY_FILE: templates.DENY,
    }
    existing = [name for name in files if (target / name).exists()]
    if existing and not force:
        raise SandboxError(
            f"{PROJECT_DIR}/ already has {', '.join(existing)}. Use --force to overwrite."
        )
    target.mkdir(exist_ok=True)
    written = []
    for name, content in files.items():
        (target / name).write_text(content)
        written.append(target / name)
    approval.record(project)
    return written


IGNORE_COMMENT = (
    "# Secret files: agent-sandbox keeps them out of the sandbox (see its `help security`)"
)


def offer_ignore_rules(project: Project) -> None:
    """Offer to add the secret file patterns no `.gitignore` covers to the root one (default
    no; outside a terminal, only say so). Nothing is committed: that stays the user's step."""
    missing = secretfiles.missing_ignore_rules(project.root, load_project_config(project.root))
    if not missing:
        return
    listing = ", ".join(f"`{pattern}`" for pattern in missing)
    eprint(
        f"Secret files ({listing}) are not ignored by git. The sandbox does not start until a "
        "committed .gitignore ignores them."
    )
    if not is_tty() or not confirm(f"Add {listing} to .gitignore?"):
        eprint("Add them to a .gitignore and commit it.")
        return
    gitignore = project.root / ".gitignore"
    existing = gitignore.read_text() if gitignore.exists() else ""
    # A blank line after existing rules (completing an unterminated last line first).
    separator = "" if not existing.strip() else "\n" if existing.endswith("\n") else "\n\n"
    with gitignore.open("a") as handle:
        handle.write(separator + "\n".join([IGNORE_COMMENT, *missing]) + "\n")
    eprint("Added them to .gitignore; commit it together with .agent-sandbox/.")


def clone_repository(url: str, dest: str | None) -> Path:
    if shutil.which("git") is None:
        raise SandboxError("git is not installed.")
    dest = dest or clone_dir_name(url)
    cmd = ["git", "-c", "protocol.ext.allow=never", "clone", "--", url, dest]
    if subprocess.run(cmd, check=False).returncode != 0:
        raise SandboxError("git clone failed.")
    return Path(dest).resolve()


def clone_dir_name(url: str) -> str:
    """The directory `git clone URL` would pick."""
    path = url.rstrip("/").removesuffix("/.git").rstrip("/")
    name = re.split(r"[/:]", path)[-1].removesuffix(".git")
    if not name or name in (".", ".."):
        raise SandboxError(f"Cannot derive a directory name from {url!r}; pass DIR.")
    return name


# --- listing ----------------------------------------------------------------------------


@dataclass
class Workspace:
    id: str
    path: str | None
    engine: Engine
    containers: dict[str, str] = field(default_factory=dict)  # role -> status
    networks: list[str] = field(default_factory=list)
    volumes: list[str] = field(default_factory=list)

    def orphan_reason(self) -> str | None:
        if not self.path:
            return "no workspace path recorded"
        path = Path(self.path)
        if not path.is_dir():
            return "the workspace directory no longer exists"
        if not (path / ".git").exists():
            return "the directory is no longer a git working tree"
        if make_id(path) != self.id:
            return "the directory's identity no longer matches"
        return None

    @property
    def state(self) -> str:
        roles = self.containers
        if not roles:
            return "state only" if self.volumes else "empty"
        if roles.get("workspace") == "running":
            return "running"
        return "stopped" if "workspace" in roles else "incomplete"


def collect_workspaces(engines: list[Engine]) -> list[Workspace]:
    found: dict[tuple[str, str, bool], Workspace] = {}
    for engine in engines:
        for kind, key in (
            ("container", "containers"),
            ("network", "networks"),
            ("volume", "volumes"),
        ):
            for name in engine.list_names(kind, "agent-sandbox.managed=true"):
                labels = engine.labels(kind, name)
                if not labels or LABEL_ID not in labels:
                    continue
                if labels.get(LABEL_STATE_SCOPE, "per-workspace") != "per-workspace":
                    continue  # shared state volumes belong to no single workspace
                ident = (engine.kind, labels[LABEL_ID], engine.rootless)
                ws = found.setdefault(
                    ident, Workspace(labels[LABEL_ID], labels.get(LABEL_WORKSPACE), engine)
                )
                if kind == "container":
                    status = engine.container_status(name) or "unknown"
                    ws.containers[labels.get(LABEL_ROLE, "?")] = status
                else:
                    getattr(ws, key).append(name)
    return sorted(found.values(), key=lambda w: (w.path or "", w.id))


def list_workspaces() -> list[Workspace]:
    return collect_workspaces(probe_engines(load_user_config()))


def print_workspaces(workspaces: list[Workspace]) -> None:
    if not workspaces:
        print("No sandboxes found.")
        return
    rows = [("ID", "STATE", "ENGINE", "PATH", "NOTES")]
    for ws in workspaces:
        reason = ws.orphan_reason()
        notes = f"orphaned: {reason}" if reason else ""
        rows.append((ws.id, ws.state, ws.engine.mode, ws.path or "-", notes))
    widths = [max(len(row[i]) for row in rows) for i in range(4)]
    for row in rows:
        print("  ".join(row[i].ljust(widths[i]) for i in range(4)) + "  " + row[4])


def find_workspace(name: str, workspaces: list[Workspace]) -> Workspace:
    exact = [w for w in workspaces if w.id == name]
    matches = exact or [w for w in workspaces if w.id.startswith(name)]
    if not matches:
        raise SandboxError(f"No sandbox matches {name!r}. See `agent-sandbox ls`.")
    if len(matches) > 1:
        ids = ", ".join(w.id for w in matches)
        raise SandboxError(f"{name!r} is ambiguous: {ids}")
    return matches[0]


def remove_workspace(ws: Workspace, *, state: bool) -> list[str]:
    removed = remove_by_id(ws.engine, ws.id, state=state)
    if state:
        approval.forget(ws.id)
    return removed


def prune(*, keep_state: bool = False) -> int:
    orphans = [w for w in list_workspaces() if w.orphan_reason()]
    if not orphans:
        print("No orphaned sandboxes.")
        return 0
    if not is_tty():
        raise SandboxError("prune asks for confirmation, so it needs an interactive terminal.")
    removed_count = 0
    for ws in orphans:
        print(f"\n{ws.id}  ({ws.engine.mode})")
        print(f"  path:   {ws.path or '-'}")
        print(f"  reason: {ws.orphan_reason()}")
        has = ", ".join(f"{r} {s}" for r, s in ws.containers.items()) or "no containers"
        print(f"  has:    {has}")
        if ws.volumes:
            what = "kept" if keep_state else "REMOVED"
            print(f"  state volumes ({what}): {', '.join(ws.volumes)}")
        if confirm(f"Remove sandbox {ws.id}?"):
            for item in remove_workspace(ws, state=not keep_state):
                print(f"  removed {item}")
            removed_count += 1
    print(f"\nRemoved {removed_count} of {len(orphans)} orphaned sandbox(es).")
    return 0


# --- status -----------------------------------------------------------------------------


def status(ctx: Context) -> None:
    engine, project = ctx.engine, ctx.project
    print(f"workspace:  {project.root}")
    print(f"id:         {project.id}")
    print(f"engine:     {engine.mode}")
    if ctx.config.devcontainer is not None:
        print(f"image:      devcontainer {ctx.config.devcontainer} ({base_ref(ctx)})")
    else:
        print(f"image:      {ctx.config.image}")
    print(
        f"config:     {'approved' if approval.is_approved(project) else 'NOT approved (will ask)'}"
    )
    for role, name in (
        ("workspace", project.workspace_container),
        ("proxy", project.proxy_container),
    ):
        print(f"{role + ':':11} {engine.container_status(name) or 'not created'} ({name})")
    state = proxyctl.proxy_state(engine, project)
    deadline = proxyctl.active_deadline(project)
    if state:
        extra = f", {format_duration(deadline - time.time())} left" if deadline else ""
        print(f"network:    {state} tier{extra}")
    for spec in ctx.credential_specs:
        given = [*spec.env, *(["git"] if spec.git else [])]
        print(
            f"credential: {spec.name} -> {', '.join(spec.hosts)}"
            + (f" (as {', '.join(given)})" if given else "")
        )
        if closed := unlisted_hosts(ctx, spec.hosts):
            print(f"            not in allow.base or allow.extra: {', '.join(closed)}")
    info = engine.inspect("container", project.workspace_container)
    if info:
        labels = info.get("Config", {}).get("Labels") or {}
        try:
            plan = make_plan(ctx, labels.get(LABEL_HOME))
            current = spec_hash(compute_spec(ctx, plan, engine.image_id(base_ref(ctx))))
            drift = (
                "matches the configuration"
                if labels.get(LABEL_SPEC) == current
                else ("DIFFERS from the configuration; run `agent-sandbox recreate`")
            )
        except SandboxError as exc:
            drift = f"cannot be checked ({exc})"
        print(f"container:  {drift}")
        if info.get("State", {}).get("Status") == "running":
            print(f"mounts:     {mounts_state(ctx, labels.get(LABEL_HOME))[1]}")
        current = setup.session(ctx)
        done = setup.create_done(ctx, current, setup.plan_for(ctx, current))
        print(f"setup:      {'done' if done else 'pending (runs before the next harness start)'}")


def unlisted_hosts(ctx: Context, hosts: tuple[str, ...]) -> list[str]:
    """Credential hosts no allowlist file covers entirely (they are not added on their own)."""
    try:
        base, extra = proxyctl.read_allowlists(ctx.project)
    except SandboxError:
        return []
    return [
        host for host in hosts if not any(proxy.covers(entry, host) for entry in [*base, *extra])
    ]


def mounts_state(ctx: Context, home: str | None) -> tuple[bool, str]:
    """(intact, text) for the mounts the host can take from a running sandbox."""
    home = home or f"/home/{ctx.username}"
    try:
        lost = lost_mounts(ctx, make_plan(ctx, home), home)
    except SandboxError as exc:
        return False, f"cannot be checked ({exc})"
    if not lost:
        return True, "all in place"
    listed = "; ".join(
        f"{describe_path(ctx.project.root, m.target)} ({NESTED_CONSEQUENCES[m.kind]})" for m in lost
    )
    return False, (
        f"{len(lost)} LOST, replaced on the host while the sandbox ran: {listed}. "
        "Check these paths, then restart: `agent-sandbox stop`, `agent-sandbox`"
    )


# --- doctor -----------------------------------------------------------------------------

_DOCTOR_SCRIPT = r"""
probe() { ( exec 3<>"/dev/tcp/$1/$2" ) 2>/dev/null && echo yes || echo no; }
echo "direct=$(probe 1.1.1.1 443)"
echo "proxy=$(probe proxy 8888)"
if exec 3<>/dev/tcp/proxy/8888; then
  printf 'CONNECT agent-sandbox-doctor.invalid:443 HTTP/1.1\r\nHost: x\r\n\r\n' >&3
  read -r -t 5 line <&3
  echo "connect=$line"
fi 2>/dev/null
echo "sockets_begin"
find /tmp /run /var/run /dev/shm "$HOME" -xdev -type s 2>/dev/null | head -20
echo "sockets_end"
"""


# The process's confinement as /proc reports it (the exec gets the container's settings), and
# its LSM label: AppArmor's own file on newer kernels, else the shared one ("kernel" when no
# LSM is loaded).
_SECURITY_SCRIPT = r"""
grep -E '^(Seccomp|NoNewPrivs|CapEff):' /proc/self/status
label=$(cat /proc/self/attr/apparmor/current 2>/dev/null || cat /proc/self/attr/current 2>/dev/null)
printf 'Label:\t%s\n' "$label"
"""


# The confinement of the proxy, whose base image only promises python3, and its user id.
_PROXY_STATUS_PY = r"""
import os
with open("/proc/self/status") as status:
    print("".join(l for l in status if l.startswith(("Seccomp:", "NoNewPrivs:", "CapEff:"))))
print("Euid:", os.geteuid())
"""


def parse_proc_status(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip().rstrip("\0")
    return fields


def process_confinement(who: str, status: dict[str, str]) -> tuple[bool, str]:
    """(ok, text) for seccomp, no-new-privileges and effective capabilities."""
    problems = []
    if status.get("Seccomp") != "2":
        problems.append(f"seccomp is off (mode {status.get('Seccomp', '?')})")
    if status.get("NoNewPrivs") != "1":
        problems.append("no-new-privileges is not set")
    caps = status.get("CapEff", "?")
    if caps == "?" or caps.strip("0"):
        problems.append(f"has capabilities ({caps})")
    if problems:
        return False, f"{who}: " + ", ".join(problems)
    return True, f"{who}: seccomp filter, no-new-privileges, no capabilities"


def container_privileges(info: Inspected) -> tuple[bool, str]:
    host = info.get("HostConfig", {})
    added = host.get("CapAdd", [])
    if host.get("Privileged") or added:
        return False, (
            "the sandbox container is "
            + (
                "privileged"
                if host.get("Privileged")
                else f"given capabilities: {', '.join(added)}"
            )
        )
    return True, "the sandbox container is not privileged and is given no capabilities"


LSM_NAMES = {"apparmor": "AppArmor", "selinux": "SELinux"}


def lsm_confinement(label: str, modules: set[str], *, rootless: bool) -> tuple[str, str]:
    """(level, text), level "ok", "warn" or "FAIL", for the sandbox's AppArmor/SELinux label."""
    if label.endswith("(enforce)"):
        return "ok", f"confined by AppArmor ({label})"
    if ":" in label and "unconfined" not in label and ":spc_t:" not in label:
        return "ok", f"confined by SELinux ({label})"
    seen = label or "none"
    if not modules:  # also rootless docker on an AppArmor host: label "runc (unconfined)"
        return "warn", (
            "the engine applies no AppArmor or SELinux profile, so the sandbox is confined by "
            f"seccomp, capabilities and namespaces only (label: {seen})"
        )
    available = " and ".join(LSM_NAMES.get(module, module) for module in sorted(modules))
    if rootless:
        return "warn", (
            f"the engine has {available}, but this rootless sandbox is not confined by it "
            f"(label: {seen})"
        )
    return "FAIL", f"the engine has {available}, but the sandbox is not confined by it ({seen})"


def _some(paths: list[Path], root: Path, limit: int = 5) -> str:
    shown = ", ".join(
        str(path.relative_to(root) if path.is_relative_to(root) else path) for path in paths[:limit]
    )
    return shown + (f" and {len(paths) - limit} more" if len(paths) > limit else "")


def root_file_findings(ctx: Context) -> list[tuple[str, str]]:
    """(level, text) for what a root shell can leave in the workspace under a rootful engine:
    setuid/setgid files (FAIL: they run as their owner on the host) and root-owned paths
    (warn: you cannot change them without sudo). The trees the sandbox can write, bounded."""
    root = ctx.project.root
    try:
        plan = make_plan(ctx, container_home(ctx))
    except SandboxError as exc:
        return [("warn", f"cannot check the workspace for root-owned files: {exc}")]
    root_owned: list[Path] = []
    set_id: list[Path] = []
    findings: list[tuple[str, str]] = []
    for tree, skip in shared_trees(ctx, plan):
        scan = scan_for_root_files(tree, skip)
        root_owned += scan.root_owned
        set_id += scan.set_id
        if not scan.complete:
            findings.append(("note", f"the scan of {tree} stopped after {scan.entries} entries"))
    if set_id:
        findings.append((
            "FAIL",
            f"setuid/setgid file(s) in the workspace: {_some(set_id, root)}. Run on the host, they "
            "run as their owner; check them, then `chmod u-s,g-s` or delete them",
        ))  # fmt: skip
    if root_owned:
        findings.append((
            "warn",
            f"root-owned path(s) in the workspace (from a root shell?): {_some(root_owned, root)}."
            f" Check them, then `sudo chown -R {ctx.username}: PATH`",
        ))  # fmt: skip
    if not set_id and not root_owned:
        findings.append(("ok", "no root-owned or setuid/setgid files in the workspace"))
    return findings


def doctor(ctx: Context) -> int:
    engine, project = ctx.engine, ctx.project
    problems = 0

    def report(ok: bool, text: str, *, warn: bool = False) -> None:
        nonlocal problems
        label = "ok  " if ok else ("warn" if warn else "FAIL")
        problems += 0 if ok or warn else 1
        print(f"{label}  {text}")

    report(True, f"engine: {engine.mode}")
    if engine.kind == "docker" and engine.rootless:
        from .mounts import acl_tools_available

        report(acl_tools_available(), "setfacl is installed (needed to share the workspace)")
    if not engine.rootless:  # rootless: root in the sandbox is you on the host
        for level, text in root_file_findings(ctx):
            if level == "note":
                print(f"note  {text}")
            else:
                report(level == "ok", text, warn=level == "warn")
    if engine.container_status(project.workspace_container) != "running":
        print("note  sandbox is not running; start it with `agent-sandbox` for the live checks")
        return 1 if problems else 0

    intact, text = mounts_state(ctx, container_home(ctx))
    report(intact, f"mounts inside the workspace (git, protected, isolated): {text}")
    if engine.kind == "docker" and engine.rootless:
        result = engine.run(
            "exec", project.workspace_container, "cat", "/proc/self/uid_map", check=False
        )
        mapping = parse_uid_map(result.stdout)
        if mapping:
            host_uid = host_uid_for(mapping, ctx.uid)
            if host_uid != os.getuid():
                report(
                    has_workspace_acl(project.root, host_uid),
                    f"workspace ACL grants host uid {host_uid} (the sandbox user) and you access"
                    " (if not: `agent-sandbox repair`)",
                )
    workspace = engine.run(
        "exec", "--user", f"{ctx.uid}:{ctx.gid}", project.workspace_container,
        "sh", "-c", _SECURITY_SCRIPT,
        check=False,
    )  # fmt: skip
    status = parse_proc_status(workspace.stdout)
    report(*process_confinement("the sandbox user", status))
    report(*container_privileges(engine.inspect("container", project.workspace_container) or {}))
    level, text = lsm_confinement(
        status.get("Label", ""), engine.security_modules(), rootless=engine.rootless
    )
    report(level == "ok", text, warn=level == "warn")
    proxy = engine.run(
        "exec", project.proxy_container, "python3", "-c", _PROXY_STATUS_PY, check=False
    )
    proxy_status = parse_proc_status(proxy.stdout)
    report(*process_confinement("the proxy", proxy_status))
    proxy_uid = proxy_status.get("Euid", "")
    proxy_mounts = (engine.inspect("container", project.proxy_container) or {}).get("Mounts")
    report(
        proxy_uid == str(PROXY_UID) and not proxy_mounts,
        f"the proxy runs unprivileged (uid {proxy_uid or '?'}) and has no host mounts",
    )
    report(*proxy_ca_trusted(ctx))
    probe = engine.run(
        "exec",
        "--user",
        f"{ctx.uid}:{ctx.gid}",
        project.workspace_container,
        "bash",
        "-c",
        _DOCTOR_SCRIPT,
        check=False,
    )
    values = dict(line.split("=", 1) for line in probe.stdout.splitlines() if "=" in line)
    if probe.returncode != 0 and not values:
        report(False, "could not run the network checks (bash is needed in the image)", warn=True)
    else:
        report(values.get("direct") == "no", "no direct route to the internet from the sandbox")
        report(values.get("proxy") == "yes", "the proxy is reachable from the sandbox")
        connect = values.get("connect", "")
        report(
            " 403 " in connect or " 502 " in connect or " 503 " in connect,
            f"a non-allowlisted host is refused by the proxy ({connect.strip() or 'no answer'})",
        )
    inside = probe.stdout.partition("sockets_begin")[2].partition("sockets_end")[0].split()
    report(
        not inside,
        "no unix sockets in /tmp, /run, /dev/shm or the home directory"
        + (f": {', '.join(inside)}" if inside else ""),
    )
    info = engine.inspect("container", project.workspace_container) or {}
    for mount in info.get("Mounts", []):
        source = mount.get("Source", "")
        if source.endswith(".sock"):
            report(False, f"a socket is mounted into the sandbox: {source}")
    print(f"\n{'No problems found.' if not problems else f'{problems} problem(s) found.'}")
    return 1 if problems else 0


def proxy_ca_trusted(ctx: Context) -> tuple[bool, str]:
    """Whether the workspace's CA bundle has the certificate of the running proxy's CA."""
    engine, project = ctx.engine, ctx.project
    try:
        proxy_ca = trust.certificates(proxyctl.read_proxy_ca(engine, project))
    except SandboxError as exc:
        return False, f"the proxy's CA cannot be read ({exc})"
    bundle = engine.run("exec", project.workspace_container, "cat", trust.BUNDLE, check=False)
    ok = bool(proxy_ca) and proxy_ca[0] in trust.certificates(bundle.stdout)
    return ok, (
        f"the sandbox's CA bundle ({trust.BUNDLE}) trusts the proxy's current CA"
        + ("" if ok else "; restart the sandbox: `agent-sandbox stop`, `agent-sandbox`")
    )


# --- repair -----------------------------------------------------------------------------


def repair(ctx: Context) -> None:
    engine, project = ctx.engine, ctx.project
    if not owner_alive(ctx):
        proxyctl.clear_deadline(engine, project)
    running = engine.container_status(project.workspace_container) == "running"
    acl = engine.kind == "docker" and engine.rootless
    if acl and not running:
        raise SandboxError("Start the sandbox first (`agent-sandbox`), then run repair.")
    if running:
        home = container_home(ctx)
        plan = make_plan(ctx, home)
        # First, so that the host owns (and may set ACLs on) what the sandbox user created.
        reclaimed, failed = reclaim_workspace(ctx, plan)
        if reclaimed or failed:
            eprint(
                f"Gave {reclaimed} workspace path(s) owned by the sandbox user back to you"
                + (f" ({failed} could not be changed)." if failed else ".")
            )
        if acl:
            result = engine.run("exec", project.workspace_container, "cat", "/proc/self/uid_map")
            host_uid = host_uid_for(parse_uid_map(result.stdout), ctx.uid)
            if host_uid != os.getuid():
                failed = share_workspace(ctx, plan, host_uid)
                eprint(f"Re-applied workspace ACLs ({failed} path(s) could not be changed).")
        info = engine.inspect("container", project.workspace_container) or {}
        reset_volume_ownership(ctx, plan, info.get("Image", ""))
        eprint("Reset ownership of the harness state and isolated volumes.")
    eprint("Done.")
