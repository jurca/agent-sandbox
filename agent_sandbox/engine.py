"""Thin wrapper around the docker/podman command line."""

from __future__ import annotations

import io
import json
import os
import posixpath
import shutil
import subprocess
import sys
import tarfile
import time
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import TypedDict

from .config import UserConfig
from .util import SandboxError

ENGINE_ENV_ROOTFUL = "AGENT_SANDBOX_ALLOW_ROOTFUL"
MAX_SYMLINKS = 8


class EngineError(SandboxError):
    pass


# --- inspect output ---------------------------------------------------------------------
# The parts of `<kind> inspect` that are read, in the shape docker and podman print them.
# `parse_inspected` keeps a field only if it has the type declared here.


class InspectedState(TypedDict, total=False):
    Status: str
    StartedAt: str


class InspectedConfig(TypedDict, total=False):
    User: str
    Labels: dict[str, str]
    Env: list[str]
    Volumes: list[str]  # an image's VOLUME paths


class InspectedHostConfig(TypedDict, total=False):
    Privileged: bool
    CapAdd: list[str]


class InspectedMount(TypedDict, total=False):
    Source: str


class InspectedSubnet(TypedDict, total=False):
    Subnet: str
    subnet: str


class InspectedIpam(TypedDict, total=False):
    Config: list[InspectedSubnet]


class Inspected(TypedDict, total=False):
    Id: str
    Image: str
    State: InspectedState
    Config: InspectedConfig
    HostConfig: InspectedHostConfig
    Mounts: list[InspectedMount]
    Labels: dict[str, str]
    IPAM: InspectedIpam  # docker networks
    subnets: list[InspectedSubnet]  # podman networks
    Subnets: list[InspectedSubnet]


def _json_object(value: object) -> dict[str, object]:
    """`value` if it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def _labels(value: object) -> dict[str, str]:
    return {k: v for k, v in _json_object(value).items() if isinstance(v, str)}


def _subnets(value: object) -> list[InspectedSubnet]:
    subnets: list[InspectedSubnet] = []
    for entry in value if isinstance(value, list) else []:
        raw, subnet = _json_object(entry), InspectedSubnet()
        if isinstance(found := raw.get("Subnet"), str):
            subnet["Subnet"] = found
        if isinstance(found := raw.get("subnet"), str):
            subnet["subnet"] = found
        subnets.append(subnet)
    return subnets


def _state(value: object) -> InspectedState:
    raw, state = _json_object(value), InspectedState()
    if isinstance(status := raw.get("Status"), str):
        state["Status"] = status
    if isinstance(started := raw.get("StartedAt"), str):
        state["StartedAt"] = started
    return state


def _config(value: object) -> InspectedConfig:
    raw, config = _json_object(value), InspectedConfig()
    if isinstance(user := raw.get("User"), str):
        config["User"] = user
    if raw.get("Labels"):
        config["Labels"] = _labels(raw["Labels"])
    if isinstance(env := raw.get("Env"), list):
        config["Env"] = [item for item in env if isinstance(item, str)]
    if isinstance(volumes := raw.get("Volumes"), dict):
        config["Volumes"] = [str(path) for path in volumes]
    return config


def _host_config(value: object) -> InspectedHostConfig:
    """Anything set but malformed counts as set: doctor reports these as privileges."""
    raw, host = _json_object(value), InspectedHostConfig()
    if "Privileged" in raw:
        host["Privileged"] = bool(raw["Privileged"])
    added = raw.get("CapAdd")
    if isinstance(added, list):
        host["CapAdd"] = [str(cap) for cap in added]
    elif added:
        host["CapAdd"] = [str(added)]
    return host


def parse_inspected(data: object) -> Inspected:
    """One object of `<kind> inspect` output, keeping the fields of `Inspected` (if typed so)."""
    raw, info = _json_object(data), Inspected()
    if isinstance(value := raw.get("Id"), str):
        info["Id"] = value
    if isinstance(value := raw.get("Image"), str):
        info["Image"] = value
    if "State" in raw:
        info["State"] = _state(raw["State"])
    if "Config" in raw:
        info["Config"] = _config(raw["Config"])
    if "HostConfig" in raw:
        info["HostConfig"] = _host_config(raw["HostConfig"])
    if isinstance(mounts := raw.get("Mounts"), list):
        # Every entry is kept: a mount without a usable Source is still a mount.
        info["Mounts"] = []
        for entry in mounts:
            mount = InspectedMount()
            if isinstance(source := _json_object(entry).get("Source"), str):
                mount["Source"] = source
            info["Mounts"].append(mount)
    if raw.get("Labels"):
        info["Labels"] = _labels(raw["Labels"])
    if "IPAM" in raw:
        info["IPAM"] = InspectedIpam(Config=_subnets(_json_object(raw["IPAM"]).get("Config")))
    if "subnets" in raw:
        info["subnets"] = _subnets(raw["subnets"])
    if "Subnets" in raw:
        info["Subnets"] = _subnets(raw["Subnets"])
    return info


class Engine:
    def __init__(
        self,
        kind: str,
        *,
        rootless: bool,
        context: str | None = None,
        selinux: bool = False,
    ) -> None:
        self.kind = kind
        self.rootless = rootless
        self.context = context
        self.selinux = selinux

    @property
    def mode(self) -> str:
        return f"{self.kind} ({'rootless' if self.rootless else 'rootful'})"

    def base_cmd(self) -> list[str]:
        cmd = [self.kind]
        if self.context and self.kind == "docker":
            cmd += ["--context", self.context]
        return cmd

    def run(
        self,
        *args: str,
        check: bool = True,
        capture: bool = True,
        input: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [*self.base_cmd(), *args]
        try:
            result = subprocess.run(
                cmd,
                text=True,
                input=input,
                check=False,
                capture_output=capture,
                # Uncaptured output (pull, build) goes to stderr: stdout stays machine-readable.
                stdout=None if capture else 2,
            )
        except FileNotFoundError as exc:
            raise EngineError(f"{self.kind} is not installed: {exc}") from exc
        if check and result.returncode != 0:
            detail = (result.stderr or "").strip() if capture else ""
            raise EngineError(
                f"`{' '.join(cmd[:4])}...` failed with exit code {result.returncode}"
                + (f":\n{detail}" if detail else ".")
            )
        return result

    def copy_in(
        self,
        container: str,
        directory: str,
        files: Mapping[str, str],
        *,
        uid: int,
        gid: int,
        mode: int = 0o600,
    ) -> None:
        """Write files into a (possibly stopped) container; owner and mode come from the tar."""
        cmd = [*self.base_cmd(), "cp", "-", f"{container}:{directory}"]
        archive = tar_archive(files, uid=uid, gid=gid, mode=mode)
        result = subprocess.run(cmd, input=archive, capture_output=True, check=False)
        if result.returncode != 0:
            detail = result.stderr.decode("utf-8", "replace").strip()
            raise EngineError(f"Copying into {container} failed: {detail}")

    def read_file(self, container: str, path: str) -> bytes | None:
        """A regular file of a (possibly stopped) container, following symlinks; None if
        there is none."""
        for _ in range(MAX_SYMLINKS):
            cmd = [*self.base_cmd(), "cp", f"{container}:{path}", "-"]
            result = subprocess.run(cmd, capture_output=True, check=False)
            if result.returncode != 0:
                return None
            try:
                with tarfile.open(fileobj=io.BytesIO(result.stdout)) as tar:
                    member = tar.next()
                    if member is not None and member.issym():
                        target = posixpath.join(posixpath.dirname(path), member.linkname)
                        path = posixpath.normpath(target)
                        continue
                    data = tar.extractfile(member) if member and member.isfile() else None
                    return data.read() if data else None
            except tarfile.TarError:
                return None
        return None

    def exec_replace(self, args: list[str]) -> None:
        """Replace this process with the engine, so the terminal and exit code pass through."""
        cmd = [*self.base_cmd(), *args]
        sys.stdout.flush()
        sys.stderr.flush()
        os.execvp(cmd[0], cmd)

    def inspect(self, kind: str, name: str) -> Inspected | None:
        result = self.run(kind, "inspect", name, check=False)
        if result.returncode != 0:
            return None
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return None
        return parse_inspected(data[0]) if isinstance(data, list) and data else None

    def labels(self, kind: str, name: str) -> dict[str, str] | None:
        info = self.inspect(kind, name)
        return None if info is None else labels_of(kind, info)

    def exists(self, kind: str, name: str) -> bool:
        return self.run(kind, "inspect", name, check=False).returncode == 0

    def image_id(self, ref: str) -> str | None:
        result = self.run("image", "inspect", "--format", "{{.Id}}", ref, check=False)
        return result.stdout.strip() or None if result.returncode == 0 else None

    def container_status(self, name: str) -> str | None:
        info = self.inspect("container", name)
        return None if info is None else info.get("State", {}).get("Status")

    def list_names(self, kind: str, label: str) -> list[str]:
        if kind == "container":
            args = ["ps", "-a", "--filter", f"label={label}", "--format", "{{.Names}}"]
        else:
            args = [kind, "ls", "--filter", f"label={label}", "--format", "{{.Name}}"]
        result = self.run(*args, check=False)
        return [line for line in result.stdout.splitlines() if line.strip()]

    def pull_if_missing(self, ref: str) -> str:
        if image_id := self.image_id(ref):
            return image_id
        print(f"Pulling {ref} ...", file=sys.stderr, flush=True)
        self.run("pull", ref, capture=False)
        if not (image_id := self.image_id(ref)):
            raise EngineError(f"Image {ref} is not available after pulling.")
        return image_id

    def security_modules(self) -> set[str]:
        """The Linux security modules ("apparmor", "selinux") the engine can confine with, as
        it reports them (so a remote docker context reports its own host)."""
        if self.kind == "docker":
            result = self.run("info", "--format", "{{json .SecurityOptions}}", check=False)
            options = _json_or_none(result.stdout if result.returncode == 0 else "")
            if not isinstance(options, list):
                options = []
            names = {
                part.removeprefix("name=")
                for option in options if isinstance(option, str)
                for part in option.split(",") if part.startswith("name=")
            }  # fmt: skip
        else:
            result = self.run("info", "--format", "{{json .Host.Security}}", check=False)
            security = _json_or_none(result.stdout if result.returncode == 0 else "")
            if not isinstance(security, dict):
                security = {}
            names = {
                name
                for name, key in (("apparmor", "apparmorEnabled"), ("selinux", "selinuxEnabled"))
                if security.get(key) is True
            }
        return names & {"apparmor", "selinux"}

    def resource_support(self) -> set[str] | None:
        """The limits ("pids", "memory", "cpus"; for docker also "swap") the engine can enforce,
        or None if it cannot tell. Docker only warns about (and drops) a limit whose cgroup
        controller is missing, as on a rootless engine without cgroup v2 delegation."""
        if self.kind == "docker":
            result = self.run("info", "--format", "{{json .}}", check=False)
            info = _json_or_none(result.stdout if result.returncode == 0 else "")
            if not isinstance(info, dict):
                return None
            keys = {
                "pids": "PidsLimit", "memory": "MemoryLimit", "cpus": "CpuCfsQuota",
                "swap": "SwapLimit",
            }  # fmt: skip
            return {name for name, key in keys.items() if info.get(key) is True}
        result = self.run("info", "--format", "{{json .Host.CgroupControllers}}", check=False)
        controllers = _json_or_none(result.stdout if result.returncode == 0 else "")
        if not isinstance(controllers, list):
            return None
        keys = {"pids": "pids", "memory": "memory", "cpus": "cpu"}
        return {name for name, controller in keys.items() if controller in controllers}

    def cpu_count(self) -> int | None:
        """CPUs of the engine's host (a remote docker context reports its own), if it says."""
        field = "{{.NCPU}}" if self.kind == "docker" else "{{.Host.CPUs}}"
        result = self.run("info", "--format", field, check=False)
        try:
            count = int(result.stdout.strip()) if result.returncode == 0 else 0
        except ValueError:
            return None
        return count if count > 0 else None

    def network_subnet(self, name: str) -> str | None:
        info = self.inspect("network", name)
        if not info:
            return None
        configs = info.get("IPAM", {}).get("Config") or []
        if configs and (subnet := configs[0].get("Subnet")):
            return subnet
        subnets = info.get("subnets") or info.get("Subnets") or []
        if subnets:
            return subnets[0].get("subnet") or subnets[0].get("Subnet")
        return None


def _json_or_none(text: str) -> object:
    """The parsed JSON, for the caller to check the shape of; None if it is not JSON."""
    try:
        return json.loads(text)
    except ValueError:
        return None


def tar_archive(files: Mapping[str, str], *, uid: int, gid: int, mode: int = 0o600) -> bytes:
    """Files (names may contain directories, which get entries of their own: mode 0755, the
    same owner) for `cp -`."""
    buffer = io.BytesIO()
    directories: set[str] = set()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, text in files.items():
            for parent in reversed(PurePosixPath(name).parents[:-1]):
                if str(parent) not in directories:
                    directories.add(str(parent))
                    info = tarfile.TarInfo(str(parent))
                    info.type, info.uid, info.gid, info.mode = tarfile.DIRTYPE, uid, gid, 0o755
                    info.mtime = int(time.time())
                    tar.addfile(info)
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size, info.uid, info.gid, info.mode = len(data), uid, gid, mode
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def labels_of(kind: str, info: Inspected) -> dict[str, str]:
    if kind in ("container", "image"):
        labels = info.get("Config", {}).get("Labels") or info.get("Labels") or {}
    else:
        labels = info.get("Labels") or {}
    return dict(labels)


def _probe(kind: str, context: str | None) -> Engine | None:
    if shutil.which(kind) is None:
        return None
    engine = Engine(kind, rootless=False, context=context)
    if kind == "docker":
        result = engine.run("info", "--format", "{{json .SecurityOptions}}", check=False)
        if result.returncode != 0:
            return None
        engine.rootless = "rootless" in result.stdout
    else:
        result = engine.run("info", "--format", "{{.Host.Security.Rootless}}", check=False)
        if result.returncode != 0:
            return None
        engine.rootless = result.stdout.strip() == "true"
    if shutil.which("selinuxenabled"):
        engine.selinux = subprocess.run(["selinuxenabled"], check=False).returncode == 0
    return engine


def probe_engines(user: UserConfig) -> list[Engine]:
    """Every usable engine, regardless of the rootful policy (for listing and cleanup)."""
    kinds = ["podman", "docker"] if user.engine == "auto" else [user.engine]
    return [engine for kind in kinds if (engine := _probe(kind, user.docker_context))]


def detect_engine(user: UserConfig) -> Engine:
    candidates = ["podman", "docker"] if user.engine == "auto" else [user.engine]
    for kind in candidates:
        if engine := _probe(kind, user.docker_context):
            break
    else:
        wanted = "podman or docker" if user.engine == "auto" else user.engine
        raise EngineError(f"No usable container engine found (looked for {wanted}).")
    allowed = user.allow_rootful or os.environ.get(ENGINE_ENV_ROOTFUL) == "1"
    if not engine.rootless and not allowed:
        raise EngineError(
            f"{engine.kind} runs rootful: root inside the container is root on this host.\n"
            "If you accept that, set `allow_rootful = true` in "
            "~/.config/agent-sandbox/config.toml."
        )
    return engine
