from __future__ import annotations

import io
import subprocess
import tarfile

import pytest

from agent_sandbox import engine as engine_mod
from agent_sandbox.config import UserConfig
from agent_sandbox.engine import (
    Engine,
    EngineError,
    detect_engine,
    labels_of,
    parse_inspected,
)

from .fakes import FakeEngine, done


def test_base_cmd_context_only_for_docker() -> None:
    assert Engine("docker", rootless=True, context="rl").base_cmd() == ["docker", "--context", "rl"]
    assert Engine("podman", rootless=True, context="rl").base_cmd() == ["podman"]
    assert Engine("podman", rootless=False).mode == "podman (rootful)"


def test_labels_of() -> None:
    def labels(kind: str, info: object) -> dict[str, str]:
        return labels_of(kind, parse_inspected(info))

    assert labels("container", {"Config": {"Labels": {"a": "1"}}}) == {"a": "1"}
    assert labels("image", {"Config": {"Labels": None}, "Labels": {"b": "2"}}) == {"b": "2"}
    assert labels("network", {"Labels": {"c": "3", "d": 4}}) == {"c": "3"}
    assert labels("volume", {"Labels": None}) == {}


def test_parse_inspected_keeps_only_well_typed_fields() -> None:
    raw = {
        "Id": 1,
        "Image": "sha256:i",
        "State": {"Status": "running", "StartedAt": None},
        "Config": {"User": ["x"], "Env": ["A=1", 2]},
        "Mounts": [{"Source": "/s"}, {"Source": 3}, "odd"],
        "Unread": {"x": 1},
    }
    assert parse_inspected(raw) == {
        "Image": "sha256:i",
        "State": {"Status": "running"},
        "Config": {"Env": ["A=1"]},
        "Mounts": [{"Source": "/s"}, {}, {}],
    }
    assert parse_inspected(None) == {}


def test_parse_inspected_counts_malformed_privileges_as_set() -> None:
    assert parse_inspected({"HostConfig": {"Privileged": 1, "CapAdd": "ALL"}}) == {
        "HostConfig": {"Privileged": True, "CapAdd": ["ALL"]}
    }
    assert parse_inspected({"HostConfig": {"Privileged": None, "CapAdd": None}}) == {
        "HostConfig": {"Privileged": False}
    }


def test_network_subnet_docker_and_podman() -> None:
    fake = FakeEngine()
    fake.add("network", "d", {}, IPAM={"Config": [{"Subnet": "172.18.0.0/16"}]})
    fake.add("network", "p", {}, subnets=[{"subnet": "10.89.0.0/24", "gateway": "10.89.0.1"}])
    fake.add("network", "none", {}, IPAM={"Config": None})
    assert fake.network_subnet("d") == "172.18.0.0/16"
    assert fake.network_subnet("p") == "10.89.0.0/24"
    assert fake.network_subnet("none") is None
    assert fake.network_subnet("missing") is None


def test_image_id_and_status() -> None:
    fake = FakeEngine()
    fake.on(("image", "inspect"), lambda args: "sha256:x\n" if args[-1] == "a" else 1)
    assert fake.image_id("a") == "sha256:x"
    assert fake.image_id("b") is None
    fake.add("container", "c", {}, State={"Status": "exited"})
    assert fake.container_status("c") == "exited"
    assert fake.container_status("nope") is None


def test_run_raises_with_detail() -> None:
    real = Engine("definitely-not-an-engine-binary", rootless=True)
    with pytest.raises(EngineError, match="not installed"):
        real.run("info")


def _patch_probe(monkeypatch: pytest.MonkeyPatch, outputs: dict[str, str | None]) -> None:
    monkeypatch.setattr(
        engine_mod.shutil, "which", lambda name: f"/usr/bin/{name}" if name in outputs else None
    )

    def run(self: Engine, *args: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        out = outputs[self.kind]
        return done(args, out or "", 0 if out is not None else 1)

    monkeypatch.setattr(Engine, "run", run)


def test_probe_rootless_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_probe(monkeypatch, {"docker": '["name=seccomp,profile=builtin","name=rootless"]'})
    found = detect_engine(UserConfig())
    assert (found.kind, found.rootless) == ("docker", True)


def test_probe_prefers_podman(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_probe(monkeypatch, {"podman": "true\n", "docker": '["name=rootless"]'})
    assert detect_engine(UserConfig()).kind == "podman"
    assert detect_engine(UserConfig(engine="docker")).kind == "docker"
    assert [e.kind for e in engine_mod.probe_engines(UserConfig())] == ["podman", "docker"]


def test_unusable_engine_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_probe(monkeypatch, {"podman": None, "docker": '["name=rootless"]'})
    assert detect_engine(UserConfig()).kind == "docker"
    _patch_probe(monkeypatch, {})
    with pytest.raises(EngineError, match="No usable container engine"):
        detect_engine(UserConfig())


def test_rootful_needs_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_probe(monkeypatch, {"docker": '["name=seccomp,profile=builtin"]'})
    monkeypatch.delenv(engine_mod.ENGINE_ENV_ROOTFUL, raising=False)
    with pytest.raises(EngineError, match=r"(?s)^docker runs rootful: root inside .*allow_rootful"):
        detect_engine(UserConfig())
    assert not detect_engine(UserConfig(allow_rootful=True)).rootless
    monkeypatch.setenv(engine_mod.ENGINE_ENV_ROOTFUL, "1")
    assert not detect_engine(UserConfig()).rootless
    _patch_probe(monkeypatch, {"podman": "false\n"})
    assert detect_engine(UserConfig()).kind == "podman"


def test_tar_archive_sets_owner_and_mode() -> None:
    data = engine_mod.tar_archive({"a.conf": "x\n", "deadline": "0\n"}, uid=65534, gid=65534)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        members = tar.getmembers()
        assert [m.name for m in members] == ["a.conf", "deadline"]
        assert all((m.uid, m.gid, m.mode) == (65534, 65534, 0o600) for m in members)
        handle = tar.extractfile("a.conf")
        assert handle is not None and handle.read() == b"x\n"


def test_tar_archive_adds_the_directories_of_nested_names() -> None:
    files = {"a/b/c.md": "x\n", "a/d.md": "y\n"}
    data = engine_mod.tar_archive(files, uid=0, gid=0, mode=0o644)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        members = {m.name: m for m in tar.getmembers()}
    assert list(members) == ["a", "a/b", "a/b/c.md", "a/d.md"]
    assert members["a/b"].isdir() and members["a/b"].mode == 0o755
    assert members["a/d.md"].isfile() and members["a/d.md"].mode == 0o644


def _tar(name: str, *, data: bytes = b"", link: str | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo(name)
        if link is not None:
            info.type, info.linkname = tarfile.SYMTYPE, link
            tar.addfile(info)
        else:
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_read_file_follows_symlinks(monkeypatch: pytest.MonkeyPatch) -> None:
    tree = {
        "/etc/ssl/cert.pem": _tar("cert.pem", link="certs/bundle.crt"),
        "/etc/ssl/certs/bundle.crt": _tar("bundle.crt", link="../../pki/tls.pem"),
        "/etc/pki/tls.pem": _tar("tls.pem", data=b"PEM"),
        "/loop": _tar("loop", link="/loop"),
    }

    def run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        assert cmd[:2] == ["docker", "cp"] and cmd[3] == "-"
        path = cmd[2].partition(":")[2]
        if path not in tree:
            return subprocess.CompletedProcess(cmd, 1, b"", b"no such file")
        return subprocess.CompletedProcess(cmd, 0, tree[path], b"")

    monkeypatch.setattr(subprocess, "run", run)
    engine = Engine("docker", rootless=True)
    assert engine.read_file("ws", "/etc/ssl/cert.pem") == b"PEM"
    assert engine.read_file("ws", "/missing") is None
    assert engine.read_file("ws", "/loop") is None


@pytest.mark.parametrize(
    ("kind", "output", "code", "expected"),
    [
        ("docker", '["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"]', 0,
         {"apparmor"}),
        ("docker", '["name=seccomp,profile=builtin","name=rootless","name=selinux"]', 0,
         {"selinux"}),
        ("docker", '["name=seccomp,profile=builtin","name=cgroupns"]', 0, set()),
        ("docker", "null", 0, set()),
        ("docker", "not json", 0, set()),
        ("docker", '["name=apparmor"]', 1, set()),
        ("podman", '{"apparmorEnabled":false,"selinuxEnabled":true,"seccompEnabled":true}', 0,
         {"selinux"}),
        ("podman", '{"apparmorEnabled":true,"selinuxEnabled":false}', 0, {"apparmor"}),
        ("podman", '["unexpected"]', 0, set()),
    ],
)  # fmt: skip
def test_security_modules(kind: str, output: str, code: int, expected: set[str]) -> None:
    engine = FakeEngine(kind)
    engine.on(("info",), lambda args: done(args, output + "\n", code))
    assert engine.security_modules() == expected


@pytest.mark.parametrize(
    ("kind", "output", "expected"),
    [
        ("docker", '{"PidsLimit":true,"MemoryLimit":true,"CpuCfsQuota":true,"SwapLimit":true}',
         {"pids", "memory", "cpus", "swap"}),
        ("docker", '{"PidsLimit":true,"MemoryLimit":true,"CpuCfsQuota":true}',
         {"pids", "memory", "cpus"}),
        ("docker", '{"PidsLimit":true,"MemoryLimit":false,"CpuCfsQuota":false}', {"pids"}),
        ("docker", "null", None),
        ("podman", '["cpuset","cpu","io","memory","pids"]', {"pids", "memory", "cpus"}),
        ("podman", '["memory","pids"]', {"pids", "memory"}),
        ("podman", "", None),
    ],
)  # fmt: skip
def test_resource_support(kind: str, output: str, expected: set[str] | None) -> None:
    engine = FakeEngine(kind)
    engine.on(("info",), lambda args: output + "\n")
    assert engine.resource_support() == expected


@pytest.mark.parametrize(
    ("kind", "field", "output", "code", "expected"),
    [
        ("docker", "{{.NCPU}}", "16", 0, 16),
        ("podman", "{{.Host.CPUs}}", "8", 0, 8),
        ("docker", "{{.NCPU}}", "0", 0, None),
        ("docker", "{{.NCPU}}", "<no value>", 0, None),
        ("docker", "{{.NCPU}}", "16", 1, None),
    ],
)
def test_cpu_count(kind: str, field: str, output: str, code: int, expected: int | None) -> None:
    engine = FakeEngine(kind)
    engine.on(("info", "--format", field), lambda args: done(args, output + "\n", code))
    assert engine.cpu_count() == expected
