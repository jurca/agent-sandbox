from __future__ import annotations

import base64
from pathlib import Path

import pytest

from agent_sandbox import trust
from agent_sandbox.project import Project, project_for
from agent_sandbox.util import SandboxError

from .fakes import FakeEngine

# The guards are assembled, so that secret scanners do not take the fakes for real keys.
BEGIN, END, DASHES = "BEGIN", "END", "-----"


def pem(label: str, body: str) -> str:
    return f"{DASHES}{BEGIN} {label}{DASHES}\n{body}{DASHES}{END} {label}{DASHES}\n"


def cert(tag: bytes) -> str:
    """A PEM block whose body looks like DER (the CLI does not parse certificates)."""
    return pem("CERTIFICATE", base64.encodebytes(b"\x30\x82" + tag * 40).decode())


SYSTEM, CORP, PROXY_1, PROXY_2 = cert(b"s"), cert(b"c"), cert(b"1"), cert(b"2")


def test_certificates_keeps_only_certificates() -> None:
    text = (
        "Corp root\n" + CORP.replace("\n", "\r\n")
        + pem("PRIVATE KEY", "MIIB\n")
        + pem("CERTIFICATE", "not base64!\n")
    )  # fmt: skip
    assert trust.certificates(text) == [CORP]


def test_read_ca_files(tmp_path: Path) -> None:
    (tmp_path / "a.pem").write_text(CORP + SYSTEM)
    (tmp_path / "b.pem").write_text(CORP)
    assert trust.read_ca_files([str(tmp_path / "a.pem"), str(tmp_path / "b.pem")]) == CORP + SYSTEM
    (tmp_path / "key.pem").write_text(pem("PRIVATE KEY", "MIIB\n"))
    with pytest.raises(SandboxError, match="no PEM certificate"):
        trust.read_ca_files([str(tmp_path / "key.pem")])
    with pytest.raises(SandboxError, match="cannot read"):
        trust.read_ca_files([str(tmp_path / "missing.pem")])


@pytest.fixture
def project(repo: Path) -> Project:
    return project_for(repo)


def serve(engine: FakeEngine, project: Project, proxy_ca: str) -> None:
    engine.on(("exec", project.proxy_container, "cat"), lambda args: proxy_ca)


def bundle(project: Project) -> str:
    return (trust.host_dir(project) / "ca-bundle.pem").read_text()


def test_bundle_is_system_roots_company_cas_and_the_proxy_ca(project: Project) -> None:
    engine = FakeEngine()
    engine.files[(project.workspace_container, "/etc/pki/tls/cacert.pem")] = SYSTEM
    serve(engine, project, PROXY_1)
    assert trust.update(engine, project, CORP, refetch=True)
    assert bundle(project) == SYSTEM + CORP + PROXY_1
    assert oct(trust.host_dir(project).stat().st_mode & 0o777) == "0o755"
    # Unchanged: nothing is read from the containers, nothing is written.
    engine.calls.clear()
    assert not trust.update(engine, project, CORP, refetch=False)
    assert engine.calls == []
    # A restarted proxy has a new CA.
    serve(engine, project, PROXY_2)
    assert trust.update(engine, project, "", refetch=True)
    assert bundle(project) == SYSTEM + PROXY_2


def test_image_without_a_bundle(project: Project) -> None:
    engine = FakeEngine()
    serve(engine, project, PROXY_1)
    trust.update(engine, project, "", refetch=True)
    assert bundle(project) == PROXY_1
    tried = [c[1].partition(":")[2] for c in engine.calls if c[0] == "cp"]
    assert tried == list(trust.SYSTEM_BUNDLES)


def test_a_proxy_without_a_ca_is_an_error(project: Project) -> None:
    engine = FakeEngine()
    serve(engine, project, "")
    with pytest.raises(SandboxError, match="did not publish its CA"):
        trust.update(engine, project, "", refetch=True)


def test_forget(project: Project) -> None:
    engine = FakeEngine()
    serve(engine, project, PROXY_1)
    trust.update(engine, project, "", refetch=True)
    trust.forget(project.id)
    assert not trust.host_dir(project).parent.exists()
