"""The workspace's trust in the proxy, which decrypts HTTPS with a CA new at every start.

The workspace gets one bundle: its image's own roots (for the pass-through hosts), the
certificates of `[tls] ca_files` and the proxy's CA. It lives in a host directory mounted
read-only at `CONTAINER_DIR` and is replaced (never rewritten in place) when a part changes;
`BUNDLE_ENV` points the usual TLS clients at it. Clients with a trust store of their own
(Java's keystore, roots compiled into a binary) do not see it.
"""

from __future__ import annotations

import base64
import binascii
import re
import shutil
import ssl
from collections.abc import Iterable
from pathlib import Path

from . import proxyctl
from .engine import Engine
from .project import Project
from .util import SandboxError, atomic_write, state_dir

CONTAINER_DIR = "/etc/agent-sandbox"
BUNDLE_NAME = "ca-bundle.pem"
BUNDLE = f"{CONTAINER_DIR}/{BUNDLE_NAME}"
BUNDLE_ENV = (
    "SSL_CERT_FILE",  # OpenSSL (curl, git, Python, Ruby), Go, rustls-native-certs, uv
    "REQUESTS_CA_BUNDLE",  # Python requests (and pip)
    "CURL_CA_BUNDLE",  # curl built with another TLS library
    "GIT_SSL_CAINFO",  # git built with GnuTLS
    "NODE_EXTRA_CA_CERTS",  # Node.js and Bun, on top of their compiled-in roots
    "PIP_CERT",
    "DENO_CERT",
    "CARGO_HTTP_CAINFO",
    "AWS_CA_BUNDLE",
)
# Where distributions keep their bundle; the first one found is used.
SYSTEM_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",  # Debian, Ubuntu, Alpine, Arch
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",  # Fedora, RHEL
    "/etc/ssl/ca-bundle.pem",  # openSUSE
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
)
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.DOTALL)


def certificates(text: str) -> list[str]:
    """The certificates in PEM text, normalised; anything else (keys, comments) is dropped."""
    found: list[str] = []
    for body in _PEM.findall(text):
        try:
            der = base64.b64decode("".join(body.split()), validate=True)
        except binascii.Error:
            continue
        if der[:1] == b"\x30":  # a DER SEQUENCE; the proxy checks the rest
            found.append(ssl.DER_cert_to_PEM_cert(der))
    return found


def read_ca_files(paths: Iterable[str]) -> str:
    """The certificates of `[tls] ca_files`, as one PEM text."""
    pem: list[str] = []
    for path in paths:
        try:
            text = Path(path).read_text(errors="replace")
        except OSError as exc:
            raise SandboxError(f"[tls] ca_files: cannot read {path}: {exc.strerror}") from None
        if not (found := certificates(text)):
            raise SandboxError(f"[tls] ca_files: {path} contains no PEM certificate.")
        pem += [cert for cert in found if cert not in pem]
    return "".join(pem)


def host_dir(project: Project) -> Path:
    """The directory mounted at CONTAINER_DIR (its parent keeps the cached parts)."""
    return state_dir() / "trust" / project.id / "etc"


def forget(sandbox_id: str) -> None:
    shutil.rmtree(state_dir() / "trust" / sandbox_id, ignore_errors=True)


def prepare(project: Project) -> Path:
    directory = host_dir(project)
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o755)  # readable by the sandbox user, whatever its host uid
    return directory


def system_bundle(engine: Engine, container: str) -> str:
    for path in SYSTEM_BUNDLES:
        data = engine.read_file(container, path)
        if data is not None:
            return "".join(certificates(data.decode(errors="replace")))
    return ""


def update(engine: Engine, project: Project, company: str, *, refetch: bool) -> bool:
    """Rebuild the bundle; returns whether it changed. The proxy's CA and the image's roots
    are read from the containers when `refetch` (the proxy or the workspace container is new)
    or not cached yet; the workspace container may be stopped."""
    directory = prepare(project)
    proxy_cache, system_cache = directory.parent / "proxy-ca.pem", directory.parent / "system.pem"
    if refetch or not proxy_cache.exists():
        atomic_write(proxy_cache, "".join(certificates(proxyctl.read_proxy_ca(engine, project))))
    if refetch or not system_cache.exists():
        atomic_write(system_cache, system_bundle(engine, project.workspace_container))
    bundle = system_cache.read_text() + company + proxy_cache.read_text()
    target = directory / BUNDLE_NAME
    if target.exists() and target.read_text() == bundle:
        return False
    atomic_write(target, bundle)
    return True
