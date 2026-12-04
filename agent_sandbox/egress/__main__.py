"""Entry point of the proxy container: `python3 -m egress` (and `--prepare` at build time).

Runs two mitmdump processes and exits when either does: the direct egress helper on
loopback, then the gate the sandbox talks to. Standard library only, apart from the
mitmproxy version check.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .tiers import DIRECT_PORT, PROXY_DIR, PROXY_PORT, PROXY_UID

SUPPORTED_MAJOR = 12
PACKAGE = Path(__file__).resolve().parent
MITMDUMP = "import sys; from mitmproxy.tools.main import mitmdump; sys.exit(mitmdump())"
# mitmdump loads a script as a top-level module, so each addon gets a one-line shim.
SHIM = "from egress.addon import {name}\naddons = [{name}()]\n"


def prepare() -> None:
    """Build-time check of the base image, and the directory the CLI pushes into."""
    from mitmproxy.version import VERSION

    major = int(VERSION.split(".", 1)[0])
    if major != SUPPORTED_MAJOR:
        sys.exit(
            f"agent-sandbox needs mitmproxy {SUPPORTED_MAJOR}.x in the proxy base image, "
            f"found {VERSION}"
        )
    directory = Path(PROXY_DIR)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(directory, PROXY_UID, PROXY_UID)
    directory.chmod(0o700)  # also when the base image already has it


def mitmdump(work: Path, name: str, mode: str, *options: str) -> subprocess.Popen[bytes]:
    shim = work / f"{name.lower()}.py"
    shim.write_text(SHIM.format(name=name))
    settings = {
        "confdir": str(work / f"{name.lower()}-conf"),
        "termlog_verbosity": "warn",
        "flow_detail": "0",
        "onboarding": "false",  # would answer requests to mitm.it itself
        "connection_strategy": "lazy",
    }
    args = [sys.executable, "-c", MITMDUMP, "--mode", mode, "--scripts", str(shim)]
    for key, value in settings.items():
        args += ["--set", f"{key}={value}"]
    env = {**os.environ, "PYTHONPATH": str(PACKAGE.parent), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.Popen([*args, *options], env=env)


def wait_for_port(port: int, process: subprocess.Popen[bytes], timeout: float = 30) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end and process.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.1)
    sys.exit(f"the direct egress helper did not start listening on port {port}")


def supervise() -> int:
    work = Path(tempfile.mkdtemp(prefix="egress-"))
    # Never decrypts: whatever reaches it was allowed by the gate.
    direct = mitmdump(work, "Direct", f"regular@127.0.0.1:{DIRECT_PORT}", "--ignore-hosts", ".*")
    wait_for_port(DIRECT_PORT, direct)
    # Upstream mode, so that every tunnel can be routed; the gate picks the upstream per
    # connection, and this default (the helper) is never used unchanged.
    gate = mitmdump(
        work, "Gate", f"upstream:http://127.0.0.1:{DIRECT_PORT}@{PROXY_PORT}",
        "--ignore-hosts", ".*",
    )  # fmt: skip
    children = (direct, gate)

    def stop(_signum: int, _frame: object) -> None:
        for child in children:
            if child.poll() is None:
                child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while all(child.poll() is None for child in children):
        time.sleep(0.5)
    stop(signal.SIGTERM, None)
    codes = [child.wait() for child in children]
    return next((code for code in codes if code), 0)


if __name__ == "__main__":
    if sys.argv[1:] == ["--prepare"]:
        prepare()
    else:
        sys.exit(supervise())
