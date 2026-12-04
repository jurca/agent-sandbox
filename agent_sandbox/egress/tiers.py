"""The proxy container's files, and switching between the "base" and "net" tiers.

The CLI pushes into PROXY_DIR (with `cp`, owned by the proxy user): `base.json` and
`net.json` (one `Policy` each), `deadline` (epoch seconds; the net tier is active until then)
and `reload` (a nonce; a new value makes the policies be read again). The proxy reports
"<tier> <nonce>" in `state` once it applies them; by then `ca.pem` holds the certificate of
this run's CA. Standard library only.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from .policy import Policy

PROXY_DIR = "/var/lib/asb"
PROXY_PORT = 8888
PROXY_UID = 65534  # nobody
CA_FILE = "ca.pem"
DIRECT_PORT = 8889  # the direct egress helper, on the proxy container's loopback only


def read_text(path: Path) -> str | None:
    try:
        return path.read_text()
    except (FileNotFoundError, UnicodeDecodeError):
        return None


def wanted_tier(deadline: str | None, now: float) -> str:
    try:
        return "net" if deadline is not None and float(deadline.strip()) > now else "base"
    except ValueError:
        return "base"


class Tiers:
    """The active tier's policy, kept up to date by calling `refresh` periodically."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.tier: str | None = None
        self.policy: Policy | None = None  # None until the base tier was loaded: refuse all
        self.nonce: str | None = None

    def start(self) -> None:
        """A (re)started proxy begins on the base tier, whatever an earlier run left."""
        for name in ("deadline", "state"):
            (self.directory / name).unlink(missing_ok=True)

    def refresh(self, now: float | None = None) -> bool:
        """Switch tiers or reload when needed; returns whether the policy changed.

        `cp` writes files in place, so a policy is only used once it parses completely; until
        then the previous one stays active and the next refresh tries again.
        """
        now = time.time() if now is None else now
        want = wanted_tier(read_text(self.directory / "deadline"), now)
        nonce = (read_text(self.directory / "reload") or "").strip()
        if want == self.tier and nonce == self.nonce:
            return False
        text = read_text(self.directory / f"{want}.json")
        try:
            policy = Policy.from_json(text or "")
        except ValueError:
            return False
        self.tier, self.policy, self.nonce = want, policy, nonce
        self._report()
        return True

    def _report(self) -> None:
        state = self.directory / "state"
        temporary = state.with_name("state.tmp")
        temporary.write_text(f"{self.tier} {self.nonce}\n")
        os.replace(temporary, state)
