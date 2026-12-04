"""The proxy's configuration: allowlists, the host proxy environment, tier policies, image.

Everything here is pure (no I/O) so it can be unit tested. The proxy itself (mitmproxy with
the addons in `egress`) applies the policies.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from .egress import PROXY_UID, Credential, Policy, Upstream, narrower, overlaps
from .util import SandboxError

PROXY_ALIAS = "proxy"
DEFAULT_CONNECT_PORTS = (443,)

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")


# --- allowlists -------------------------------------------------------------------------


def parse_allow_entry(raw: str, where: str = "allowlist") -> str:
    """`host` matches exactly; `.host` matches the host and its subdomains."""
    entry = raw.strip().lower()
    if not entry:
        raise SandboxError(f"{where}: empty host.")
    if "*" in entry:
        raise SandboxError(
            f"{where}: {raw!r}: wildcards are not supported; use a leading dot "
            "(`.example.com`) for a domain and its subdomains."
        )
    body = entry[1:] if entry.startswith(".") else entry
    if _is_ipv4(body):
        if entry.startswith("."):
            raise SandboxError(f"{where}: {raw!r}: an IP address cannot have a leading dot.")
        return entry
    if not _HOSTNAME.fullmatch(body) or len(body) > 253:
        raise SandboxError(f"{where}: {raw!r} is not a valid host name or IPv4 address.")
    return entry


def parse_allow_text(text: str, where: str = "allowlist") -> list[str]:
    entries: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        content = line.split("#", 1)[0].strip()
        if not content:
            continue
        for token in content.split():
            entry = parse_allow_entry(token, f"{where}:{number}")
            if entry not in entries:
                entries.append(entry)
    return entries


def merge_entries(*groups: Iterable[str]) -> list[str]:
    merged: list[str] = []
    for group in groups:
        for entry in group:
            if entry not in merged:
                merged.append(entry)
    return merged


def denied_by(denylist: Iterable[str], entry: str) -> str | None:
    """The denylist entry that covers all of `entry` (the same spec or a wider one), if any."""
    for deny in denylist:
        if overlaps(entry, deny) and narrower(entry, deny) == entry:
            return deny
    return None


def check_denylist(denylist: Sequence[str], allowlists: Mapping[str, Sequence[str]]) -> None:
    """Allowlist entries may not name denied hosts. A wider entry with a denied part is fine:
    the denied part stays closed (`.example.com` allowed, `ads.example.com` denied)."""
    bad = [
        f"  {where}: {entry} (denied by {deny})"
        for where, entries in allowlists.items()
        for entry in entries
        if (deny := denied_by(denylist, entry))
    ]
    if bad:
        raise SandboxError(
            "These allowlist entries name denied hosts:\n"
            + "\n".join(bad)
            + "\nRemove them from the allowlist (or from the denylist)."
        )


# --- host proxy environment -------------------------------------------------------------


@dataclass
class ProxyEnv:
    upstream: Upstream | None = None
    no_proxy: tuple[str, ...] = ()
    direct_all: bool = False
    warnings: list[str] = field(default_factory=list)


def _is_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def parse_proxy_url(value: str) -> Upstream:
    parts = urlsplit(value if "://" in value else f"http://{value}")
    scheme = parts.scheme.lower()
    if scheme.startswith("socks"):
        raise SandboxError(
            f"The host proxy URL uses {scheme}://, which the sandbox proxy (mitmproxy) cannot "
            "use as an upstream. Use an http:// or https:// URL for the upstream proxy."
        )
    if scheme not in ("http", "https"):
        raise SandboxError(f"Unsupported proxy scheme {scheme!r} in the host proxy URL.")
    try:
        port = parts.port
    except ValueError as exc:
        raise SandboxError("The host proxy URL has an invalid port.") from exc
    if not parts.hostname:
        raise SandboxError("The host proxy URL has no host name.")
    user = unquote(parts.username) if parts.username is not None else None
    password = unquote(parts.password) if parts.password is not None else None
    # Like curl: 1080 unless the URL says otherwise (443 for an https:// proxy).
    default_port = 443 if scheme == "https" else 1080
    return Upstream(scheme, parts.hostname, port or default_port, user, password)


def parse_no_proxy(value: str) -> tuple[tuple[str, ...], bool, list[str]]:
    """Normalise NO_PROXY into specs: `.suffix` (host + subdomains), IPv4 addresses, networks."""
    specs: list[str] = []
    warnings: list[str] = []
    direct_all = False
    for raw in re.split(r"[,\s]+", value.strip()):
        item = raw.strip().lower()
        if not item:
            continue
        if item == "*":
            direct_all = True
            continue
        if item.startswith("*."):
            item = item[1:]
        if item.startswith("[") or item.count(":") >= 2:
            warnings.append(f"NO_PROXY entry {raw!r} (IPv6) is not supported and was ignored.")
            continue
        if ":" in item:
            warnings.append(f"NO_PROXY entry {raw!r}: ports are not supported; port ignored.")
            item = item.split(":", 1)[0]
        if "/" in item:
            try:
                network = ipaddress.IPv4Network(item, strict=False)
            except ValueError:
                warnings.append(f"NO_PROXY entry {raw!r} is not a valid IPv4 network; ignored.")
                continue
            spec = f"{network.network_address}/{network.prefixlen}"
        elif _is_ipv4(item):
            spec = item
        else:
            body = item.lstrip(".")
            if not _HOSTNAME.fullmatch(body):
                warnings.append(f"NO_PROXY entry {raw!r} is not a valid host name; ignored.")
                continue
            spec = f".{body}"
        if spec not in specs:
            specs.append(spec)
    return tuple(specs), direct_all, warnings


def read_proxy_env(environ: Mapping[str, str]) -> ProxyEnv:
    def pick(*names: str) -> str | None:
        for name in names:
            if environ.get(name):
                return environ[name]
        return None

    result = ProxyEnv()
    https, http = pick("https_proxy", "HTTPS_PROXY"), pick("http_proxy", "HTTP_PROXY")
    if https and http and https != http:
        result.warnings.append(
            "HTTP_PROXY and HTTPS_PROXY differ; the sandbox proxy has a single upstream, "
            "using HTTPS_PROXY."
        )
    if chosen := https or http:
        result.upstream = parse_proxy_url(chosen)
    if no_proxy := pick("no_proxy", "NO_PROXY"):
        result.no_proxy, result.direct_all, warnings = parse_no_proxy(no_proxy)
        result.warnings.extend(warnings)
    return result


# --- tier policies ----------------------------------------------------------------------


@dataclass(frozen=True)
class ProxySettings:
    """What every tier takes from the configuration, besides the allowlists."""

    connect_ports: tuple[int, ...] = DEFAULT_CONNECT_PORTS
    passthrough: tuple[str, ...] = ()
    trusted_cas: str = ""  # PEM certificates of [tls] ca_files
    credentials: tuple[Credential, ...] = ()


def tier_policy(
    env: ProxyEnv,
    *,
    entries: Sequence[str],
    allow_all: bool,
    denylist: Sequence[str],
    settings: ProxySettings = ProxySettings(),
    subnet: str | None = None,
) -> Policy:
    """A tier's policy. The host proxy itself is never allowlisted: it is not a request
    target, and allowing it would let the sandbox tunnel through it."""
    return Policy(
        allowlist=tuple(entries),
        allow_all=allow_all,
        denylist=tuple(denylist),
        no_proxy=env.no_proxy,
        upstream=None if env.direct_all else env.upstream,
        connect_ports=settings.connect_ports,
        clients=subnet,
        passthrough=settings.passthrough,
        trusted_cas=settings.trusted_cas,
        credentials=settings.credentials,
    )


# --- image ------------------------------------------------------------------------------

# Where the image keeps the `egress` package; `python3 -m egress` runs from here.
EGRESS_ROOT = "/opt/agent-sandbox"


def proxy_dockerfile(base_image: str) -> str:
    """The base must provide `python3` with mitmproxy importable; `--prepare` checks the
    version and creates the directory the CLI pushes into. Exec form throughout, so the base
    needs no shell."""
    return (
        f"FROM {base_image}\n"
        "USER root\n"
        f"WORKDIR {EGRESS_ROOT}\n"
        f"COPY egress {EGRESS_ROOT}/egress\n"
        'RUN ["python3", "-m", "egress", "--prepare"]\n'
        f"USER {PROXY_UID}:{PROXY_UID}\n"
        'ENTRYPOINT ["python3", "-m", "egress"]\n'
    )
