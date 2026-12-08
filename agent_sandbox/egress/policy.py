"""The egress policy: which hosts a tier lets through, and by which route.

The CLI builds a `Policy` per tier and pushes it as JSON; the proxy container decides every
request with `decide`. The proxy reports each decision as an `Event` line in its log, which
the CLI follows. Standard library only: this module runs on both sides.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import socket
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from typing import Literal
from urllib.parse import unquote

# Ranges that allow-all mode keeps closed. Only IP-literal targets are matched against these;
# names are never resolved.
PRIVATE_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "0.0.0.0/8",
)

# "untrusted": a client refused the proxy's certificate (reported after "allowed").
# "misdirected": a request carried a credential's placeholder to a host the credential is not
# bound to, or over plain HTTP; it was refused (the event's detail names the credential).
# "unresolved": the proxy cannot resolve the name of an allowed host (detail: the resolver's
# error). "unverified": the proxy cannot verify the certificate of an allowed host (detail: the
# verification error). Both after "allowed"; the request fails with a 502.
Outcome = Literal[
    "allowed",
    "refused",
    "denied",
    "internal",
    "port",
    "untrusted",
    "misdirected",
    "unresolved",
    "unverified",
]
OUTCOMES: tuple[Outcome, ...] = (
    "allowed",
    "refused",
    "denied",
    "internal",
    "port",
    "untrusted",
    "misdirected",
    "unresolved",
    "unverified",
)
EVENT_PREFIX = "agent-sandbox-event "


# --- host specs -------------------------------------------------------------------------
# A spec is `host` (exactly that host), `.host` (the host and its subdomains), an IPv4
# address, or (in NO_PROXY) an IPv4 network. Allowlist and denylist entries may add a path:
# `host/path` (a path rule) covers that path and everything below it, on the hosts of `host`.


def normalize_host(host: str) -> str:
    """Lower case, without brackets or a trailing dot. IPv4 literals in any form inet_aton
    accepts (`127.1`, `2130706433`, `0x7f.0.0.1`) become dotted quads, so they cannot slip
    past the checks for private ranges."""
    host = host.strip("[]").lower().rstrip(".")
    if host and all(c in "0123456789abcdefx." for c in host) and not _is_ipv4(host):
        try:
            return socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            pass
    return host


def _is_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def network(spec: str) -> ipaddress.IPv4Network | None:
    try:
        return ipaddress.IPv4Network(spec, strict=False)
    except ValueError:
        return None


def split_entry(entry: str) -> tuple[str, str | None]:
    """(host spec, path or None) of an allowlist or denylist entry."""
    host, slash, path = entry.partition("/")
    return host, (slash + path) if slash else None


def _covers(spec: str, host: str) -> bool:
    if spec.startswith("."):
        return host == spec[1:] or host.endswith(spec)
    return host == spec


def host_allowed(entries: Iterable[str], host: str) -> bool:
    """Whether an entry without a path covers `host` (all of it)."""
    host = host.lower().rstrip(".")
    return any(split_entry(entry)[1] is None and _covers(entry, host) for entry in entries)


def host_listed(entries: Iterable[str], host: str) -> bool:
    """Whether any entry covers `host`, all of it or some of its paths."""
    host = host.lower().rstrip(".")
    return any(_covers(split_entry(entry)[0], host) for entry in entries)


def path_rules(entries: Iterable[str], host: str) -> list[str]:
    """The paths of the entries whose host spec covers `host`."""
    host = host.lower().rstrip(".")
    return [
        path for spec, path in map(split_entry, entries) if path is not None and _covers(spec, host)
    ]


# --- paths ------------------------------------------------------------------------------

# Servers disagree about these, so a path rule could not tell which resource a path names:
# encoded slashes, backslashes and NULs, escapes that are not two hex digits (`%u2215`).
_AMBIGUOUS_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})|%(2f|5c|00)", re.IGNORECASE)


def canonical_path(target: str) -> str | None:
    """The path of a request target (without the query), percent-decoded; None when servers
    could read it differently: empty, `.` or `..` segments, encoded slashes, backslashes,
    `;` (path parameters), control characters, or a target that is not a path (`*`)."""
    path = target.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/") or _AMBIGUOUS_ESCAPE.search(path):
        return None
    try:
        decoded = unquote(path, errors="strict")
    except UnicodeDecodeError:
        return None
    if any(c in "\\;" or ord(c) < 0x20 or c == "\x7f" for c in decoded):
        return None
    segments = decoded.split("/")[1:]
    if any(s in ("", ".", "..") for s in segments[:-1]) or segments[-1] in (".", ".."):
        return None
    return decoded


def under(path: str, rule: str, *, fold_case: bool) -> bool:
    """Whether `path` is `rule` or below it (`/org` covers `/org/x`, not `/organic`)."""
    if fold_case:
        path, rule = path.casefold(), rule.casefold()
    return path == rule or path.startswith(rule.rstrip("/") + "/")


def overlaps(a: str, b: str) -> bool:
    net_a, net_b = network(a), network(b)
    if net_a is not None or net_b is not None:
        return net_a is not None and net_b is not None and net_a.overlaps(net_b)
    suffix_a, suffix_b = a.startswith("."), b.startswith(".")
    body_a, body_b = a.lstrip("."), b.lstrip(".")
    if not suffix_a and not suffix_b:
        return body_a == body_b
    if suffix_a and not suffix_b:
        return body_b == body_a or body_b.endswith(f".{body_a}")
    if suffix_b and not suffix_a:
        return body_a == body_b or body_a.endswith(f".{body_b}")
    return body_a == body_b or body_a.endswith(f".{body_b}") or body_b.endswith(f".{body_a}")


def narrower(a: str, b: str) -> str:
    """Of two overlapping specs, the one that is contained in the other."""
    net_a, net_b = network(a), network(b)
    if net_a is not None and net_b is not None:
        return a if net_a.prefixlen >= net_b.prefixlen else b
    if not a.startswith("."):
        return a
    if not b.startswith("."):
        return b
    return a if len(a) >= len(b) else b


def is_internal(host: str, no_proxy: Sequence[str] = ()) -> bool:
    """Hosts that allow-all mode keeps closed: private IP literals, localhost and NO_PROXY."""
    host = normalize_host(host)
    return any(overlaps(host, spec) for spec in (*PRIVATE_CIDRS, ".localhost", *no_proxy))


# --- policy -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Upstream:
    """The host's proxy (HTTP_PROXY/HTTPS_PROXY), which the proxy forwards through."""

    scheme: str  # "http" or "https"
    host: str
    port: int
    user: str | None = None
    password: str | None = None

    def authorization(self) -> str | None:
        """The Proxy-Authorization header value, if the URL has credentials."""
        if self.user is None:
            return None
        token = base64.b64encode(f"{self.user}:{self.password or ''}".encode()).decode()
        return f"Basic {token}"


@dataclass(frozen=True)
class Credential:
    """A real value the gate puts in place of its placeholder, in `headers` of HTTPS requests
    to `hosts` (allowlist syntax) only."""

    name: str
    hosts: tuple[str, ...]
    headers: tuple[str, ...]
    placeholder: str
    value: str

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> Credential:
        return cls(
            name=_string(data["name"]),
            hosts=tuple(_strings(data["hosts"])),
            headers=tuple(_strings(data["headers"])),
            placeholder=_string(data["placeholder"]),
            value=_string(data["value"]),
        )


@dataclass(frozen=True)
class Policy:
    """One tier. Without `allow_all`, only hosts in `allowlist` are let through."""

    allowlist: tuple[str, ...] = ()
    allow_all: bool = False
    denylist: tuple[str, ...] = ()
    no_proxy: tuple[str, ...] = ()  # hosts reached directly even when there is an upstream
    upstream: Upstream | None = None  # None: every host is reached directly
    connect_ports: tuple[int, ...] = (443,)
    clients: str | None = None  # the network allowed to use the proxy (None: any)
    passthrough: tuple[str, ...] = ()  # hosts whose TLS is tunnelled as it is, not decrypted
    trusted_cas: str = ""  # PEM certificates trusted for servers, besides the public roots
    credentials: tuple[Credential, ...] = ()

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=1) + "\n"

    @classmethod
    def from_json(cls, text: str) -> Policy:
        """Raises ValueError for anything but a complete policy (e.g. a half-written file)."""
        try:
            data = json.loads(text)
            upstream = data["upstream"]
            return cls(
                allowlist=tuple(_strings(data["allowlist"])),
                allow_all=_bool(data["allow_all"]),
                denylist=tuple(_strings(data["denylist"])),
                no_proxy=tuple(_strings(data["no_proxy"])),
                upstream=None if upstream is None else Upstream(**upstream),
                connect_ports=tuple(int(port) for port in data["connect_ports"]),
                clients=None if data["clients"] is None else str(data["clients"]),
                passthrough=tuple(_strings(data["passthrough"])),
                trusted_cas=_string(data["trusted_cas"]),
                credentials=tuple(Credential.from_dict(c) for c in data["credentials"]),
            )
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"not a complete policy: {exc}") from exc


def _strings(value: object) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise TypeError("expected a list of strings")
    return value


def _string(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("expected a string")
    return value


def _bool(value: object) -> bool:
    if not isinstance(value, bool):
        raise TypeError("expected a boolean")
    return value


@dataclass(frozen=True)
class Verdict:
    outcome: Outcome
    upstream: Upstream | None = None  # for an allowed request: None means directly


def decide(policy: Policy, host: str, port: int, *, connect: bool) -> Verdict:
    """The verdict for a request to `host:port` (a CONNECT tunnel, or a plain HTTP request).

    The denylist wins over everything. In allow-all mode, internal hosts stay closed unless an
    allowlist entry names them.
    """
    host = normalize_host(host)
    if connect and port not in policy.connect_ports:
        return Verdict("port")
    if host_allowed(policy.denylist, host):
        return Verdict("denied")
    listed = host_listed(policy.allowlist, host)  # some paths may do: decided per request
    if policy.allow_all:
        if not listed and is_internal(host, policy.no_proxy):
            return Verdict("internal")
    elif not listed:
        return Verdict("refused")
    direct = policy.upstream is None or any(overlaps(host, spec) for spec in policy.no_proxy)
    return Verdict("allowed", None if direct else policy.upstream)


@dataclass(frozen=True)
class PathRefusal:
    outcome: Outcome  # "refused" or "denied"
    path: str  # as the request had it, without the query
    ambiguous: bool = False


MAX_DETAIL = 200  # characters of a path or an error in an event


def decide_path(policy: Policy, host: str, target: str) -> PathRefusal | None:
    """The path rules' verdict for a request whose host was let through (None: allowed).

    A denylist path refuses what lies below it, matched without regard to case (a server may
    not care either). A host that the allowlists open only on some paths (outside allow-all,
    or an internal host in it) is open on those, matched case-sensitively. Each errs on the
    side of refusing; so does a path that servers could read differently.
    """
    host = normalize_host(host)
    denied = path_rules(policy.denylist, host)
    allowed = path_rules(policy.allowlist, host)
    restricted = (
        bool(allowed)
        and not host_allowed(policy.allowlist, host)
        and not (policy.allow_all and not is_internal(host, policy.no_proxy))
    )
    if not denied and not restricted:
        return None
    shown = target.split("?", 1)[0][:MAX_DETAIL]
    path = canonical_path(target)
    if path is None:
        return PathRefusal("denied" if denied else "refused", shown, ambiguous=True)
    if any(under(path, rule, fold_case=True) for rule in denied):
        return PathRefusal("denied", shown)
    if restricted and not any(under(path, rule, fold_case=False) for rule in allowed):
        return PathRefusal("refused", shown)
    return None


def passed_through(policy: Policy, host: str) -> bool:
    """Whether a tunnel to `host` keeps its TLS (the client talks to the server itself).
    Never for a host with path rules, which need to see the requests."""
    host = normalize_host(host)
    return host_allowed(policy.passthrough, host) and not path_rules(
        (*policy.allowlist, *policy.denylist), host
    )


def client_allowed(policy: Policy, address: str) -> bool:
    if policy.clients is None:
        return True
    try:
        return ipaddress.ip_address(address.split("%", 1)[0]) in ipaddress.ip_network(
            policy.clients, strict=False
        )
    except ValueError:
        return False


# --- events -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Event:
    host: str
    port: int
    outcome: Outcome
    # For "misdirected": the credential; for "refused" and "denied" by a path rule: the path;
    # for "unresolved" and "unverified": the error.
    detail: str = ""

    def line(self) -> str:
        return EVENT_PREFIX + json.dumps(asdict(self))


def parse_event(line: str) -> Event | None:
    """The event in a line of the proxy's log, if it has one."""
    _, found, payload = line.partition(EVENT_PREFIX)
    if not found:
        return None
    try:
        data = json.loads(payload)
        event = Event(
            str(data["host"]), int(data["port"]), data["outcome"], str(data.get("detail", ""))
        )
    except (ValueError, KeyError, TypeError):
        return None
    return event if event.outcome in OUTCOMES and event.host else None
