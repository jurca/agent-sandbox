"""Tinyproxy configuration: allowlists, mapping of the host proxy environment, log parsing.

Everything here is pure (no I/O) so it can be unit tested.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from .util import SandboxError

PROXY_PORT = 8888
PROXY_ALIAS = "proxy"
# Inside the proxy container: files pushed by the CLI with `cp`, plus the supervisor's own.
PROXY_DIR = "/var/lib/asb"
PROXY_UID = 65534  # nobody in Alpine
CONFIG_END = "# end of agent-sandbox configuration"

# Tinyproxy only matches IP-literal targets against these; names are never resolved.
PRIVATE_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "0.0.0.0/8",
)

# An upstream nothing listens on: requests routed to it fail.
NULL_ROUTE = "http 0.0.0.0:0"

# Directives the toolkit generates itself; the user's static file may not set them.
MANAGED_DIRECTIVES = frozenset(
    {
        "port", "listen", "bind", "bindsame", "allow", "deny", "filter", "filtertype",
        "filterurls", "filterextended", "filtercasesensitive", "filterdefaultdeny", "upstream",
        "logfile", "syslog", "loglevel", "pidfile", "user", "group", "basicauth",
        "basicauthrealm", "reversepath", "reverseonly", "reversemagic", "reversebaseurl",
        "anonymous", "transparent",
    }
)  # fmt: skip

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")


def validate_static_config(text: str, where: str = "tinyproxy.conf") -> None:
    bad: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        directive = stripped.split(None, 1)[0].lower()
        if directive in MANAGED_DIRECTIVES:
            bad.append(f"  line {number}: {directive}")
    if bad:
        raise SandboxError(
            f"{where} sets directives that agent-sandbox generates itself:\n"
            + "\n".join(bad)
            + "\nRemove them; use allow.base / allow.extra / block for hosts."
        )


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


def host_allowed(entries: Iterable[str], host: str) -> bool:
    host = host.lower().rstrip(".")
    for entry in entries:
        if entry.startswith("."):
            if host == entry[1:] or host.endswith(entry):
                return True
        elif host == entry:
            return True
    return False


def blocked_by(blocklist: Iterable[str], entry: str) -> str | None:
    """The blocklist entry that covers all of `entry` (the same spec or a wider one), if any."""
    for block in blocklist:
        if overlaps(entry, block) and narrower(entry, block) == entry:
            return block
    return None


def check_blocklist(blocklist: Sequence[str], allowlists: Mapping[str, Sequence[str]]) -> None:
    """Allowlist entries may not name blocked hosts. A wider entry with a blocked part is fine:
    the blocked part stays closed (`.example.com` allowed, `ads.example.com` blocked)."""
    bad = [
        f"  {where}: {entry} (blocked by {block})"
        for where, entries in allowlists.items()
        for entry in entries
        if (block := blocked_by(blocklist, entry))
    ]
    if bad:
        raise SandboxError(
            "These allowlist entries name blocked hosts:\n"
            + "\n".join(bad)
            + "\nRemove them from the allowlist (or from the blocklist)."
        )


def filter_regex(entry: str) -> str:
    escaped = entry.lstrip(".").replace(".", r"\.")
    return rf"(^|\.){escaped}$" if entry.startswith(".") else rf"^{escaped}$"


def render_filter(entries: Sequence[str], title: str) -> str:
    lines = [f"# {title}; generated by agent-sandbox"]
    lines += [filter_regex(entry) for entry in entries]
    if not entries:
        lines.append("^$")  # matches nothing real, keeps the file non-empty
    return "\n".join(lines) + "\n"


# --- host proxy environment -------------------------------------------------------------


@dataclass(frozen=True)
class Upstream:
    scheme: str
    host: str
    port: int
    user: str | None = None
    password: str | None = None

    def render(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        creds = ""
        if self.user is not None:
            creds = f"{self.user}:{self.password or ''}@"
        return f"{self.scheme} {creds}{host}:{self.port}"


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
    if scheme == "https":
        raise SandboxError(
            "The host proxy URL uses https://, which tinyproxy cannot use as an upstream. "
            "Use an http:// (or socks5://) URL for the upstream proxy."
        )
    mapped = {"http": "http", "socks5": "socks5", "socks5h": "socks5", "socks4": "socks4"}
    if scheme not in mapped:
        raise SandboxError(f"Unsupported proxy scheme {scheme!r} in the host proxy URL.")
    try:
        port = parts.port
    except ValueError as exc:
        raise SandboxError("The host proxy URL has an invalid port.") from exc
    if not parts.hostname:
        raise SandboxError("The host proxy URL has no host name.")
    user = unquote(parts.username) if parts.username is not None else None
    password = unquote(parts.password) if parts.password is not None else None
    return Upstream(mapped[scheme], parts.hostname, port or 1080, user, password)


def parse_no_proxy(value: str) -> tuple[tuple[str, ...], bool, list[str]]:
    """Normalise NO_PROXY into tinyproxy site specs: `.suffix` (host + subdomains), IPs, CIDRs."""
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
            "HTTP_PROXY and HTTPS_PROXY differ; tinyproxy has a single upstream, using HTTPS_PROXY."
        )
    if chosen := https or http:
        result.upstream = parse_proxy_url(chosen)
    if no_proxy := pick("no_proxy", "NO_PROXY"):
        result.no_proxy, result.direct_all, warnings = parse_no_proxy(no_proxy)
        result.warnings.extend(warnings)
    return result


def expand_spec(spec: str) -> list[str]:
    """A `.suffix` spec means the domain itself as well; tinyproxy needs both spelled out."""
    return [spec, spec[1:]] if spec.startswith(".") else [spec]


def _network(spec: str) -> ipaddress.IPv4Network | None:
    try:
        return ipaddress.IPv4Network(spec, strict=False)
    except ValueError:
        return None


def overlaps(a: str, b: str) -> bool:
    net_a, net_b = _network(a), _network(b)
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
    net_a, net_b = _network(a), _network(b)
    if net_a is not None and net_b is not None:
        return a if net_a.prefixlen >= net_b.prefixlen else b
    if not a.startswith("."):
        return a
    if not b.startswith("."):
        return b
    return a if len(a) >= len(b) else b


def is_internal(host: str, no_proxy: Sequence[str] = ()) -> bool:
    """Hosts that allow-all mode keeps closed: private IP literals, localhost and NO_PROXY."""
    host = host.lower().rstrip(".")
    return any(overlaps(host, spec) for spec in (*PRIVATE_CIDRS, ".localhost", *no_proxy))


def upstream_lines(
    env: ProxyEnv,
    *,
    allow_all: bool = False,
    allowlist: Sequence[str] = (),
    blocklist: Sequence[str] = (),
) -> list[str]:
    """`Upstream` rules; tinyproxy applies the LAST matching one, so order matters.

    NO_PROXY hosts go direct. In allow-all mode the same hosts, and all private ranges,
    are null-routed instead (so the internal network stays closed), except for the parts the
    allowlists name explicitly, which get their normal route back afterwards. Blocked hosts
    are null-routed last, so nothing puts them back (the filter alone would let through a
    blocked part of an allowlisted domain, and allow-all has no filter).
    """
    via = env.upstream.render() if env.upstream and not env.direct_all else None
    lines: list[str] = [f"Upstream {via}"] if via else []
    for spec in env.no_proxy:
        lines.extend(f'Upstream none "{item}"' for item in expand_spec(spec))
    if allow_all:
        nulls = list(dict.fromkeys([*env.no_proxy, *PRIVATE_CIDRS, ".localhost"]))
        for spec in nulls:
            lines.extend(f'Upstream {NULL_ROUTE} "{item}"' for item in expand_spec(spec))
        for entry in allowlist:
            for null in nulls:
                if not overlaps(entry, null):
                    continue
                spec = narrower(entry, null)
                in_no_proxy = any(
                    overlaps(spec, n) and narrower(spec, n) == spec for n in env.no_proxy
                )
                target = "none" if via is None or in_no_proxy else via
                lines.extend(f'Upstream {target} "{item}"' for item in expand_spec(spec))
    for spec in blocklist:
        lines.extend(f'Upstream {NULL_ROUTE} "{item}"' for item in expand_spec(spec))
    return lines


def render_config(
    static: str,
    *,
    subnet: str | None,
    filter_path: str | None,
    upstream: Sequence[str],
) -> str:
    """A tier configuration. Without `LogFile`, tinyproxy logs to stderr (the container log)."""
    out = [static.rstrip("\n"), "", "# --- generated by agent-sandbox; do not edit ---"]
    out.append(f"Port {PROXY_PORT}")
    if subnet:
        out.append(f"Allow {subnet}")
    out.append("LogLevel Connect")
    if filter_path:
        out += [
            "FilterType ere",
            "FilterCaseSensitive No",
            "FilterDefaultDeny Yes",
            f'Filter "{filter_path}"',
        ]
    out += list(upstream)
    # `cp` writes in place; the supervisor only uses a file that ends with this line, so a
    # half-written configuration (possibly cut before its Filter lines) is never loaded.
    out.append(CONFIG_END)
    return "\n".join(out) + "\n"


# --- access log -------------------------------------------------------------------------

_REQUEST = re.compile(r"Request \(file descriptor \d+\): (?P<method>[A-Z]+) (?P<target>\S+) HTTP/")
_REFUSED = re.compile(r'refused on filtered domain "(?P<host>[^"]+)"')


@dataclass(frozen=True)
class LogEvent:
    kind: str  # "request" or "refused"
    host: str


def parse_log_line(line: str) -> LogEvent | None:
    if match := _REFUSED.search(line):
        return LogEvent("refused", match.group("host").lower())
    if match := _REQUEST.search(line):
        target = match.group("target")
        if match.group("method") == "CONNECT":
            host = target.rsplit(":", 1)[0] if ":" in target else target
        else:
            host = urlsplit(target).hostname or ""
        host = host.strip("[]").lower()
        if host:
            return LogEvent("request", host)
    return None


# --- container-side assets --------------------------------------------------------------

PROXY_BINARY = "asb-tinyproxy"

SUPERVISOR_SH = f"""\
#!/bin/sh
# Runs tinyproxy and switches it between the "base" and "net" tiers. The CLI pushes into $D:
# base.conf/net.conf and their filters, `deadline` (epoch seconds; the net tier is active until
# then) and `reload` (a nonce; a new value makes the configuration be read again). The
# supervisor reports "<tier> <nonce>" in $D/state once tinyproxy has been told to reload.
D={PROXY_DIR}
cur=""
seen=""

select_tier() {{
  [ "$(tail -n 1 "$D/$1.conf" 2>/dev/null)" = "{CONFIG_END}" ] || return 1
  cp "$D/$1.conf" "$D/active.conf.tmp" && mv "$D/active.conf.tmp" "$D/active.conf" && cur=$1
}}

report() {{
  printf '%s %s\\n' "$cur" "$seen" > "$D/state.tmp" && mv "$D/state.tmp" "$D/state"
}}

rm -f "$D/deadline" "$D/state"
until select_tier base; do sleep 1; done
seen=$(cat "$D/reload" 2>/dev/null)
{PROXY_BINARY} -d -c "$D/active.conf" &
pid=$!
trap 'kill $pid 2>/dev/null; wait $pid; exit 0' TERM INT
report

while kill -0 "$pid" 2>/dev/null; do
  want=base
  dl=$(cat "$D/deadline" 2>/dev/null)
  if [ "${{dl:-0}}" -gt "$(date +%s)" ] 2>/dev/null; then want=net; fi
  nonce=$(cat "$D/reload" 2>/dev/null)
  if [ "$want" != "$cur" ] || [ "$nonce" != "$seen" ]; then
    if select_tier "$want"; then
      seen=$nonce
      kill -USR1 "$pid"
      report
    fi
  fi
  sleep 1
done
wait "$pid"
"""


def proxy_dockerfile(base_image: str) -> str:
    # Ubuntu ships a host AppArmor profile for /usr/bin/tinyproxy. Under rootless engines the
    # container runs without a profile of its own, so that host profile attaches to our binary
    # by path. Moving our files to the paths it allows is not enough: it permits no signal
    # receive, so the supervisor could neither reload (USR1) nor stop (TERM/KILL) tinyproxy,
    # and tier switching and deadline expiry would break. It also adds nothing here: it allows
    # any inet egress (the real risk of a compromised proxy), and its file and exec limits only
    # guard a container holding public image files, already run as nobody with no capabilities.
    # So the binary is copied to a path no profile knows.
    return (
        f"FROM {base_image}\n"
        "RUN apk add --no-cache tinyproxy \\\n"
        f' && cp "$(command -v tinyproxy)" /usr/local/bin/{PROXY_BINARY} \\\n'
        ' && rm -f "$(command -v tinyproxy)" \\\n'
        f" && install -d -m 700 -o {PROXY_UID} -g {PROXY_UID} {PROXY_DIR}\n"
        "COPY supervisor.sh /usr/local/bin/supervisor.sh\n"
        f"USER {PROXY_UID}:{PROXY_UID}\n"
        'ENTRYPOINT ["/bin/sh", "/usr/local/bin/supervisor.sh"]\n'
    )
