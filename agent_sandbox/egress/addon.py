"""mitmproxy addons of the proxy container (runs there only; needs mitmproxy).

`Gate` serves the sandbox: it decides every CONNECT and plain HTTP request with the active
tier's policy and picks the route, either the host's proxy or the `Direct` helper. That
helper is a second mitmproxy on the container's loopback, because mitmproxy cannot send one
tunnel directly and the next through an upstream proxy from the same listener.

The gate decrypts every tunnel (the workspace trusts its CA), except for the hosts of the
policy's pass-through list. It verifies servers with the public roots and the policy's
trusted CAs.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
from collections.abc import Iterable
from pathlib import Path

import certifi
from mitmproxy import connection, ctx, http, tls
from mitmproxy.net.server_spec import ServerSpec
from mitmproxy.proxy import server_hooks

from .inject import Scrubber, carried, swap
from .policy import (
    MAX_DETAIL,
    Event,
    Upstream,
    client_allowed,
    decide,
    decide_path,
    host_allowed,
    normalize_host,
    passed_through,
)
from .tiers import DIRECT_PORT, PROXY_DIR, Tiers

POLL_SECONDS = 0.5
DIRECT: ServerSpec = ("http", ("127.0.0.1", DIRECT_PORT))

REASONS = {
    "refused": "is not in the allowlists of this tier; the user can open it with "
    "`agent-sandbox net` on the host",
    "denied": "is in .agent-sandbox/deny",
    "internal": "is on the internal network, which stays closed with --allow-all",
    "port": "is on a port the proxy does not tunnel to (see [proxy] connect_ports)",
}


INJECTED = "agent-sandbox.injected"  # flow metadata: the (real, placeholder) pairs it got


def _replace_all(value: str, pairs: Iterable[tuple[str, str]]) -> str:
    for old, new in pairs:
        value = swap(value, old, new)
    return value


def stream_request(flow: http.HTTPFlow) -> None:
    """Pass the body on chunk by chunk as it arrives: mitmproxy would otherwise hold it until
    it is complete, which stalls streamed responses (server-sent events of model APIs, long
    polls, downloads). The policy only looks at the request line and headers."""
    flow.request.stream = True


def stream_response(flow: http.HTTPFlow) -> None:
    assert flow.response
    flow.response.stream = True


def _via(upstream: Upstream | None) -> ServerSpec:
    if upstream is None:
        return DIRECT
    return ("https" if upstream.scheme == "https" else "http", (upstream.host, upstream.port))


class Gate:
    def __init__(self, directory: Path = Path(PROXY_DIR)) -> None:
        self.tiers = Tiers(directory)
        self._task: asyncio.Task[None] | None = None
        self._trusted = ""
        # Client connection id -> why its tunnel cannot be opened (see `_resolve`).
        self._unreachable: dict[str, str] = {}

    # --- tiers ---

    def running(self) -> None:
        self.tiers.start()
        self._refresh()
        self._task = asyncio.get_running_loop().create_task(self._poll())

    async def _poll(self) -> None:
        while True:
            await asyncio.sleep(POLL_SECONDS)
            self._refresh()

    def _refresh(self) -> None:
        if self.tiers.refresh():
            self._trust(self.tiers.policy.trusted_cas if self.tiers.policy else "")

    def _trust(self, pem: str) -> None:
        """Verify servers with the public roots plus `pem` (mitmproxy reads one file)."""
        if pem == self._trusted:
            return
        self._trusted = pem
        path: str | None = None
        if pem:
            digest = hashlib.sha256(pem.encode()).hexdigest()[:16]
            # A new name per content: mitmproxy caches TLS contexts by file name.
            bundle = Path(ctx.options.confdir).expanduser() / f"trusted-{digest}.pem"
            bundle.write_text(Path(certifi.where()).read_text() + "\n" + pem)
            path = str(bundle)
        ctx.options.update(ssl_verify_upstream_trusted_ca=path)

    def done(self) -> None:
        if self._task is not None:
            self._task.cancel()

    # --- requests ---

    def client_connected(self, client: connection.Client) -> None:
        policy = self.tiers.policy
        if policy is None or not client_allowed(policy, client.peername[0]):
            client.error = "not a client of this proxy"

    async def http_connect(self, flow: http.HTTPFlow) -> None:
        if flow.server_conn.timestamp_start is not None:
            # mitmproxy opens the tunnel on this connection object, whose route can no longer
            # change once it was used.
            self._refuse(flow, 400, "CONNECT after another request on the same connection")
            return
        self._route(flow, connect=True)
        if flow.response is None and flow.server_conn.via == DIRECT:
            await self._resolve(flow)

    async def _resolve(self, flow: http.HTTPFlow) -> None:
        """Check that the name of a tunnel to the direct helper resolves. The helper accepts
        every tunnel before it connects, so all it could do about such a name is close the
        tunnel, which the client would only see as `connection closed`. The tunnel is
        accepted all the same, and its server connection fails with the reason: the client
        gets that in a 502 in the tunnel, which tools show more readily than a refused
        CONNECT."""
        host, port = flow.request.host, flow.request.port
        if _is_ip(host):
            return
        if (reason := await _resolve_error(host, port)) is not None:
            print(Event(normalize_host(host), port, "unresolved", reason).line(), flush=True)
            self._unreachable[flow.client_conn.id] = (
                f"agent-sandbox: the proxy cannot resolve {host} ({reason})"
            )

    def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        if reason := self._unreachable.get(data.client.id):
            data.server.error = reason

    def client_disconnected(self, client: connection.Client) -> None:
        self._unreachable.pop(client.id, None)

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        stream_request(flow)
        if flow.request.scheme == "http":  # a tunnel's host was decided at the CONNECT
            flow.request.headers.pop("Proxy-Authorization", None)
            upstream = self._route(flow, connect=False)
            if flow.response is not None:
                return
            if upstream is not None and (auth := upstream.authorization()):
                flow.request.headers["Proxy-Authorization"] = auth
        self._check_path(flow)
        if flow.response is None:
            self._inject(flow)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        assert flow.response
        pairs: tuple[tuple[str, str], ...] = flow.metadata.get(INJECTED, ())
        if not pairs:
            stream_response(flow)
            return
        # The server may echo what it got: the sandbox must not see the real values.
        headers = flow.response.headers
        for name in dict.fromkeys(headers.keys()):
            values = headers.get_all(name)
            scrubbed = [_replace_all(value, pairs) for value in values]
            if scrubbed != values:
                headers.set_all(name, scrubbed)
        flow.response.stream = Scrubber(pairs)

    def _check_path(self, flow: http.HTTPFlow) -> None:
        """Every request (in a tunnel, or plain HTTP) against the path rules of its host."""
        policy, request = self.tiers.policy, flow.request
        if policy is None:
            self._refuse(flow, 403, "the proxy has no policy yet")
            return
        refusal = decide_path(policy, request.host, request.path)
        if refusal is None:
            return
        host = normalize_host(request.host)
        print(Event(host, request.port, refusal.outcome, refusal.path).line(), flush=True)
        if refusal.ambiguous:
            reason = (
                f"the path {refusal.path!r} is ambiguous (empty or dot segments, encoded "
                f"slashes, backslashes or `;`), which {host} with its path rules does not take"
            )
        elif refusal.outcome == "denied":
            reason = f"{host}{refusal.path} is in .agent-sandbox/deny"
        else:
            reason = (
                f"{host} is only open on some paths, not on {refusal.path} (see the allowlists "
                "in .agent-sandbox/); the user can change that on the host"
            )
        self._refuse(flow, 403, reason)

    def _inject(self, flow: http.HTTPFlow) -> None:
        """Swap placeholders for real values, in the credential's headers of HTTPS requests to
        its hosts; refuse a request that carries a placeholder anywhere else."""
        policy = self.tiers.policy
        if policy is None or not policy.credentials:
            return
        request = flow.request
        texts = [request.url, *(value for _, value in request.headers.items(multi=True))]
        found = carried(policy.credentials, texts)
        host = normalize_host(request.host)
        for credential in found:
            if request.scheme != "https" or not host_allowed(credential.hosts, host):
                print(Event(host, request.port, "misdirected", credential.name).line(), flush=True)
                self._refuse(
                    flow, 403, f"the placeholder of the credential {credential.name!r} may "
                    "only be sent to its own hosts, over HTTPS; this request was not sent",
                )  # fmt: skip
                return
        injected: list[tuple[str, str]] = []
        for credential in found:
            for name in credential.headers:
                values = request.headers.get_all(name)
                swapped = [swap(v, credential.placeholder, credential.value) for v in values]
                if swapped != values:
                    request.headers.set_all(name, swapped)
                    injected.append((credential.value, credential.placeholder))
        if injected:
            flow.metadata[INJECTED] = tuple(dict.fromkeys(injected))
            # Compressed responses could not be scrubbed of echoed real values.
            request.headers["Accept-Encoding"] = "identity"

    def http_connect_upstream(self, flow: http.HTTPFlow) -> None:
        """The CONNECT we send to the host's proxy (not to the direct helper)."""
        policy = self.tiers.policy
        upstream = policy.upstream if policy else None
        if upstream is None or flow.server_conn.address != (upstream.host, upstream.port):
            return
        if auth := upstream.authorization():
            flow.request.headers["Proxy-Authorization"] = auth

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Decrypt, unless the tunnel's host is on the pass-through list."""
        policy, address = self.tiers.policy, data.context.server.address
        if policy is not None and address is not None and passed_through(policy, address[0]):
            data.ignore_connection = True

    def tls_failed_server(self, data: tls.TlsData) -> None:
        """Report servers whose certificate we cannot verify (a private CA belongs in
        `[tls] ca_files`). mitmproxy answers the request with a 502 that names the error."""
        error, address = data.conn.error or "", data.context.server.address
        _, found, reason = error.partition("Certificate verify failed: ")
        if found and address is not None:
            host, port = normalize_host(address[0]), address[1]
            print(Event(host, port, "unverified", reason[:MAX_DETAIL]).line(), flush=True)

    def tls_failed_client(self, data: tls.TlsData) -> None:
        """Report clients that refuse our certificate: they need the workspace's CA bundle
        (or the host goes on the pass-through list)."""
        address = data.context.server.address
        if address is not None and "trust" in (data.conn.error or ""):
            print(Event(normalize_host(address[0]), address[1], "untrusted").line(), flush=True)

    def _route(self, flow: http.HTTPFlow, *, connect: bool) -> Upstream | None:
        """Decide; refuse the flow, or send it on its route. Returns the upstream used."""
        host, port = flow.request.host, flow.request.port
        policy = self.tiers.policy
        verdict = decide(policy, host, port, connect=connect) if policy else None
        outcome = verdict.outcome if verdict else "refused"
        print(Event(normalize_host(host), port, outcome).line(), flush=True)
        if verdict is None or verdict.outcome != "allowed":
            self._refuse(flow, 403, f"{host}:{port} {REASONS[outcome]}")
            return None
        via = _via(verdict.upstream)
        if flow.server_conn.via != via:
            if flow.server_conn.timestamp_start is not None:
                # A used connection cannot be rerouted: give this request a fresh one (only
                # plain HTTP gets here, see http_connect).
                flow.server_conn = connection.Server(address=flow.server_conn.address)
            flow.server_conn.via = via
        return verdict.upstream

    @staticmethod
    def _refuse(flow: http.HTTPFlow, status: int, reason: str) -> None:
        flow.response = http.Response.make(
            status, f"agent-sandbox: {reason}\n", {"Content-Type": "text/plain"}
        )


class Direct:
    """The direct egress helper. It only takes connections the gate already allowed, but it
    must not let a name that resolves to loopback (`localtest.me`) reach the container's own
    listeners: this one enforces nothing, so tunnelling into it would bypass the gate."""

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        """Plain HTTP, which the gate forwards to it as to a proxy, streams here too."""
        stream_request(flow)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        stream_response(flow)

    def client_connected(self, client: connection.Client) -> None:
        if not ipaddress.ip_address(client.peername[0].split("%", 1)[0]).is_loopback:
            client.error = "the direct helper only serves the gate"

    async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        assert data.server.address
        host, port = data.server.address[:2]
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            # Only plain HTTP gets here with such a name (the gate checks tunnels).
            reason = _reason(exc)
            print(Event(normalize_host(host), port, "unresolved", reason).line(), flush=True)
            data.server.error = f"agent-sandbox: the proxy cannot resolve {host} ({reason})"
            return
        addresses = [str(info[4][0]) for info in infos]
        if not addresses or any(_is_local(address) for address in addresses):
            data.server.error = f"{host} resolves to this container"
            return
        # Connect to the address that was checked, not to a second lookup's answer.
        data.server.address = (addresses[0], port)


def _reason(exc: OSError) -> str:
    return (exc.strerror or str(exc))[:MAX_DETAIL]


async def _resolve_error(host: str, port: int) -> str | None:
    try:
        await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return _reason(exc)
    return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    return True


def _is_local(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_unspecified
