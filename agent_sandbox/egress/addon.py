"""mitmproxy addons of the proxy container (runs there only; needs mitmproxy).

`Gate` serves the sandbox: it decides every CONNECT and plain HTTP request with the active
tier's policy and picks the route, either the host's proxy or the `Direct` helper. That
helper is a second mitmproxy on the container's loopback, because mitmproxy cannot send one
tunnel directly and the next through an upstream proxy from the same listener.

Nothing is decrypted yet: every tunnel is passed through as it is.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from pathlib import Path

from mitmproxy import connection, http
from mitmproxy.net.server_spec import ServerSpec
from mitmproxy.proxy import server_hooks

from .policy import Event, Upstream, client_allowed, decide, normalize_host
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


def _via(upstream: Upstream | None) -> ServerSpec:
    if upstream is None:
        return DIRECT
    return ("https" if upstream.scheme == "https" else "http", (upstream.host, upstream.port))


class Gate:
    def __init__(self, directory: Path = Path(PROXY_DIR)) -> None:
        self.tiers = Tiers(directory)
        self._task: asyncio.Task[None] | None = None

    # --- tiers ---

    def running(self) -> None:
        self.tiers.start()
        self.tiers.refresh()
        self._task = asyncio.get_running_loop().create_task(self._poll())

    async def _poll(self) -> None:
        while True:
            await asyncio.sleep(POLL_SECONDS)
            self.tiers.refresh()

    def done(self) -> None:
        if self._task is not None:
            self._task.cancel()

    # --- requests ---

    def client_connected(self, client: connection.Client) -> None:
        policy = self.tiers.policy
        if policy is None or not client_allowed(policy, client.peername[0]):
            client.error = "not a client of this proxy"

    def http_connect(self, flow: http.HTTPFlow) -> None:
        if flow.server_conn.timestamp_start is not None:
            # mitmproxy opens the tunnel on this connection object, whose route can no longer
            # change once it was used.
            self._refuse(flow, 400, "CONNECT after another request on the same connection")
            return
        self._route(flow, connect=True)

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        if flow.request.scheme != "http":
            return  # inside a tunnel: decided at its CONNECT
        flow.request.headers.pop("Proxy-Authorization", None)
        upstream = self._route(flow, connect=False)
        if upstream is not None and (auth := upstream.authorization()):
            flow.request.headers["Proxy-Authorization"] = auth

    def http_connect_upstream(self, flow: http.HTTPFlow) -> None:
        """The CONNECT we send to the host's proxy (not to the direct helper)."""
        policy = self.tiers.policy
        upstream = policy.upstream if policy else None
        if upstream is None or flow.server_conn.address != (upstream.host, upstream.port):
            return
        if auth := upstream.authorization():
            flow.request.headers["Proxy-Authorization"] = auth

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
            data.server.error = f"cannot resolve {host}: {exc}"
            return
        addresses = [str(info[4][0]) for info in infos]
        if not addresses or any(_is_local(address) for address in addresses):
            data.server.error = f"{host} resolves to this container"
            return
        # Connect to the address that was checked, not to a second lookup's answer.
        data.server.address = (addresses[0], port)


def _is_local(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_unspecified
