from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import cast

import certifi
import pytest
from mitmproxy import connection, http, options, tls
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.test import taddons, tflow, tutils

from agent_sandbox.egress import Credential, Event, Policy, Upstream, parse_event
from agent_sandbox.egress.addon import DIRECT, INJECTED, Direct, Gate
from agent_sandbox.egress.inject import Scrubber

CORP = Upstream("http", "corp", 3128, "u", "p w")
AUTH = "Basic dTpwIHc="


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """The gate's lookups: only names under .invalid fail."""

    async def resolve_error(host: str, _port: int) -> str | None:
        return "Name or service not known" if host.endswith(".invalid") else None

    monkeypatch.setattr("agent_sandbox.egress.addon._resolve_error", resolve_error)


def make_gate(tmp_path: Path, policy: Policy | None) -> Gate:
    gate = Gate(tmp_path)
    if policy is not None:
        (tmp_path / "base.json").write_text(policy.to_json())
        assert gate.tiers.refresh()
    return gate


def connect_flow(host: str, port: int = 443) -> http.HTTPFlow:
    request = tutils.treq(
        method=b"CONNECT", scheme=b"", host=host, port=port,
        authority=f"{host}:{port}".encode(), path=b"",
    )  # fmt: skip
    flow = tflow.tflow(req=request)
    flow.server_conn = connection.Server(address=None)  # what mitmproxy hands the hook
    return flow


def plain_flow(host: str, **headers: str) -> http.HTTPFlow:
    flow = tflow.tflow(req=tutils.treq(host=host, port=80, scheme=b"http"))
    flow.request.headers.clear()
    flow.request.headers.update(headers)
    return flow


def events(capsys: pytest.CaptureFixture[str]) -> list[str]:
    return [line for line in capsys.readouterr().out.splitlines() if line]


def test_connect_is_refused_with_a_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gate = make_gate(tmp_path, Policy(allowlist=("a.com",), denylist=("ads.a.com",)))
    for host, reason in [("b.com", "not in the allowlists"), ("ads.a.com", "deny")]:
        flow = connect_flow(host)
        asyncio.run(gate.http_connect(flow))
        assert flow.response is not None and flow.response.status_code == 403
        assert reason in (flow.response.text or "")
    assert events(capsys) == [
        Event("b.com", 443, "refused").line(),
        Event("ads.a.com", 443, "denied").line(),
    ]


def test_connect_is_routed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy = Policy(allowlist=("a.com", "git.corp"), no_proxy=("git.corp",), upstream=CORP)
    gate = make_gate(tmp_path, policy)
    upstream, direct = connect_flow("A.com"), connect_flow("git.corp")
    asyncio.run(gate.http_connect(upstream))
    asyncio.run(gate.http_connect(direct))
    assert upstream.response is None and upstream.server_conn.via == ("http", ("corp", 3128))
    assert direct.response is None and direct.server_conn.via == DIRECT
    assert events(capsys) == [
        Event("a.com", 443, "allowed").line(),
        Event("git.corp", 443, "allowed").line(),
    ]


def test_nothing_passes_before_the_first_policy(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, None)
    flow = connect_flow("a.com")
    asyncio.run(gate.http_connect(flow))
    assert flow.response is not None and flow.response.status_code == 403
    client = tflow.tclient_conn()
    gate.client_connected(client)
    assert client.error


def test_connect_on_a_used_connection_is_refused(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, Policy(allowlist=("a.com",)))
    flow = connect_flow("a.com")
    flow.server_conn = tflow.tserver_conn()  # has been used for an earlier request
    asyncio.run(gate.http_connect(flow))
    assert flow.response is not None and flow.response.status_code == 400


def test_plain_http_gets_the_upstream_credentials(tmp_path: Path) -> None:
    policy = Policy(allowlist=("a.com", "git.corp"), no_proxy=("git.corp",), upstream=CORP)
    gate = make_gate(tmp_path, policy)
    flow = plain_flow("a.com", **{"Proxy-Authorization": "Basic from-the-sandbox"})
    flow.server_conn = tflow.tserver_conn()  # a keep-alive connection used before
    used = flow.server_conn
    gate.requestheaders(flow)
    assert flow.request.headers["Proxy-Authorization"] == AUTH
    assert flow.server_conn is not used and flow.server_conn.via == ("http", ("corp", 3128))
    flow = plain_flow("git.corp", **{"Proxy-Authorization": "Basic from-the-sandbox"})
    gate.requestheaders(flow)
    assert "Proxy-Authorization" not in flow.request.headers
    assert flow.server_conn.via == DIRECT
    refused = plain_flow("b.com")
    gate.requestheaders(refused)
    assert refused.response is not None and refused.response.status_code == 403


def test_requests_inside_tunnels_are_left_alone(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, Policy())
    flow = tflow.tflow(req=tutils.treq(host="b.com", port=443, scheme=b"https"))
    gate.requestheaders(flow)
    assert flow.response is None


def test_connect_upstream_credentials_only_for_the_host_proxy(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, Policy(upstream=CORP))
    for address, expected in [(("corp", 3128), AUTH), (DIRECT[1], None)]:
        flow = connect_flow("a.com")
        flow.server_conn = connection.Server(address=address)
        gate.http_connect_upstream(flow)
        assert flow.request.headers.get("Proxy-Authorization") == expected


def test_only_the_sandbox_network_may_connect(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, Policy(clients="172.18.0.0/16"))
    inside = tflow.tclient_conn()
    inside.peername = ("172.18.0.3", 40000)
    gate.client_connected(inside)
    assert inside.error is None
    outside = tflow.tclient_conn()
    outside.peername = ("172.17.0.3", 40000)
    gate.client_connected(outside)
    assert outside.error


def test_the_policy_follows_the_tier_files(tmp_path: Path) -> None:
    async def run() -> Gate:
        gate = make_gate(tmp_path, Policy())
        gate.running()
        (tmp_path / "base.json").write_text(Policy(allowlist=("a.com",)).to_json())
        (tmp_path / "reload").write_text("7\n")
        for _ in range(40):
            await asyncio.sleep(0.05)
            if gate.tiers.nonce == "7":
                break
        gate.done()
        return gate

    gate = asyncio.run(run())
    assert gate.tiers.policy == Policy(allowlist=("a.com",))
    assert (tmp_path / "state").read_text() == "base 7\n"


def tunnel_context(host: str) -> Context:
    context = Context(tflow.tclient_conn(), options.Options())
    context.server = connection.Server(address=(host, 443))
    return context


def test_pass_through_hosts_are_not_decrypted(tmp_path: Path) -> None:
    gate = make_gate(
        tmp_path, Policy(allowlist=(".example.com",), passthrough=("mtls.example.com",))
    )
    for host, ignored in [("mtls.example.com", True), ("www.example.com", False)]:
        data = tls.ClientHelloData(tunnel_context(host), cast(tls.ClientHello, None))
        gate.tls_clienthello(data)
        assert data.ignore_connection is ignored


def test_clients_refusing_our_certificate_are_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gate = make_gate(tmp_path, Policy())
    for error in ("The client does not trust the proxy's certificate for a.com:443 (unknown ca)",
                  "connection closed early"):  # fmt: skip
        context = tunnel_context("a.com")
        context.client.error = error
        gate.tls_failed_client(tls.TlsData(context.client, context))
    assert events(capsys) == [Event("a.com", 443, "untrusted").line()]


def test_servers_failing_verification_are_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gate = make_gate(tmp_path, Policy())
    for error in ("Certificate verify failed: self-signed certificate in certificate chain",
                  "The remote server does not speak TLS."):  # fmt: skip
        context = tunnel_context("Pypi.corp")
        context.server.error = error
        gate.tls_failed_server(tls.TlsData(context.server, context))
    assert events(capsys) == [
        Event("pypi.corp", 443, "unverified", "self-signed certificate in certificate chain").line()
    ]


def test_tunnels_to_names_that_do_not_resolve_fail_with_the_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = Policy(
        allowlist=(".invalid", "192.0.2.10"), no_proxy=(".direct.invalid",), upstream=CORP
    )
    gate = make_gate(tmp_path, policy)

    def connect_helper(client: connection.Client) -> str | None:
        helper = connection.Server(address=DIRECT[1])
        gate.server_connect(ServerConnectionHookData(helper, client))
        return helper.error

    unknown = connect_flow("no-such-host.direct.invalid")
    asyncio.run(gate.http_connect(unknown))
    assert unknown.response is None  # accepted: the reason comes in the tunnel
    assert "cannot resolve no-such-host.direct.invalid" in str(connect_helper(unknown.client_conn))
    assert connect_helper(tflow.tclient_conn()) is None
    gate.client_disconnected(unknown.client_conn)
    assert connect_helper(unknown.client_conn) is None
    unresolved = Event(
        "no-such-host.direct.invalid", 443, "unresolved", "Name or service not known"
    )
    assert events(capsys)[-1] == unresolved.line()
    # Nothing to resolve; or resolved by the host's proxy.
    for host in ("192.0.2.10", "no-such-host.invalid"):
        flow = connect_flow(host)
        asyncio.run(gate.http_connect(flow))
        assert flow.response is None
    assert [parse_event(line) for line in events(capsys)] == [
        Event("192.0.2.10", 443, "allowed"),
        Event("no-such-host.invalid", 443, "allowed"),
    ]


def test_servers_are_verified_with_the_trusted_cas(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, None)
    with taddons.context(gate) as context:
        context.options.update(confdir=str(tmp_path))
        (tmp_path / "base.json").write_text(Policy(trusted_cas="CORP PEM\n").to_json())
        gate._refresh()
        first = context.options.ssl_verify_upstream_trusted_ca
        assert first is not None
        assert Path(first).read_text() == Path(certifi.where()).read_text() + "\nCORP PEM\n"
        (tmp_path / "base.json").write_text(Policy(trusted_cas="OTHER\n").to_json())
        (tmp_path / "reload").write_text("2\n")
        gate._refresh()
        assert context.options.ssl_verify_upstream_trusted_ca not in (None, first)
        (tmp_path / "base.json").write_text(Policy().to_json())
        (tmp_path / "reload").write_text("3\n")
        gate._refresh()
        assert context.options.ssl_verify_upstream_trusted_ca is None


# --- the direct helper ------------------------------------------------------------------


def server_connect(host: str, port: int) -> connection.Server:
    server = connection.Server(address=(host, port))
    asyncio.run(Direct().server_connect(ServerConnectionHookData(server, tflow.tclient_conn())))
    return server


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "127.8.9.1", "0.0.0.0"])
def test_direct_refuses_its_own_container(host: str) -> None:
    assert "resolves to this container" in str(server_connect(host, 8889).error)


def test_direct_reports_names_that_do_not_resolve(capsys: pytest.CaptureFixture[str]) -> None:
    server = server_connect("no-such-host.invalid", 80)
    assert "cannot resolve no-such-host.invalid" in str(server.error)
    event = parse_event(events(capsys)[0])
    assert event is not None and event.outcome == "unresolved"


def test_direct_connects_to_the_checked_address() -> None:
    server = server_connect("192.0.2.10", 443)
    assert server.error is None and server.address == ("192.0.2.10", 443)


def test_direct_serves_only_loopback_clients() -> None:
    client = tflow.tclient_conn()
    Direct().client_connected(client)
    assert client.error is None
    outside = tflow.tclient_conn()
    outside.peername = ("172.18.0.3", 40000)
    Direct().client_connected(outside)
    assert outside.error


def test_bodies_are_streamed_not_buffered(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, Policy(allowlist=("a.com",)))
    for addon in (gate, Direct()):
        for flow in (tflow.tflow(resp=True), plain_flow("a.com")):
            flow.response = flow.response or tutils.tresp()
            addon.requestheaders(flow)
            addon.responseheaders(flow)
            assert flow.request.stream is True and flow.response.stream is True


# --- credentials ------------------------------------------------------------------------

PH, REAL = "ghp_PLACEHOLDERplaceholder0", "ghp_realTOKENrealtoken12345"
GITHUB = Credential("github", ("api.github.com", ".githubusercontent.com"), ("Authorization",),
                    PH, REAL)  # fmt: skip
CRED_POLICY = Policy(allowlist=(".github.com", "evil.com"), credentials=(GITHUB,))


def https_flow(host: str, **headers: str) -> http.HTTPFlow:
    flow = tflow.tflow(req=tutils.treq(host=host, port=443, scheme=b"https", path=b"/user"))
    flow.request.headers.clear()
    flow.request.headers.update(headers)
    return flow


def test_placeholders_become_real_values_for_their_hosts(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, CRED_POLICY)
    flow = https_flow("api.github.com", Authorization=f"Bearer {PH}", Accept="*/*")
    gate.requestheaders(flow)
    assert flow.response is None
    assert flow.request.headers["Authorization"] == f"Bearer {REAL}"
    assert flow.request.headers["Accept-Encoding"] == "identity"
    assert flow.metadata[INJECTED] == ((REAL, PH),)
    # In another header the placeholder stays what it is (and does no harm).
    flow = https_flow("raw.githubusercontent.com", **{"X-Token": PH})
    gate.requestheaders(flow)
    assert flow.response is None and flow.request.headers["X-Token"] == PH
    assert INJECTED not in flow.metadata


@pytest.mark.parametrize(
    ("flow", "where"),
    [(lambda: https_flow("evil.com", Authorization=f"Bearer {PH}"), "evil.com"),
     (lambda: https_flow("evil.com", Cookie=f"t={PH}"), "evil.com"),
     (lambda: tflow.tflow(req=tutils.treq(host="evil.com", port=443, scheme=b"https",
                                          path=f"/?q={PH}".encode())), "evil.com"),
     (lambda: plain_flow("api.github.com", Authorization=f"Bearer {PH}"), "api.github.com")],
)  # fmt: skip
def test_placeholders_elsewhere_are_refused(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    flow: Callable[[], http.HTTPFlow],
    where: str,
) -> None:
    gate = make_gate(tmp_path, Policy(allowlist=("api.github.com", "evil.com"),
                                      credentials=(GITHUB,)))  # fmt: skip
    refused = flow()
    gate.requestheaders(refused)
    assert refused.response is not None and refused.response.status_code == 403
    assert "'github'" in (refused.response.text or "")
    assert REAL not in str(refused.request.headers) and REAL not in refused.request.url
    port = refused.request.port
    assert Event(where, port, "misdirected", "github").line() in events(capsys)


def test_echoed_real_values_are_scrubbed(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, CRED_POLICY)
    flow = https_flow("api.github.com", Authorization=f"Bearer {PH}")
    gate.requestheaders(flow)
    flow.response = tutils.tresp(headers=http.Headers(**{"X-Echo": f"Bearer {REAL}"}))
    gate.responseheaders(flow)
    assert flow.response.headers["X-Echo"] == f"Bearer {PH}"
    assert isinstance(flow.response.stream, Scrubber)
    other = https_flow("api.github.com")
    other.response = tutils.tresp()
    gate.responseheaders(other)
    assert other.response is not None and other.response.stream is True


def path_flow(host: str, path: str, scheme: bytes = b"https") -> http.HTTPFlow:
    port = 443 if scheme == b"https" else 80
    return tflow.tflow(req=tutils.treq(host=host, port=port, scheme=scheme, path=path.encode()))


@pytest.mark.parametrize(
    ("flow", "event", "reason"),
    [(lambda: path_flow("github.com", "/other/x?q=1"),
      Event("github.com", 443, "refused", "/other/x"), "only open on some paths, not on /other/x"),
     (lambda: path_flow("github.com", "/myorg/Secret/y"),
      Event("github.com", 443, "denied", "/myorg/Secret/y"), "Secret/y is in .agent-sandbox/deny"),
     (lambda: path_flow("github.com", "/myorg/../other"),
      Event("github.com", 443, "denied", "/myorg/../other"), "is ambiguous"),
     (lambda: path_flow("github.com", "/other", b"http"),
      Event("github.com", 80, "refused", "/other"), "only open on some paths")],
)  # fmt: skip
def test_requests_outside_the_path_rules_are_refused(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    flow: Callable[[], http.HTTPFlow],
    event: Event,
    reason: str,
) -> None:
    gate = make_gate(tmp_path, Policy(allowlist=("github.com/myorg",),
                                      denylist=("github.com/myorg/secret",),
                                      credentials=(GITHUB,)))  # fmt: skip
    refused = flow()
    refused.request.headers["Authorization"] = f"Bearer {PH}"
    gate.requestheaders(refused)
    assert refused.response is not None and refused.response.status_code == 403
    assert reason in (refused.response.text or "")
    assert event.line() in events(capsys)
    assert refused.request.headers["Authorization"] == f"Bearer {PH}"  # nothing injected
    allowed = path_flow("github.com", "/myorg/repo")
    gate.requestheaders(allowed)
    assert allowed.response is None and events(capsys) == []
