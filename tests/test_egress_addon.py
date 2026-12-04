from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from mitmproxy import connection, http
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.test import tflow, tutils

from agent_sandbox.egress import Event, Policy, Upstream
from agent_sandbox.egress.addon import DIRECT, Direct, Gate

CORP = Upstream("http", "corp", 3128, "u", "p w")
AUTH = "Basic dTpwIHc="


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
        gate.http_connect(flow)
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
    gate.http_connect(upstream)
    gate.http_connect(direct)
    assert upstream.response is None and upstream.server_conn.via == ("http", ("corp", 3128))
    assert direct.response is None and direct.server_conn.via == DIRECT
    assert events(capsys) == [
        Event("a.com", 443, "allowed").line(),
        Event("git.corp", 443, "allowed").line(),
    ]


def test_nothing_passes_before_the_first_policy(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, None)
    flow = connect_flow("a.com")
    gate.http_connect(flow)
    assert flow.response is not None and flow.response.status_code == 403
    client = tflow.tclient_conn()
    gate.client_connected(client)
    assert client.error


def test_connect_on_a_used_connection_is_refused(tmp_path: Path) -> None:
    gate = make_gate(tmp_path, Policy(allowlist=("a.com",)))
    flow = connect_flow("a.com")
    flow.server_conn = tflow.tserver_conn()  # has been used for an earlier request
    gate.http_connect(flow)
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


# --- the direct helper ------------------------------------------------------------------


def server_connect(host: str, port: int) -> connection.Server:
    server = connection.Server(address=(host, port))
    asyncio.run(Direct().server_connect(ServerConnectionHookData(server, tflow.tclient_conn())))
    return server


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "127.8.9.1", "0.0.0.0"])
def test_direct_refuses_its_own_container(host: str) -> None:
    assert "resolves to this container" in str(server_connect(host, 8889).error)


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
