from __future__ import annotations

import time
from pathlib import Path

import pytest

from agent_sandbox.egress import (
    Credential,
    Event,
    Policy,
    Upstream,
    decide,
    host_allowed,
    is_internal,
    normalize_host,
    overlaps,
    parse_event,
)
from agent_sandbox.egress.policy import (
    PathRefusal,
    canonical_path,
    client_allowed,
    decide_path,
    host_listed,
    passed_through,
    under,
)
from agent_sandbox.egress.tiers import Tiers, wanted_tier

# --- host specs -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entries", "host", "allowed"),
    [
        (["example.com"], "example.com", True),
        (["example.com"], "EXAMPLE.com.", True),
        (["example.com"], "www.example.com", False),
        ([".example.com"], "example.com", True),
        ([".example.com"], "a.b.example.com", True),
        ([".example.com"], "badexample.com", False),
        ([".example.com"], "example.com.evil", False),
        ([], "example.com", False),
    ],
)
def test_host_allowed(entries: list[str], host: str, allowed: bool) -> None:
    assert host_allowed(entries, host) is allowed


@pytest.mark.parametrize(
    ("a", "b", "result"),
    [
        ("a.com", "a.com", True),
        ("a.com", "b.com", False),
        ("x.a.com", ".a.com", True),
        (".a.com", "a.com", True),
        (".a.com", ".x.a.com", True),
        (".a.com", ".ba.com", False),
        ("10.1.2.3", "10.0.0.0/8", True),
        ("11.1.2.3", "10.0.0.0/8", False),
        ("10.0.0.0/8", "10.1.0.0/16", True),
        ("10.1.2.3", ".a.com", False),
        ("localhost", ".localhost", True),
    ],
)
def test_overlaps(a: str, b: str, result: bool) -> None:
    assert overlaps(a, b) is result
    assert overlaps(b, a) is result


@pytest.mark.parametrize(
    ("host", "internal"),
    [("10.9.9.9", True), ("192.168.1.1", True), ("172.20.0.1", True), ("172.32.0.1", False),
     ("100.64.1.1", True), ("169.254.169.254", True), ("127.0.0.1", True), ("localhost", True),
     ("a.localhost", True), ("8.8.8.8", False), ("example.com", False), ("git.corp.example", True),
     ("corp.example", True), ("167772161", True), ("127.1", True), ("0x7f.0.0.1", True)],
)  # fmt: skip
def test_is_internal(host: str, internal: bool) -> None:
    assert is_internal(host, (".corp.example",)) is internal


@pytest.mark.parametrize(
    ("host", "normal"),
    [("Example.COM.", "example.com"), ("[2001:db8::1]", "2001:db8::1"), ("10.1.2.3", "10.1.2.3"),
     ("2130706433", "127.0.0.1"), ("0xa.1", "10.0.0.1"), ("cafe.be", "cafe.be"),
     ("1e100", "1e100")],
)  # fmt: skip
def test_normalize_host(host: str, normal: str) -> None:
    assert normalize_host(host) == normal


# --- decisions --------------------------------------------------------------------------

CORP = Upstream("http", "proxy.dev.example", 3128)
NO_PROXY = (".corp.example", "10.0.0.0/8")


def route(policy: Policy, host: str, port: int = 443) -> str:
    """ "upstream", "direct" or the outcome that refused the tunnel."""
    verdict = decide(policy, host, port, connect=True)
    if verdict.outcome != "allowed":
        return verdict.outcome
    return "direct" if verdict.upstream is None else "upstream"


def test_allowlist_without_host_proxy() -> None:
    policy = Policy(allowlist=("api.anthropic.com", ".github.com"))
    assert route(policy, "api.anthropic.com") == "direct"
    assert route(policy, "API.github.com.") == "direct"
    assert route(policy, "example.com") == "refused"
    assert route(policy, "10.1.2.3") == "refused"


def test_no_proxy_hosts_go_direct() -> None:
    policy = Policy(
        allowlist=("api.anthropic.com", "git.corp.example", "corp.example", "10.1.2.3"),
        no_proxy=NO_PROXY,
        upstream=CORP,
    )
    assert route(policy, "api.anthropic.com") == "upstream"
    assert decide(policy, "api.anthropic.com", 443, connect=True).upstream == CORP
    assert route(policy, "git.corp.example") == "direct"
    assert route(policy, "corp.example") == "direct"
    assert route(policy, "10.1.2.3") == "direct"


def test_connect_ports() -> None:
    policy = Policy(allowlist=("example.com",), connect_ports=(443, 8443))
    assert route(policy, "example.com", 8443) == "direct"
    assert route(policy, "example.com", 22) == "port"
    # Plain HTTP may use any port.
    assert decide(policy, "example.com", 8080, connect=False).outcome == "allowed"


def test_allow_all_keeps_internal_hosts_closed() -> None:
    policy = Policy(
        allowlist=("api.anthropic.com",), allow_all=True, no_proxy=NO_PROXY, upstream=CORP
    )
    assert route(policy, "example.com") == "upstream"
    assert route(policy, "api.anthropic.com") == "upstream"
    for host in ("git.corp.example", "corp.example", "10.1.2.3", "192.168.0.1", "127.0.0.1",
                 "localhost", "x.localhost", "169.254.169.254", "100.64.0.1", "172.16.5.5",
                 "2130706433"):  # fmt: skip
        assert route(policy, host) == "internal", host


def test_allow_all_opens_only_what_the_allowlists_name() -> None:
    policy = Policy(
        allowlist=(".example.com", "git.corp.example", "10.5.5.5", ".corp.example.com"),
        allow_all=True,
        no_proxy=NO_PROXY,
        upstream=CORP,
    )
    assert route(policy, "git.corp.example") == "direct"
    assert route(policy, "10.5.5.5") == "direct"
    assert route(policy, "other.corp.example") == "internal"
    assert route(policy, "10.5.5.6") == "internal"
    assert route(policy, "www.example.com") == "upstream"


def test_allow_all_internal_suffix_inside_allowlisted_domain() -> None:
    policy = Policy(
        allowlist=(".example.com",), allow_all=True, no_proxy=(".int.example.com",), upstream=CORP
    )
    # The allowlist names example.com and all subdomains, so the internal part is reachable
    # (directly, as NO_PROXY says), while the rest of example.com keeps using the upstream.
    assert route(policy, "app.int.example.com") == "direct"
    assert route(policy, "www.example.com") == "upstream"
    assert route(policy, "example.com") == "upstream"


def test_allow_all_private_ip_without_no_proxy_uses_upstream() -> None:
    policy = Policy(allowlist=("192.168.7.7",), allow_all=True, upstream=CORP)
    assert route(policy, "192.168.7.7") == "upstream"
    assert route(policy, "192.168.7.8") == "internal"


def test_denylist_wins_in_every_mode() -> None:
    for allow_all in (False, True):
        policy = Policy(
            allowlist=(".example.com", "10.5.5.5"),
            allow_all=allow_all,
            denylist=(".ads.example.com", "10.5.5.5"),
            upstream=CORP,
        )
        assert route(policy, "ads.example.com") == "denied"
        assert route(policy, "x.ads.example.com") == "denied"
        assert route(policy, "10.5.5.5") == "denied"
        assert route(policy, "www.example.com") == "upstream"


def test_passed_through() -> None:
    policy = Policy(passthrough=(".bank.example", "10.1.2.3"))
    assert passed_through(policy, "WWW.bank.example.")
    assert passed_through(policy, "167838211")  # 10.1.2.3
    assert not passed_through(policy, "bank.example.com")
    assert not passed_through(Policy(), "bank.example")


# --- path rules -------------------------------------------------------------------------


def test_entries_with_paths_cover_only_some_of_the_host() -> None:
    entries = ["github.com/myorg", ".example.com/api"]
    assert not host_allowed(entries, "github.com")
    assert host_listed(entries, "github.com") and host_listed(entries, "www.example.com")
    assert not host_listed(entries, "gitlab.com")


@pytest.mark.parametrize(
    ("target", "path"),
    [("/", "/"), ("/a/b?q=/../x", "/a/b"), ("/a/b/", "/a/b/"), ("/my%6Frg/x", "/myorg/x"),
     ("/a%20b", "/a b"), ("/caf%C3%A9", "/café"),
     ("*", None), ("", None), ("a/b", None), ("//a", None), ("/a//b", None), ("/a/./b", None),
     ("/a/../b", None), ("/a/..", None), ("/a/%2e%2e/b", None), ("/a%2Fb", None),
     ("/a%5cb", None), ("/a\\b", None), ("/a;x=1/b", None), ("/a%3Bx/b", None),
     ("/a%00", None), ("/a%u2215b", None), ("/a%zz", None), ("/a%ff", None), ("/a\tb", None)],
)  # fmt: skip
def test_canonical_path(target: str, path: str | None) -> None:
    assert canonical_path(target) == path


def test_under() -> None:
    assert under("/org", "/org", fold_case=False) and under("/org/x", "/org", fold_case=False)
    assert not under("/organic", "/org", fold_case=False)
    assert not under("/ORG/x", "/org", fold_case=False)
    assert under("/ORG/x", "/org", fold_case=True)


def test_hosts_open_only_on_some_paths_are_let_through_to_be_checked_per_request() -> None:
    policy = Policy(allowlist=("github.com/myorg",))
    assert route(policy, "github.com") == "direct"
    assert route(policy, "api.github.com") == "refused"


PATHS = Policy(
    allowlist=("github.com/myorg", "github.com/other/repo", ".wide.example", "10.1.1.1/api"),
    denylist=("github.com/myorg/secret", ".wide.example/admin"),
)


@pytest.mark.parametrize(
    ("host", "target", "refusal"),
    [("github.com", "/myorg", None),
     ("github.com", "/myorg/repo/pulls?state=open", None),
     ("github.com", "/other/repo/issues", None),
     ("github.com", "/other/repo2", PathRefusal("refused", "/other/repo2")),
     ("github.com", "/MyOrg/repo", PathRefusal("refused", "/MyOrg/repo")),
     ("github.com", "/", PathRefusal("refused", "/")),
     ("github.com", "/myorg/secret/x?a=b", PathRefusal("denied", "/myorg/secret/x")),
     ("github.com", "/myorg/SECRET", PathRefusal("denied", "/myorg/SECRET")),
     ("github.com", "/myorg/%73ecret", PathRefusal("denied", "/myorg/%73ecret")),
     ("github.com", "/myorg/x/../../evil", PathRefusal("denied", "/myorg/x/../../evil", True)),
     ("github.com", "/myorg//secret", PathRefusal("denied", "/myorg//secret", True)),
     ("a.wide.example", "/anything", None),
     ("a.wide.example", "/admin/users", PathRefusal("denied", "/admin/users")),
     ("a.wide.example", "/x/../admin", PathRefusal("denied", "/x/../admin", True)),
     ("10.1.1.1", "/api/v1", None),
     ("10.1.1.1", "/apix", PathRefusal("refused", "/apix")),
     ("elsewhere.com", "//whatever", None)],  # its host was decided at the CONNECT
)  # fmt: skip
def test_decide_path(host: str, target: str, refusal: PathRefusal | None) -> None:
    assert decide_path(PATHS, host, target) == refusal


def test_paths_with_a_wider_allowlist_entry_or_allow_all() -> None:
    wide = Policy(allowlist=("github.com/myorg", "github.com"))
    assert decide_path(wide, "github.com", "/anything") is None
    allow_all = Policy(allowlist=("github.com/myorg", "10.1.1.1/api"), allow_all=True,
                       denylist=("github.com/x",))  # fmt: skip
    assert decide_path(allow_all, "github.com", "/anything") is None
    assert decide_path(allow_all, "github.com", "/x/y") == PathRefusal("denied", "/x/y")
    # An internal host stays closed in allow-all, except for what the allowlists open.
    assert decide_path(allow_all, "10.1.1.1", "/other") == PathRefusal("refused", "/other")
    assert route(allow_all, "10.1.1.1") == "direct"


def test_shown_paths_are_bounded() -> None:
    refusal = decide_path(PATHS, "github.com", "/" + "x" * 1000)
    assert refusal is not None and len(refusal.path) == 200


def test_hosts_with_path_rules_are_never_passed_through() -> None:
    policy = Policy(allowlist=("a.example/x",), denylist=("b.example/y",),
                    passthrough=(".example",))  # fmt: skip
    assert passed_through(policy, "c.example")
    assert not passed_through(policy, "a.example") and not passed_through(policy, "b.example")


def test_client_allowed() -> None:
    policy = Policy(clients="172.18.0.0/16")
    assert client_allowed(policy, "172.18.0.5")
    assert not client_allowed(policy, "172.17.0.2")
    assert not client_allowed(policy, "not an address")
    assert client_allowed(Policy(), "203.0.113.9")


# --- files and events -------------------------------------------------------------------


def test_policy_json_round_trip() -> None:
    policy = Policy(
        allowlist=("a.com",),
        allow_all=True,
        denylist=(".ads.example",),
        no_proxy=("10.0.0.0/8",),
        upstream=Upstream("https", "p", 443, "u", "p w"),
        connect_ports=(443, 8443),
        clients="172.18.0.0/16",
        passthrough=(".bank.example",),
        trusted_cas="-----BEGIN CERTIFICATE-----\n",
        credentials=(Credential("gh", ("api.github.com",), ("Authorization",), "ph", "real"),),
    )
    assert Policy.from_json(policy.to_json()) == policy
    assert Policy.from_json(Policy().to_json()) == Policy()


def test_incomplete_policies_are_rejected() -> None:
    text = Policy(allowlist=("a.com",)).to_json()
    for cut in range(len(text) - 1):  # every prefix of a file `cp` is still writing
        with pytest.raises(ValueError):
            Policy.from_json(text[:cut])
    for bad in ('{"allowlist": "a.com"}', "[]", '{"allowlist": [], "allow_all": "yes"}'):
        with pytest.raises(ValueError):
            Policy.from_json(bad)


def test_upstream_authorization() -> None:
    assert Upstream("http", "p", 1).authorization() is None
    assert Upstream("http", "p", 1, "u", "p w").authorization() == "Basic dTpwIHc="
    assert Upstream("http", "p", 1, "u").authorization() == "Basic dTo="


def test_events() -> None:
    for outcome, detail in (
        ("refused", ""), ("untrusted", ""), ("misdirected", "gh"), ("unverified", "expired"),
    ):  # fmt: skip
        event = Event("example.com", 443, outcome, detail)
        assert parse_event(f"2026-12-04T10:00:00Z {event.line()}\n") == event
    assert parse_event("[10:00:00.000] a mitmproxy warning") is None
    assert parse_event("agent-sandbox-event {not json") is None
    assert parse_event('agent-sandbox-event {"host": "a", "port": 1, "outcome": "odd"}') is None


@pytest.mark.parametrize(
    ("deadline", "tier"),
    [(None, "base"), ("", "base"), ("0\n", "base"), ("1100\n", "net"), ("1000", "base"),
     ("soon", "base")],
)  # fmt: skip
def test_wanted_tier(deadline: str | None, tier: str) -> None:
    assert wanted_tier(deadline, 1000) == tier


def test_tiers_switch_and_report(tmp_path: Path) -> None:
    base, net = Policy(allowlist=("a.com",)), Policy(allowlist=("a.com", "b.com"))
    (tmp_path / "deadline").write_text(f"{time.time() + 60}\n")  # left by an earlier run
    tiers = Tiers(tmp_path)
    tiers.start()
    assert not (tmp_path / "deadline").exists()
    assert not tiers.refresh() and tiers.policy is None  # nothing pushed yet: refuse all
    (tmp_path / "base.json").write_text(base.to_json())
    (tmp_path / "net.json").write_text(net.to_json()[:20])  # still being written
    assert tiers.refresh() and tiers.policy == base
    assert (tmp_path / "state").read_text() == "base \n"
    (tmp_path / "deadline").write_text("2000\n")
    assert not tiers.refresh(now=1000) and tiers.tier == "base"
    (tmp_path / "net.json").write_text(net.to_json())
    assert tiers.refresh(now=1000) and tiers.policy == net
    assert not tiers.refresh(now=1500)
    (tmp_path / "reload").write_text("42\n")
    assert tiers.refresh(now=1500)
    assert (tmp_path / "state").read_text() == "net 42\n"
    assert tiers.refresh(now=2001) and tiers.policy == base  # the deadline passed
    assert (tmp_path / "state").read_text() == "base 42\n"
