from __future__ import annotations

import pytest

from agent_sandbox import proxy
from agent_sandbox.egress import Policy, Upstream
from agent_sandbox.proxy import (
    ProxyEnv,
    parse_allow_entry,
    parse_allow_text,
    parse_no_proxy,
    parse_proxy_url,
    read_proxy_env,
    tier_policy,
)
from agent_sandbox.util import SandboxError

# --- allowlists -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "entry"),
    [("Example.COM", "example.com"), (" .github.com ", ".github.com"), ("10.1.2.3", "10.1.2.3"),
     ("a_b.example", "a_b.example"), ("localhost", "localhost")],
)  # fmt: skip
def test_parse_allow_entry(raw: str, entry: str) -> None:
    assert parse_allow_entry(raw) == entry


@pytest.mark.parametrize(
    "raw",
    ["", "*.example.com", "example.*", ".10.1.2.3", "example.com:443", "http://x.com",
     "-bad.com", "a..b", "x/y", "a" * 64 + ".com"],
)  # fmt: skip
def test_parse_allow_entry_rejects(raw: str) -> None:
    with pytest.raises(SandboxError):
        parse_allow_entry(raw)


def test_parse_allow_text() -> None:
    text = "# comment\napi.anthropic.com\n\n .github.com # trailing\nfoo.com bar.com\nfoo.com\n"
    assert parse_allow_text(text) == ["api.anthropic.com", ".github.com", "foo.com", "bar.com"]


def test_parse_allow_text_reports_line() -> None:
    with pytest.raises(SandboxError, match=r"allow\.extra:3"):
        parse_allow_text("a.com\n\n*.b.com\n", "allow.extra")


@pytest.mark.parametrize(
    ("raw", "entry"),
    [("GitHub.com/MyOrg", "github.com/MyOrg"), ("github.com/myorg/", "github.com/myorg"),
     (".example.com/api/v1", ".example.com/api/v1"), ("10.1.2.3/x", "10.1.2.3/x"),
     ("a.io/caf%C3%A9", "a.io/café")],
)  # fmt: skip
def test_path_rules(raw: str, entry: str) -> None:
    assert parse_allow_entry(raw, paths=True) == entry
    assert parse_allow_text(f"{raw} # comment\n") == [entry]


@pytest.mark.parametrize(
    ("raw", "message"),
    [("a.io/", "leave out the path"), ("a.io/x?y=1", "without a query"),
     ("a.io/x/*", "wildcards"), ("a.io//x", "read differently"), ("a.io/x/../y", "differently"),
     ("a.io/x%2Fy", "differently"), ("*.a.io/x", "wildcards"), ("a.io:443/x", "valid host")],
)  # fmt: skip
def test_path_rules_rejected(raw: str, message: str) -> None:
    with pytest.raises(SandboxError, match=message):
        parse_allow_entry(raw, paths=True)


def test_paths_only_where_they_are_supported() -> None:
    with pytest.raises(SandboxError, match="only hosts here"):
        parse_allow_entry("a.io/x", "[tls] passthrough")


def test_merge_entries_keeps_order_and_dedupes() -> None:
    assert proxy.merge_entries(["a", "b"], ["b", "c"], ["a"]) == ["a", "b", "c"]


# --- host proxy environment -------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "upstream"),
    [
        ("http://proxy.dev.example:3128", Upstream("http", "proxy.dev.example", 3128)),
        ("proxy.example:8080", Upstream("http", "proxy.example", 8080)),
        ("http://proxy.example", Upstream("http", "proxy.example", 1080)),
        ("https://p.example", Upstream("https", "p.example", 443)),
        ("HTTPS://p.example:8443", Upstream("https", "p.example", 8443)),
        ("http://u%40x:p%3Aw@p.example:3128/", Upstream("http", "p.example", 3128, "u@x", "p:w")),
        ("http://user@p.example:3128", Upstream("http", "p.example", 3128, "user", None)),
    ],
)
def test_parse_proxy_url(url: str, upstream: Upstream) -> None:
    assert parse_proxy_url(url) == upstream


@pytest.mark.parametrize(
    ("url", "message"),
    [("socks5h://s.example:1081", "socks5h://, which .* cannot"),
     ("ftp://p.example:21", "Unsupported"), ("http://p.example:99999", "invalid port"),
     ("http://:80", "no host")],
)  # fmt: skip
def test_parse_proxy_url_rejects(url: str, message: str) -> None:
    with pytest.raises(SandboxError, match=message):
        parse_proxy_url(url)


def test_parse_no_proxy_like_the_corporate_value() -> None:
    specs, direct_all, warnings = parse_no_proxy(
        ".corp.example,.corp.example.net, 10.0.0.0/8,localhost,127.0.0.1,*.corp.example.org,"
        "Foo.Example,10.1.2.3/16,::1,[fd00::1],host:8080,bad_host!,999.1.1.1/8,.corp.example"
    )
    assert specs == (
        ".corp.example",
        ".corp.example.net",
        "10.0.0.0/8",
        ".localhost",
        "127.0.0.1",
        ".corp.example.org",
        ".foo.example",
        "10.1.0.0/16",
        ".host",
    )
    assert not direct_all
    assert len(warnings) == 5
    assert any("ports" in w for w in warnings)
    assert sum("IPv6" in w for w in warnings) == 2


def test_parse_no_proxy_star() -> None:
    specs, direct_all, _ = parse_no_proxy("*, .a.com")
    assert direct_all and specs == (".a.com",)


def test_read_proxy_env_precedence() -> None:
    env = read_proxy_env(
        {
            "https_proxy": "http://lower-https:1",
            "HTTPS_PROXY": "http://upper-https:2",
            "http_proxy": "http://lower-http:3",
            "no_proxy": ".a.com",
            "NO_PROXY": ".b.com",
        }
    )
    assert env.upstream == Upstream("http", "lower-https", 1)
    assert env.no_proxy == (".a.com",)
    assert any("differ" in w for w in env.warnings)


def test_read_proxy_env_http_only_and_same_pair() -> None:
    env = read_proxy_env({"HTTP_PROXY": "http://p:3", "HTTPS_PROXY": "http://p:3"})
    assert env.upstream == Upstream("http", "p", 3) and env.warnings == []
    env = read_proxy_env({"HTTP_PROXY": "http://p:3"})
    assert env.upstream == Upstream("http", "p", 3)
    assert read_proxy_env({}) == ProxyEnv()


@pytest.mark.parametrize(
    ("denylist", "entry", "deny"),
    [
        (["ads.example.com"], "ads.example.com", "ads.example.com"),
        ([".example.com"], "ads.example.com", ".example.com"),
        ([".example.com"], ".ads.example.com", ".example.com"),
        ([".example.com"], ".example.com", ".example.com"),
        ([".example.com"], "example.com", ".example.com"),
        (["10.1.2.3"], "10.1.2.3", "10.1.2.3"),
        (["ads.example.com"], "www.example.com", None),
        (["ads.example.com"], ".example.com", None),  # covers the denied host, which stays closed
        (["example.com"], ".example.com", None),
        ([".ads.example.com"], "example.com", None),
        (["github.com"], "github.com/myorg", "github.com"),
        ([".github.com"], "github.com/myorg", ".github.com"),
        (["github.com/myorg"], "github.com/myorg", "github.com/myorg"),
        (["github.com/myorg"], "github.com/MyOrg/repo", "github.com/myorg"),
        (["github.com/myorg"], "github.com", None),  # the denied path stays closed
        (["github.com/myorg"], "github.com/myorganic", None),
        (["github.com/myorg/x"], "github.com/myorg", None),
        (["gitlab.com/myorg"], "github.com/myorg", None),
    ],
)
def test_denied_by(denylist: list[str], entry: str, deny: str | None) -> None:
    assert proxy.denied_by(denylist, entry) == deny


def test_check_denylist() -> None:
    proxy.check_denylist(["ads.example.com"], {"allow.base": [".example.com", "a.org"]})
    with pytest.raises(SandboxError) as info:
        proxy.check_denylist(
            [".tracker.io"],
            {"allow.base": ["a.org"], "allow.extra": ["x.tracker.io", ".tracker.io"]},
        )
    message = str(info.value)
    assert "allow.extra: x.tracker.io (denied by .tracker.io)" in message
    assert "allow.extra: .tracker.io (denied by .tracker.io)" in message
    assert "a.org" not in message


def test_path_rules_cannot_apply_to_pass_through_hosts() -> None:
    proxy.check_path_rules([".bank.example"], ["bank.example", "other.example/x"])
    with pytest.raises(SandboxError, match=r"path rule www.bank.example/x .* \.bank\.example"):
        proxy.check_path_rules([".bank.example"], ["www.bank.example/x"])
    with pytest.raises(SandboxError, match="passthrough"):
        tier_policy(ProxyEnv(), entries=[], allow_all=False, denylist=["mtls.example/admin"],
                    settings=proxy.ProxySettings(passthrough=("mtls.example",)))  # fmt: skip


# --- tier policies and image ------------------------------------------------------------


def test_tier_policy() -> None:
    corp = Upstream("http", "proxy.dev.example", 3128)
    env = ProxyEnv(upstream=corp, no_proxy=(".corp.example",))
    policy = tier_policy(
        env, entries=["a.com"], allow_all=True, denylist=["b.com"], subnet="172.18.0.0/16"
    )
    assert policy == Policy(
        allowlist=("a.com",),
        allow_all=True,
        denylist=("b.com",),
        no_proxy=(".corp.example",),
        upstream=corp,
        connect_ports=(443,),
        clients="172.18.0.0/16",
    )
    # The host proxy is not a request target, even in allow-all mode.
    assert "proxy.dev.example" not in policy.allowlist
    direct = ProxyEnv(upstream=corp, direct_all=True)
    assert tier_policy(direct, entries=[], allow_all=False, denylist=[]).upstream is None


def test_proxy_dockerfile_needs_no_shell() -> None:
    lines = proxy.proxy_dockerfile("mirror/mitmproxy:12").splitlines()
    assert lines[0] == "FROM mirror/mitmproxy:12"
    assert 'RUN ["python3", "-m", "egress", "--prepare"]' in lines
    assert "USER 65534:65534" in lines
    assert lines[-1] == 'ENTRYPOINT ["python3", "-m", "egress"]'
    assert not any(line.startswith(("RUN ", "ENTRYPOINT ")) and "[" not in line for line in lines)
