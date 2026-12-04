from __future__ import annotations

import base64

import pytest

from agent_sandbox.egress import Credential
from agent_sandbox.egress.inject import Scrubber, carried, carries, swap

PH, REAL = "ghp_PLACEHOLDERplaceholder0", "ghp_realTOKENrealtoken12345"
GITHUB = Credential("github", ("api.github.com",), ("Authorization",), PH, REAL)


def basic(user_password: str, scheme: str = "Basic") -> str:
    return f"{scheme} {base64.b64encode(user_password.encode()).decode()}"


@pytest.mark.parametrize(
    ("text", "found"),
    [(f"Bearer {PH}", True), (PH, True), (f"https://x.io/?token={PH}", True),
     (basic(f"x-access-token:{PH}"), True), (basic(f"x-access-token:{PH}", "basic"), True),
     ("Bearer ghp_other", False), (basic("u:p"), False), ("Basic not-base64!", False)],
)  # fmt: skip
def test_carries(text: str, found: bool) -> None:
    assert carries(text, PH) is found


def test_carried() -> None:
    other = Credential("other", ("a.io",), ("X-Key",), "sk-PLACEHOLDER000000", "sk-real")
    assert carried([GITHUB, other], ["https://a.io/", f"token {PH}"]) == [GITHUB]


def test_swap() -> None:
    assert swap(f"Bearer {PH}", PH, REAL) == f"Bearer {REAL}"
    assert swap(basic(f"x-access-token:{PH}"), PH, REAL) == basic(f"x-access-token:{REAL}")
    assert swap(basic(f"x:{PH}", "basic"), PH, REAL) == basic(f"x:{REAL}", "basic")
    assert swap("Bearer something-else", PH, REAL) == "Bearer something-else"


def run(scrubber: Scrubber, chunks: list[bytes]) -> list[bytes]:
    return [out for chunk in [*chunks, b""] for out in scrubber(chunk)]


def test_scrubber_replaces_across_chunks() -> None:
    body = f'{{"echo": "{REAL}", "again": "{REAL}"}}'.encode()
    expected = body.replace(REAL.encode(), PH.encode())
    for size in (1, 3, 7, len(REAL), 1000):
        chunks = [body[i : i + size] for i in range(0, len(body), size)]
        assert b"".join(run(Scrubber([(REAL, PH)]), chunks)) == expected, size


def test_scrubber_holds_back_only_what_could_start_a_real_value() -> None:
    scrubber = Scrubber([(REAL, PH)])
    assert scrubber(b"data: 1\n\n") == [b"data: 1\n\n"]  # an event is not delayed
    assert scrubber(b"data: ghp_re") == [b"data: "]
    assert scrubber(b"ady\n\n") == [b"ghp_ready\n\n"]
    assert scrubber(b"ghp") == []
    assert scrubber(b"") == [b"ghp"]  # the end of the body releases the rest
