"""Credential placeholders in requests: finding them, swapping in the real values, and
keeping echoed real values out of responses. Standard library only.

A placeholder may appear as it is (`Bearer <placeholder>`, `x-api-key: <placeholder>`) or
inside HTTP Basic credentials (`Basic base64(user:<placeholder>)`, as git sends them).
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable, Sequence

from .policy import Credential

BASIC = "basic "


def _basic(value: str) -> str | None:
    """The decoded `user:password` of a Basic Authorization value."""
    if value[: len(BASIC)].lower() != BASIC:
        return None
    try:
        return base64.b64decode(value[len(BASIC) :].strip(), validate=True).decode()
    except (binascii.Error, UnicodeDecodeError):
        return None


def carries(text: str, placeholder: str) -> bool:
    if placeholder in text:
        return True
    decoded = _basic(text)
    return decoded is not None and placeholder in decoded


def carried(credentials: Iterable[Credential], texts: Sequence[str]) -> list[Credential]:
    """The credentials whose placeholder appears in any of `texts` (URL, header values)."""
    return [c for c in credentials if any(carries(text, c.placeholder) for text in texts)]


def swap(value: str, old: str, new: str) -> str:
    """`value` with `old` replaced by `new`, also inside Basic credentials."""
    decoded = _basic(value)
    if decoded is not None and old in decoded:
        encoded = base64.b64encode(decoded.replace(old, new).encode()).decode()
        return f"{value[: len(BASIC) - 1]} {encoded}"
    return value.replace(old, new)


class Scrubber:
    """Replaces real values with their placeholders in a streamed body (the same length, so
    Content-Length stays right). Only a tail that could be the start of a real value is held
    back until the next chunk, so streamed events are not delayed."""

    def __init__(self, pairs: Sequence[tuple[str, str]]) -> None:
        self.pairs = [(real.encode(), placeholder.encode()) for real, placeholder in pairs]
        self.pending = b""

    def __call__(self, chunk: bytes) -> list[bytes]:
        data = self.pending + chunk
        for real, placeholder in self.pairs:
            data = data.replace(real, placeholder)
        keep = 0 if not chunk else self._partial(data)  # b"": the end of the body
        self.pending = data[len(data) - keep :] if keep else b""
        out = data[: len(data) - keep]
        return [out] if out else []

    def _partial(self, data: bytes) -> int:
        """The length of the longest tail of `data` that a real value starts with."""
        longest = 0
        for real, _ in self.pairs:
            for size in range(min(len(real) - 1, len(data)), longest, -1):
                if data.endswith(real[:size]):
                    longest = size
                    break
        return longest
