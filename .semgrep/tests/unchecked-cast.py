"""Fixtures for the unchecked-cast rule, run by `semgrep --test`."""

import typing
import typing as t
from typing import cast
from typing import cast as unchecked

import typing_extensions

# ruleid: unchecked-cast
cast(int, "1")

# ruleid: unchecked-cast
typing.cast(int, "1")

# ruleid: unchecked-cast
t.cast(int, "1")

# ruleid: unchecked-cast
unchecked(int, "1")

# ruleid: unchecked-cast
typing_extensions.cast(int, "1")

# ok: unchecked-cast
int("1")
