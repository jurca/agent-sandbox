"""Fixtures for the private-symbol-import rule, run by `semgrep --test`.

Nothing here is imported by anything; the modules named below do not exist.
"""

# ok: private-symbol-import
from . import _helpers

# ok: private-symbol-import
from ._helpers import scrub

# ok: private-symbol-import
from package.module import public_name

# ruleid: private-symbol-import
from .sibling import _private_name

# ruleid: private-symbol-import
from package.module import _private_name

# ruleid: private-symbol-import
from package.module import _private_name as renamed

# ruleid: private-symbol-import
from package.module import (
    _private_name_in_a_list,
    another_public_name,
)

# `from .. import _x` is an import of an ancestor package's member, which the
# tree visibility contract rejects as well; the rule still flags it.
# ruleid: private-symbol-import
from .. import _private_name

# ok: private-symbol-import
from package.module import __version__

# ok: private-symbol-import
from __future__ import annotations

# ok: private-symbol-import
from package.module import __all__
