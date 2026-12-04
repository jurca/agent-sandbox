"""The code of the proxy container, copied into its image as the top-level package `egress`.

It may not import anything from the rest of agent_sandbox. The CLI uses the policy and the
file layout through this facade; `addon` (which needs mitmproxy) only runs in the container.
"""

from .policy import (
    Credential,
    Event,
    Policy,
    Upstream,
    canonical_path,
    decide,
    host_allowed,
    host_listed,
    is_internal,
    narrower,
    normalize_host,
    overlaps,
    parse_event,
    split_entry,
)
from .tiers import CA_FILE, PROXY_DIR, PROXY_PORT, PROXY_UID

__all__ = [
    "CA_FILE",
    "PROXY_DIR",
    "PROXY_PORT",
    "PROXY_UID",
    "Credential",
    "Event",
    "Policy",
    "Upstream",
    "canonical_path",
    "decide",
    "host_allowed",
    "host_listed",
    "is_internal",
    "narrower",
    "normalize_host",
    "overlaps",
    "parse_event",
    "split_entry",
]
