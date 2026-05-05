"""P5 — Idempotence: same ``(region, kid)`` → same response bytes.

This module is the property-based test suite for the idempotence
correctness property of the handler:

    **P5 — Idempotence: same ``(region, kid)`` → same response bytes.**

Validates: Requirements R9.1, R9.2.

The handler is a stateless pipeline: validate → parse region → build URL →
fetch → validate PEM → return. Given the same ``(region, kid)`` and the
same upstream bytes, the handler must produce byte-identical responses on
every invocation. No module-level mutable container should accumulate
entries across invocations (R9.2).

The test patches ``fetch_pem`` with a deterministic function that always
returns the same canned SECP384R1 PEM bytes for any URL. Two invocations
of the handler with the same ``(region, kid)`` pair must yield identical
dicts. Additionally, the test inspects the handler module's namespace to
confirm no module-level mutable containers (lists, dicts, sets) grow
between invocations.
"""

from __future__ import annotations

import inspect
import string
import types
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

import src.fetcher.handler as handler_module
from src.fetcher.handler import handler

# ---------------------------------------------------------------------------
# Canned SECP384R1 PEM — generated once at module level (dev-only dep)
# ---------------------------------------------------------------------------

_CANNED_PEM_BYTES: bytes = (
    ec.generate_private_key(ec.SECP384R1())
    .public_key()
    .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
)

# ---------------------------------------------------------------------------
# Shared hypothesis strategies (same shapes as P4)
# ---------------------------------------------------------------------------

_LOWER_HEX = string.hexdigits[:-6]  # "0123456789abcdef"


def _hex_block(n: int) -> st.SearchStrategy[str]:
    return st.text(alphabet=_LOWER_HEX, min_size=n, max_size=n)


uuid_shaped_kid: st.SearchStrategy[str] = st.builds(
    lambda a, b, c, d, e: f"{a}-{b}-{c}-{d}-{e}",
    _hex_block(8),
    _hex_block(4),
    _hex_block(4),
    _hex_block(4),
    _hex_block(12),
)

_LOWER_LETTERS = string.ascii_lowercase

region_shaped: st.SearchStrategy[str] = st.builds(
    lambda geo, area, idx: f"{geo}-{area}-{idx}",
    st.text(alphabet=_LOWER_LETTERS, min_size=2, max_size=2),
    st.text(alphabet=_LOWER_LETTERS, min_size=3, max_size=12),
    st.integers(min_value=1, max_value=99).map(str),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_context(region: str) -> types.SimpleNamespace:
    """Build a mock Lambda context with an ``invoked_function_arn`` for *region*."""
    arn = f"arn:aws:lambda:{region}:123456789012:function:fetcher"
    return types.SimpleNamespace(invoked_function_arn=arn)


def _deterministic_fetch_pem(url: str, timeout_s: float = 3.0) -> bytes:
    """A deterministic stub that always returns the same PEM bytes."""
    return _CANNED_PEM_BYTES


def _snapshot_mutable_containers() -> dict[str, int]:
    """Snapshot lengths of all module-level mutable containers in the handler module.

    Returns a dict mapping attribute name → container length for every
    ``list``, ``dict``, or ``set`` found in the handler module's namespace
    (excluding private dunder attributes and non-data descriptors).
    """
    snapshot: dict[str, int] = {}
    for name, obj in inspect.getmembers(handler_module):
        if name.startswith("__") and name.endswith("__"):
            continue
        if isinstance(obj, (list, dict, set)):
            snapshot[name] = len(obj)
    return snapshot


# ---------------------------------------------------------------------------
# Property 5: Idempotence — same (region, kid) → same response bytes
# ---------------------------------------------------------------------------


@given(region=region_shaped, kid=uuid_shaped_kid)
@settings(
    max_examples=200,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_idempotent_responses(region: str, kid: str) -> None:
    """Same ``(region, kid)`` must produce byte-identical handler responses.

    **Validates: Requirements R9.1, R9.2**

    For every generated ``(region, kid)`` pair:

    1. Invoke the handler twice with the same event and context.
    2. Assert the two response dicts are identical.
    3. Assert no module-level mutable container in the handler module
       grew between the two invocations (R9.2: no cross-invocation state).
    """
    event = {"kid": kid}
    ctx = _make_context(region)

    with patch("src.fetcher.handler.fetch_pem", side_effect=_deterministic_fetch_pem):
        # Snapshot mutable containers before first invocation
        snap_before = _snapshot_mutable_containers()

        result_1 = handler(event, ctx)

        # Snapshot after first invocation
        snap_after_1 = _snapshot_mutable_containers()

        result_2 = handler(event, ctx)

        # Snapshot after second invocation
        snap_after_2 = _snapshot_mutable_containers()

    # --- Assertion 1: byte-identical responses ---
    assert result_1 == result_2, (
        f"handler returned different results for the same (region={region!r}, "
        f"kid={kid!r}):\n  first:  {result_1!r}\n  second: {result_2!r}"
    )

    # Sanity: the response should be a success (contains "pem")
    assert "pem" in result_1, (
        f"expected success response, got {result_1!r}"
    )

    # --- Assertion 2: no module-level mutable containers grew ---
    # Between before and after first invocation
    for name, length_before in snap_before.items():
        length_after = snap_after_1.get(name, 0)
        assert length_after == length_before, (
            f"module-level container {name!r} grew from {length_before} to "
            f"{length_after} after first invocation"
        )

    # Between first and second invocation
    for name, length_after_1 in snap_after_1.items():
        length_after_2 = snap_after_2.get(name, 0)
        assert length_after_2 == length_after_1, (
            f"module-level container {name!r} grew from {length_after_1} to "
            f"{length_after_2} between invocations"
        )
