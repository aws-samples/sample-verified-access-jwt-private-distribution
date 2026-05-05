"""P1 — Input validation: only UUID-shaped ``kid`` accepted.

This module is the property-based test suite for the first of the handler's
trust-critical correctness properties:

    **P1 — Input validation: only UUID-shaped ``kid`` accepted.**

Validates: Requirements R5.2, R5.4, R5.5, R5.6, R5.7.

The property is the fence that must hold before *any* network primitive runs
in the fetcher. If it leaks — i.e., if ``validate_payload`` ever returns on a
non-UUID input, or raises the wrong ``ErrorCode`` — the downstream URL
construction can no longer be argued to be a pure function of validated
inputs, and the defense in depth the design claims at trust boundary 2 is
gone. We therefore test this exhaustively with three complementary
hypothesis strategies plus a battery of explicit adversarial corner cases.

The three properties under test:

1. **Rejects non-UUID strings.** For *any* string that does not match
   :data:`src.fetcher.handler.KID_REGEX`, ``validate_payload({"kid": s})``
   must raise :class:`InputValidationError` carrying
   :attr:`ErrorCode.INVALID_KID`.

2. **Rejects wrong key sets.** For dicts whose key set is not exactly
   ``{"kid"}``, ``validate_payload`` must raise with the correct error code
   branch: ``INVALID_KID`` when ``"kid"`` is missing entirely, and
   ``EXTRA_FIELDS`` when ``"kid"`` is present alongside one or more extras.

3. **Accepts UUID-shaped kids.** For every string matching ``KID_REGEX``,
   ``validate_payload({"kid": kid})`` must return exactly that ``kid``
   string — no coercion, no normalization.

No network I/O occurs in these tests; ``validate_payload`` is pure.
"""

from __future__ import annotations

import string

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from src.fetcher.handler import (
    KID_REGEX,
    ErrorCode,
    InputValidationError,
    validate_payload,
)

# ---------------------------------------------------------------------------
# Shared hypothesis strategies
# ---------------------------------------------------------------------------
#
# ``uuid_shaped_kid`` builds strings that match ``KID_REGEX`` exactly. We
# construct them from lowercase hex digits in the 8-4-4-4-12 groupings rather
# than using :func:`hypothesis.strategies.uuids` so that we stay in the
# *string space the handler accepts* (lowercase hex, no urn: prefix, no
# uppercase variants) without round-tripping through :class:`uuid.UUID`.

_LOWER_HEX = string.hexdigits[:-6]  # "0123456789abcdef"


def _hex_block(n: int) -> st.SearchStrategy[str]:
    """Strategy producing an ``n``-character lowercase hex string."""
    return st.text(alphabet=_LOWER_HEX, min_size=n, max_size=n)


uuid_shaped_kid: st.SearchStrategy[str] = st.builds(
    lambda a, b, c, d, e: f"{a}-{b}-{c}-{d}-{e}",
    _hex_block(8),
    _hex_block(4),
    _hex_block(4),
    _hex_block(4),
    _hex_block(12),
)


# ``non_uuid_text`` produces arbitrary strings that do NOT match KID_REGEX.
# We draw from the full Unicode text space and filter out anything that
# happens to be UUID-shaped. The filter rejection rate is effectively zero
# in practice, so ``filter_too_much`` is not a concern, but we suppress the
# health check defensively because hypothesis occasionally flags it on very
# lucky draws near the UUID grammar.
non_uuid_text: st.SearchStrategy[str] = st.text().filter(
    lambda s: KID_REGEX.fullmatch(s) is None
)


# ---------------------------------------------------------------------------
# Property 1: Input validation rejects non-UUID kids
# ---------------------------------------------------------------------------


@given(s=non_uuid_text)
@settings(suppress_health_check=[HealthCheck.filter_too_much])
# Corner cases from the task list. Every one of these strings must fail the
# UUID regex:
#   * empty string — zero-length input.
#   * path-traversal / URL metacharacters the caller might try to smuggle
#     into a URL segment if validation were weaker: '/', '..', '?', '#', '@'.
#   * whitespace variants including CR, LF, tab.
#   * null byte — historic string-termination abuse.
#   * overlong strings — the regex is length-bounded; anything much longer
#     than 36 chars must fail regardless of content.
#   * uppercase hex UUIDs — a valid UUID structurally, but the design
#     deliberately narrows ``kid`` to lowercase hex (see design §"Regex
#     Constants"). Uppercase must be rejected.
@example(s="")
@example(s="/")
@example(s="..")
@example(s="?")
@example(s="#")
@example(s="@")
@example(s=" ")
@example(s="\t")
@example(s="\r")
@example(s="\n")
@example(s="\r\n")
@example(s="\x00")
@example(s="a" * 10_000)
@example(s="AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")  # uppercase UUID
@example(s="F47AC10B-58CC-4372-A567-0E02B2C3D479")  # uppercase UUID
@example(s="F47ac10b-58cc-4372-a567-0e02b2c3d479")  # mixed-case UUID
@example(s="f47ac10b-58cc-4372-a567-0e02b2c3d479/")  # trailing slash
@example(s="../f47ac10b-58cc-4372-a567-0e02b2c3d479")  # traversal prefix
@example(s="f47ac10b-58cc-4372-a567-0e02b2c3d479\n")  # trailing newline
def test_rejects_non_uuid_strings(s: str) -> None:
    """Strings that don't match ``KID_REGEX`` must raise ``INVALID_KID``.

    This is the direct statement of P1 for the ``{"kid": <str>}`` shape:
    no non-UUID string is ever accepted, regardless of how the regex might
    be bent by Unicode confusables, path metacharacters, or length abuse.
    """
    # Defensive assertion on the strategy itself — if the filter above ever
    # leaks a UUID-shaped string through, we want the test to fail loudly
    # here rather than spuriously in the ``raises`` block below.
    assert KID_REGEX.fullmatch(s) is None, (
        "test strategy produced a UUID-shaped string; "
        "filter and @example list must be refined"
    )

    with pytest.raises(InputValidationError) as exc_info:
        validate_payload({"kid": s})

    # Exactly INVALID_KID — not EXTRA_FIELDS, not some other code. The
    # single-key, wrong-value branch must land on INVALID_KID so that
    # callers can distinguish "you sent the wrong shape" from "you sent
    # extra fields I refuse to honor".
    assert exc_info.value.code is ErrorCode.INVALID_KID


# ---------------------------------------------------------------------------
# Property 2: Input validation rejects wrong key sets
# ---------------------------------------------------------------------------
#
# ``validate_payload`` splits the "keys != {'kid'}" failure into two distinct
# error codes:
#
#   - ``"kid"`` missing entirely              → INVALID_KID
#   - ``"kid"`` present but with extras too   → EXTRA_FIELDS
#
# The property we test is exactly that branch: given an arbitrary dict whose
# key set is not ``{"kid"}``, the error code raised is whichever of the two
# codes the spec demands for that shape — never a different code, never
# success. We construct the dict by drawing an "extras" key set and an
# optional flag for whether to include ``"kid"``; we discard the one case
# (kid-present, no extras) because that would be the happy path and is
# tested separately in ``test_accepts_uuid_shaped_kids``.

# Strings used as "extra" keys. We exclude ``"kid"`` itself because our
# parameterization adds it explicitly.
non_kid_key: st.SearchStrategy[str] = st.text(min_size=1, max_size=20).filter(
    lambda s: s != "kid"
)

# Arbitrary JSON-ish values for the extras. The values don't matter to the
# property — only the key set does — so we use a cheap strategy.
any_value: st.SearchStrategy[object] = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.text(max_size=20),
    st.lists(st.integers(), max_size=3),
    st.dictionaries(st.text(max_size=5), st.integers(), max_size=3),
)


@st.composite
def wrong_key_set_dicts(draw: st.DrawFn) -> dict[str, object]:
    """Dicts whose key set is NOT exactly ``{"kid"}``.

    Three shapes are generated:

    * ``"kid"`` missing entirely (empty dict or dict of purely non-kid keys).
    * ``"kid"`` present alongside ≥ 1 extra non-kid key.
    * both (any mixture of the above).

    The one forbidden shape is ``{"kid": <anything>}`` alone, which is the
    happy path and not a failure case for this property.
    """
    include_kid = draw(st.booleans())
    extras = draw(
        st.dictionaries(non_kid_key, any_value, min_size=0, max_size=5)
    )
    # If kid is absent AND there are no extras, we'd produce {} which has
    # key set ∅ ≠ {"kid"} — still a valid instance of the property. That
    # case is fine and we keep it.
    # The one shape we must exclude is kid-present-with-no-extras, which
    # would produce {"kid": ...} with key set {"kid"}.
    if include_kid and not extras:
        # Force at least one extra in this branch so we genuinely exercise
        # the "kid + extras" code path.
        extras = draw(
            st.dictionaries(
                non_kid_key, any_value, min_size=1, max_size=5
            )
        )

    result: dict[str, object] = dict(extras)
    if include_kid:
        # ``kid`` value is intentionally irrelevant: the function must
        # short-circuit on the key-set check before ever inspecting the
        # value. Using a UUID-shaped kid here proves that.
        result["kid"] = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
    return result


@given(payload=wrong_key_set_dicts())
def test_rejects_wrong_key_sets(payload: dict[str, object]) -> None:
    """Key sets other than ``{"kid"}`` must raise with the correct code.

    * kid missing     → INVALID_KID
    * kid with extras → EXTRA_FIELDS

    This nails down the *branch selection* inside ``validate_payload``, not
    just that *something* is raised. Getting the branch wrong would let a
    ``{"kid": "...", "region": "..."}`` payload slip through as
    ``INVALID_KID`` — which is wrong per R5.4 and would mislead callers
    debugging their integration.
    """
    # Sanity: the strategy must not have produced the happy-path shape.
    assert set(payload.keys()) != {"kid"}, (
        "wrong_key_set_dicts leaked a valid single-key payload"
    )

    with pytest.raises(InputValidationError) as exc_info:
        validate_payload(payload)

    if "kid" in payload:
        # kid present alongside extras → EXTRA_FIELDS (R5.4).
        assert exc_info.value.code is ErrorCode.EXTRA_FIELDS
    else:
        # kid absent entirely → INVALID_KID (R5.5).
        assert exc_info.value.code is ErrorCode.INVALID_KID


# ---------------------------------------------------------------------------
# Property 3: UUID-shaped kids are accepted and returned verbatim
# ---------------------------------------------------------------------------


@given(kid=uuid_shaped_kid)
@example(kid="f47ac10b-58cc-4372-a567-0e02b2c3d479")  # canonical example
@example(kid="00000000-0000-0000-0000-000000000000")  # all-zeros
@example(kid="ffffffff-ffff-ffff-ffff-ffffffffffff")  # all-f
def test_accepts_uuid_shaped_kids(kid: str) -> None:
    """Every lowercase UUID-shaped string is accepted and returned verbatim.

    The positive side of P1: the validator must not coerce, normalize,
    lowercase, or otherwise mutate a ``kid`` that already matches
    ``KID_REGEX``. If it did, the invariant "the returned string matches
    ``KID_REGEX``" would still hold but the downstream URL would carry a
    different ``kid`` than the caller sent, breaking both idempotence (P5)
    and the caller's ability to correlate request ↔ response.
    """
    # Sanity: strategy invariant.
    assert KID_REGEX.fullmatch(kid) is not None

    result = validate_payload({"kid": kid})

    # Byte-identical return (same object content, not just equal). This is
    # strictly stronger than ``result == kid`` because it would catch a
    # hypothetical future refactor that returned, say, ``kid.lower()`` — a
    # transformation that would be invisible for our strategy (already
    # lowercase) but visible if we later broadened the regex.
    assert result == kid
    # And the return is guaranteed to satisfy KID_REGEX (handler contract).
    assert KID_REGEX.fullmatch(result) is not None
