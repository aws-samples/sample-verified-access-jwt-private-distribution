"""P2 — URL integrity: upstream URL is a pure function of ``(region_from_arn, validated_kid)``.

This module is the property-based test suite for the second of the handler's
trust-critical correctness properties:

    **P2 — URL integrity: upstream URL is a pure function of
    ``(region_from_arn, validated_kid)``.**

Validates: Requirements R7.1, R7.2.

Where P1 (see :mod:`tests.pbt.test_p1_input_validation`) proves that the
fence in front of URL construction rejects every non-UUID ``kid``, P2 proves
that *once two validated inputs cross that fence*, the URL they produce is:

1. **The exact f-string template** the design commits to — no additional
   encoding, no normalization, no host substitution, no path manipulation.
   If :func:`src.fetcher.handler.build_url` ever emitted a URL that was not
   byte-identical to ``f"https://public-keys.prod.verified-access.{region}.amazonaws.com/{kid}"``,
   the fetcher would be talking to something other than AVA — the core
   defense against threat T1 (attacker-controlled routing).

2. **Deterministic** — two independent calls with the same ``(region, kid)``
   return the exact same string. ``build_url`` must be referentially
   transparent; any hidden state (module-level counters, environment lookups,
   time-of-day effects) would break property P5 (idempotence) downstream and
   would make caller-visible behavior dependent on invocation order.

3. **Shape-conformant** — the returned URL must fullmatch
   :data:`src.fetcher.handler.AVA_URL_REGEX`. This is the formal closure of
   property P4 (no arbitrary-fetch primitive) at the point of construction:
   even if the input regexes were loosened in a future refactor, the URL's
   own shape check would refuse to emit anything outside the AVA endpoint
   grammar.

No network I/O occurs in these tests; ``build_url`` is pure.
"""

from __future__ import annotations

import string

from hypothesis import given
from hypothesis import strategies as st

from src.fetcher.handler import (
    AVA_URL_REGEX,
    KID_REGEX,
    REGION_REGEX,
    build_url,
)

# ---------------------------------------------------------------------------
# Shared hypothesis strategies
# ---------------------------------------------------------------------------
#
# We build ``region`` and ``kid`` values *inside the accepted input space* of
# ``build_url``. The function's precondition (enforced by upstream validators
# and reasserted defensively in :func:`build_url` itself) is that ``region``
# fullmatches :data:`REGION_REGEX` and ``kid`` fullmatches :data:`KID_REGEX`.
# A property test that fed out-of-space values would trip ``build_url``'s
# defensive asserts and tell us nothing about the property under test, so we
# synthesize values directly from the regex *shape*.
#
# Note: the region strategy intentionally ignores whether the resulting
# string corresponds to a real AWS commercial region. P2 is about purity of
# the URL construction function, not about geographic realism. Real-region
# behavior is covered by the unit tests in
# ``tests/unit/test_parse_region_from_arn.py`` and the policy tests.


# --- Kid strategy ----------------------------------------------------------
#
# Same construction as ``uuid_shaped_kid`` in ``tests/pbt/test_p1_input_validation.py``:
# lowercase hex in the canonical 8-4-4-4-12 grouping. Duplicated here (rather
# than imported) because the two PBT modules are meant to be readable in
# isolation and the strategy is a small literal.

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


# --- Region strategy -------------------------------------------------------
#
# ``REGION_REGEX`` is ``^[a-z]{2}-[a-z]+-\d+$``. We construct three segments:
#
#   * two lowercase letters (the "geo" slot: ``us``, ``eu``, ``ap``, ...).
#   * one or more lowercase letters (the "area" slot: ``east``, ``west``,
#     ``southeast``, ...). We bound this to 3..12 characters to stay in a
#     realistic shape without over-constraining the search.
#   * one or more decimal digits (the index slot: ``1``, ``2``, ...). We draw
#     a positive integer and stringify it so Hypothesis explores numeric
#     variety, and we bound the magnitude to keep URLs reasonable in length.
#
# The resulting region is validated against ``REGION_REGEX`` defensively in
# each test so a future tightening of the regex fails loudly here rather
# than via a confusing ``build_url`` assertion deep in the test body.

_LOWER_LETTERS = string.ascii_lowercase  # "abcdefghijklmnopqrstuvwxyz"


def _letters(min_size: int, max_size: int) -> st.SearchStrategy[str]:
    """Strategy producing an all-lowercase-letter string of bounded length."""
    return st.text(
        alphabet=_LOWER_LETTERS, min_size=min_size, max_size=max_size
    )


region_shaped: st.SearchStrategy[str] = st.builds(
    lambda geo, area, idx: f"{geo}-{area}-{idx}",
    _letters(2, 2),
    _letters(3, 12),
    st.integers(min_value=1, max_value=99).map(str),
)


# ---------------------------------------------------------------------------
# Property 1: URL equals the f-string template verbatim
# ---------------------------------------------------------------------------


@given(region=region_shaped, kid=uuid_shaped_kid)
def test_url_equals_template(region: str, kid: str) -> None:
    """``build_url(region, kid)`` equals the documented f-string template.

    This is the literal statement of P2: the URL is a pure function of its
    two inputs, and the function is *specifically* the f-string template
    in design §"URL construction". Any deviation — missing dot, alternate
    host, percent-encoding, uppercase normalization — would fail here.
    """
    # Defensive strategy asserts: if either generator ever produces a value
    # outside the accepted input space, fail loudly here rather than
    # surface as a confusing ``build_url`` AssertionError below.
    assert REGION_REGEX.fullmatch(region) is not None, (
        "region strategy produced a value outside REGION_REGEX; "
        "strategy construction must be refined"
    )
    assert KID_REGEX.fullmatch(kid) is not None, (
        "kid strategy produced a value outside KID_REGEX; "
        "strategy construction must be refined"
    )

    expected = (
        f"https://public-keys.prod.verified-access.{region}.amazonaws.com/{kid}"
    )
    assert build_url(region, kid) == expected


# ---------------------------------------------------------------------------
# Property 2: Determinism — no hidden state
# ---------------------------------------------------------------------------


@given(region=region_shaped, kid=uuid_shaped_kid)
def test_url_is_deterministic(region: str, kid: str) -> None:
    """Two independent calls with the same inputs return the same string.

    If ``build_url`` ever acquired hidden state — a module-level counter,
    an environment lookup, a time-of-day effect, a cached global — this
    property would fail. Determinism of URL construction is a precondition
    for property P5 (idempotence): ``handler(event, ctx)`` invoked twice
    must take the same URL path on every call.
    """
    first = build_url(region, kid)
    second = build_url(region, kid)
    # Byte-equal, not just ==. For ``str`` these coincide, but asserting
    # equality makes the intent explicit: same inputs, same output bytes.
    assert first == second


# ---------------------------------------------------------------------------
# Property 3: Output conforms to AVA_URL_REGEX
# ---------------------------------------------------------------------------


@given(region=region_shaped, kid=uuid_shaped_kid)
def test_url_matches_ava_url_regex(region: str, kid: str) -> None:
    """The constructed URL fullmatches :data:`AVA_URL_REGEX`.

    This is the formal closure of property P4 at the point of construction.
    Even if a future change loosened ``REGION_REGEX`` or ``KID_REGEX`` in a
    way that produced a URL outside the AVA endpoint grammar, this check
    would catch it — the URL's own shape is the final arbiter of what
    ``fetch_pem`` is permitted to contact.
    """
    url = build_url(region, kid)
    assert AVA_URL_REGEX.fullmatch(url) is not None, (
        f"build_url produced a URL outside AVA_URL_REGEX: {url!r}"
    )
