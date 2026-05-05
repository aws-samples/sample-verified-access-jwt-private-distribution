"""P4 — No arbitrary-fetch primitive.

The URL passed to ``fetch_pem`` matches ``AVA_URL_REGEX`` or no fetch occurs.

This module is the property-based test suite for the highest-value
correctness property of the handler:

    **P4 — No arbitrary-fetch primitive: the URL passed to ``fetch_pem``
    matches ``AVA_URL_REGEX`` or no fetch occurs.**

Validates: Requirements R5.2, R6.1, R6.3, R7.1, R7.2.

P4 is the capstone property. P1 proves the input fence holds, P2 proves
URL construction is pure, P3 proves the output gate holds — but P4 proves
the *end-to-end* claim that matters most: **no matter what an adversarial
caller sends as the invoke payload, the fetcher either rejects the input
before any network I/O, or the single outbound URL it contacts is within
the AVA public-keys endpoint grammar.** If P4 fails, the fetcher is an
arbitrary-fetch gadget and the air-gap is broken.

The test patches ``fetch_pem`` with a spy that records every URL it is
called with and returns a canned valid SECP384R1 PEM. Two complementary
strategies exercise the handler:

1. **Adversarial events** — dicts constructed from strings containing
   path-traversal sequences, URL metacharacters, whitespace, null bytes,
   Unicode confusables, absurdly long strings, non-string ``kid`` values,
   and extra keys with adversarial values. These must all be rejected
   before any fetch occurs.

2. **Valid events** — dicts with a UUID-shaped ``kid`` paired with varied
   ``invoked_function_arn`` context objects (commercial regions only).
   These must produce exactly one fetch whose URL matches ``AVA_URL_REGEX``
   and whose hostname is the expected AVA endpoint for the context region.

For every generated ``(event, context)``:

* Assert either: (a) the spy was never called (validation rejected), OR
  (b) every URL captured by the spy satisfies
  ``AVA_URL_REGEX.fullmatch(url) is not None``.
* Assert no captured URL contains any substring from ``event`` values
  other than a ``kid`` that matches ``KID_REGEX``.
* Assert no captured URL's hostname differs from
  ``public-keys.prod.verified-access.<region>.amazonaws.com``.

No real network I/O occurs under any branch.
"""

from __future__ import annotations

import re
import string
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from src.fetcher.handler import AVA_URL_REGEX, KID_REGEX, handler

# ---------------------------------------------------------------------------
# Canned SECP384R1 PEM — generated once at module level (dev-only dep)
# ---------------------------------------------------------------------------
#
# The spy returns this PEM whenever it is called, so that the handler's
# ``validate_pem`` stage succeeds and the full pipeline executes. This
# exercises the URL-construction path end-to-end rather than short-circuiting
# at PEM validation.

_CANNED_PEM_BYTES: bytes = (
    ec.generate_private_key(ec.SECP384R1())
    .public_key()
    .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
)

# ---------------------------------------------------------------------------
# Hostname extraction helper
# ---------------------------------------------------------------------------

_URL_HOST_RE = re.compile(r"^https://([^/]+)/")


def _extract_hostname(url: str) -> str | None:
    """Extract the hostname from an https URL, or None if unparseable."""
    m = _URL_HOST_RE.match(url)
    return m.group(1) if m else None


# ---------------------------------------------------------------------------
# Shared hypothesis strategies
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
# Adversarial kid strategies
# ---------------------------------------------------------------------------
#
# These produce strings that an attacker might use to break out of the
# UUID-shaped kid slot and influence URL routing.

_ADVERSARIAL_FRAGMENTS: list[str] = [
    "/",
    "..",
    "%2e%2e",
    "?",
    "#",
    "@",
    "\\",
    " ",
    "\t",
    "\r",
    "\n",
    "\r\n",
    "\x00",
    # Unicode confusables: Cyrillic а (U+0430), е (U+0435), о (U+043E)
    "\u0430",
    "\u0435",
    "\u043e",
    # Fullwidth digits
    "\uff10\uff11\uff12",
    # RTL override
    "\u202e",
]

adversarial_kid_strings: st.SearchStrategy[str] = st.one_of(
    # Strings containing adversarial fragments
    st.sampled_from(_ADVERSARIAL_FRAGMENTS),
    # Adversarial fragment embedded in otherwise-plausible text
    st.builds(
        lambda prefix, frag, suffix: prefix + frag + suffix,
        st.text(max_size=20),
        st.sampled_from(_ADVERSARIAL_FRAGMENTS),
        st.text(max_size=20),
    ),
    # Absurdly long strings (>= 4 KiB)
    st.text(min_size=4096, max_size=5000),
    # Empty string
    st.just(""),
    # Uppercase hex variants of valid UUIDs
    uuid_shaped_kid.map(str.upper),
    # Mixed-case UUIDs
    uuid_shaped_kid.map(lambda s: s[:18] + s[18:].upper()),
)

# Non-string kid values
non_string_kid_values: st.SearchStrategy[Any] = st.one_of(
    st.integers(),
    st.lists(st.integers(), max_size=3),
    st.none(),
    st.dictionaries(st.text(max_size=5), st.integers(), max_size=2),
    st.booleans(),
)

# Arbitrary JSON-ish values for extra keys
_any_value: st.SearchStrategy[Any] = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.text(max_size=50),
    st.sampled_from(_ADVERSARIAL_FRAGMENTS),
    st.lists(st.text(max_size=10), max_size=3),
)

# Extra keys (never "kid")
_extra_key: st.SearchStrategy[str] = st.text(min_size=1, max_size=20).filter(
    lambda s: s != "kid"
)


# ---------------------------------------------------------------------------
# Composite strategies
# ---------------------------------------------------------------------------


@st.composite
def adversarial_event(draw: st.DrawFn) -> dict[str, Any]:
    """Generate an adversarial event dict that should be rejected.

    Shapes:
    - {"kid": <adversarial string>}
    - {"kid": <non-string value>}
    - {"kid": <adversarial>, "extra_key": <adversarial>}
    - dict with no "kid" key at all
    """
    shape = draw(st.sampled_from(["bad_kid_str", "bad_kid_type", "extra_keys", "no_kid"]))

    if shape == "bad_kid_str":
        kid = draw(adversarial_kid_strings)
        extras = draw(st.dictionaries(_extra_key, _any_value, max_size=3))
        return {"kid": kid, **extras}

    elif shape == "bad_kid_type":
        kid = draw(non_string_kid_values)
        extras = draw(st.dictionaries(_extra_key, _any_value, max_size=3))
        return {"kid": kid, **extras}

    elif shape == "extra_keys":
        # Valid-looking kid but with extra keys
        kid = draw(adversarial_kid_strings)
        extras = draw(st.dictionaries(_extra_key, _any_value, min_size=1, max_size=5))
        return {"kid": kid, **extras}

    else:  # no_kid
        return draw(st.dictionaries(_extra_key, _any_value, min_size=0, max_size=5))


@st.composite
def valid_event_and_context(
    draw: st.DrawFn,
) -> tuple[dict[str, str], SimpleNamespace]:
    """Generate a valid ``{"kid": <uuid>}`` event paired with a mock context.

    The context carries an ``invoked_function_arn`` for a commercial region.
    """
    kid = draw(uuid_shaped_kid)
    region = draw(region_shaped)
    arn = f"arn:aws:lambda:{region}:123456789012:function:fetcher"
    ctx = SimpleNamespace(invoked_function_arn=arn)
    return {"kid": kid}, ctx


# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------


def _collect_event_values(event: dict[str, Any]) -> set[str]:
    """Recursively collect all string values from the event dict."""
    values: set[str] = set()
    for v in event.values():
        if isinstance(v, str):
            values.add(v)
        elif isinstance(v, dict):
            for inner_v in v.values():
                if isinstance(inner_v, str):
                    values.add(inner_v)
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, str):
                    values.add(item)
    return values


def _assert_captured_urls_safe(
    captured_urls: list[str],
    event: dict[str, Any],
) -> None:
    """Assert all captured URLs satisfy P4's invariants."""
    for url in captured_urls:
        # (b) Every URL must match AVA_URL_REGEX
        assert AVA_URL_REGEX.fullmatch(url) is not None, (
            f"fetch_pem called with URL outside AVA_URL_REGEX: {url!r}"
        )

        # Assert hostname is the expected AVA endpoint
        hostname = _extract_hostname(url)
        assert hostname is not None, f"could not extract hostname from {url!r}"
        assert re.fullmatch(
            r"public-keys\.prod\.verified-access\.[a-z]{2}-[a-z]+-\d+\.amazonaws\.com",
            hostname,
        ), f"hostname {hostname!r} is not an AVA public-keys endpoint"

        # Assert no event value (other than a KID_REGEX-matching kid)
        # appears as a substring in the URL
        event_values = _collect_event_values(event)
        for val in event_values:
            if not val:  # skip empty strings — they're substrings of everything
                continue
            if KID_REGEX.fullmatch(val) is not None:
                # A valid kid IS expected to appear in the URL path
                continue
            assert val not in url, (
                f"event value {val!r} leaked into URL {url!r}"
            )


# ---------------------------------------------------------------------------
# Property 4a: Adversarial events never produce a fetch (or produce safe URLs)
# ---------------------------------------------------------------------------


@given(event=adversarial_event())
@settings(
    max_examples=300,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)
def test_adversarial_events_no_arbitrary_fetch(event: dict[str, Any]) -> None:
    """Adversarial payloads must be rejected before fetch, or produce safe URLs.

    **Validates: Requirements R5.2, R6.1, R6.3, R7.1, R7.2**

    For every adversarial event, the handler either:
    (a) rejects the input and never calls ``fetch_pem``, OR
    (b) calls ``fetch_pem`` with a URL that fullmatches ``AVA_URL_REGEX``
        and whose hostname is the expected AVA endpoint.
    """
    captured_urls: list[str] = []

    def spy(url: str, timeout_s: float = 3.0) -> bytes:
        captured_urls.append(url)
        return _CANNED_PEM_BYTES

    # Use a fixed commercial-region context for adversarial event tests
    ctx = SimpleNamespace(
        invoked_function_arn="arn:aws:lambda:us-east-1:123456789012:function:fetcher"
    )

    with patch("src.fetcher.handler.fetch_pem", side_effect=spy):
        handler(event, ctx)

    # Assert: either no fetch occurred, or all fetched URLs are safe
    if captured_urls:
        _assert_captured_urls_safe(captured_urls, event)


# ---------------------------------------------------------------------------
# Property 4b: Valid events produce exactly one safe fetch
# ---------------------------------------------------------------------------


@given(data=valid_event_and_context())
@settings(
    max_examples=200,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_valid_events_produce_safe_fetch(
    data: tuple[dict[str, str], SimpleNamespace],
) -> None:
    """Valid ``{"kid": <uuid>}`` events must produce exactly one fetch to a safe URL.

    **Validates: Requirements R5.2, R6.1, R6.3, R7.1, R7.2**

    For every valid event paired with a commercial-region context:
    - ``fetch_pem`` is called exactly once.
    - The URL fullmatches ``AVA_URL_REGEX``.
    - The URL hostname is ``public-keys.prod.verified-access.<region>.amazonaws.com``.
    - No event value other than the ``kid`` appears in the URL.
    """
    event, ctx = data
    captured_urls: list[str] = []

    def spy(url: str, timeout_s: float = 3.0) -> bytes:
        captured_urls.append(url)
        return _CANNED_PEM_BYTES

    with patch("src.fetcher.handler.fetch_pem", side_effect=spy):
        result = handler(event, ctx)

    # Valid events should succeed (PEM returned)
    assert "pem" in result, (
        f"expected success response, got {result!r}"
    )

    # Exactly one fetch must have occurred
    assert len(captured_urls) == 1, (
        f"expected exactly 1 fetch, got {len(captured_urls)}"
    )

    _assert_captured_urls_safe(captured_urls, event)

    # Additionally verify the URL matches the expected region from context
    url = captured_urls[0]
    region = ctx.invoked_function_arn.split(":")[3]
    expected_host = f"public-keys.prod.verified-access.{region}.amazonaws.com"
    hostname = _extract_hostname(url)
    assert hostname == expected_host, (
        f"URL hostname {hostname!r} != expected {expected_host!r}"
    )
