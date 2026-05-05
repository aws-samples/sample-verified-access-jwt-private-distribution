"""Unit tests for :func:`src.fetcher.handler.build_url`.

Validates: Requirements R7.1.

``build_url`` is the sole URL construction site in the fetcher. Its
contract is narrow and non-negotiable: given a pre-validated region and
kid, return exactly the string

    https://public-keys.prod.verified-access.<region>.amazonaws.com/<kid>

with no URL encoding, no normalization, and no hidden state. These tests
pin that contract down as **golden values** across several representative
regions and UUIDs so that any accidental change to the template (e.g. a
typo in the host prefix, an inserted query string, a trailing slash) is
caught at the unit layer — well before P2's property test or P4's
no-arbitrary-fetch guarantee could detect it.

The tests below cover:

* **Golden-value parametrization** across five commercial regions
  (``us-east-1``, ``eu-west-2``, ``ap-southeast-3``, ``sa-east-1``,
  ``eu-central-1``) crossed with three representative UUIDs:

    - a canonical mixed-hex UUID (``f47ac10b-...``) that exercises every
      hex nibble position,
    - the all-zeros UUID,
    - the all-``f`` UUID.

* A **regex postcondition** check asserting that every constructed URL
  fullmatches :data:`AVA_URL_REGEX`. This is the same defense-in-depth
  check that ``build_url`` performs internally; testing it here makes the
  guarantee visible at the API boundary and gives P4 a smaller surface
  to rely on.

No test performs network I/O.
"""

from __future__ import annotations

import pytest

from src.fetcher.handler import AVA_URL_REGEX, build_url

# ---------------------------------------------------------------------------
# Test inputs
# ---------------------------------------------------------------------------
#
# Five commercial regions that together exercise the ``REGION_REGEX`` shape
# in non-trivial ways:
#
#   * ``us-east-1``       — the canonical short region.
#   * ``eu-west-2``       — two-letter geo, single-word group, single digit.
#   * ``ap-southeast-3``  — multi-word group, numeric suffix 3 (rules out
#                            hard-coded ``-1``/``-2`` assumptions).
#   * ``sa-east-1``       — different geo prefix.
#   * ``eu-central-1``    — another multi-word group.
#
# Three representative kids:
#
#   * A canonical UUID (``f47ac10b-58cc-4372-a567-0e02b2c3d479``) taken from
#     RFC 4122 §A. Exercises every hex digit position with real variation
#     rather than a single repeated character.
#   * The all-zeros UUID — the boundary of the hex range.
#   * The all-``f`` UUID — the other boundary of the hex range.

_REGIONS = [
    "us-east-1",
    "eu-west-2",
    "ap-southeast-3",
    "sa-east-1",
    "eu-central-1",
]

_CANONICAL_KID = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
_ALL_ZEROS_KID = "00000000-0000-0000-0000-000000000000"
_ALL_FS_KID = "ffffffff-ffff-ffff-ffff-ffffffffffff"

_KIDS = [_CANONICAL_KID, _ALL_ZEROS_KID, _ALL_FS_KID]


# ---------------------------------------------------------------------------
# Golden-value tests
# ---------------------------------------------------------------------------
#
# Each (region, kid) pair produces exactly one expected URL string. We
# compare for full equality — not just a substring, not just the suffix —
# so that any drift in the template (schema, host prefix, TLD, path
# separator) is detected immediately.


def _expected_url(region: str, kid: str) -> str:
    """Reference implementation of the expected URL template.

    Kept as a tiny helper so the golden-value table below reads clearly.
    This string literal is the single source of truth for what
    ``build_url`` must produce; the implementation must match it
    byte-for-byte.
    """
    return f"https://public-keys.prod.verified-access.{region}.amazonaws.com/{kid}"


@pytest.mark.parametrize("kid", _KIDS)
@pytest.mark.parametrize("region", _REGIONS)
def test_build_url_golden_values(region: str, kid: str) -> None:
    """``build_url`` produces the exact expected URL for each (region, kid)."""
    assert build_url(region, kid) == _expected_url(region, kid)


# ---------------------------------------------------------------------------
# Explicit, fully-spelled-out golden values
# ---------------------------------------------------------------------------
#
# The parametrized test above shares an expected-value builder with the
# implementation's template. To guard against the case where both drift in
# the same way (e.g. a shared typo propagates into the helper), we also
# pin a handful of golden values as fully-written string literals. If the
# implementation's template ever changes, these assertions fail and force
# a deliberate update.


@pytest.mark.parametrize(
    ("region", "kid", "expected"),
    [
        (
            "us-east-1",
            "f47ac10b-58cc-4372-a567-0e02b2c3d479",
            "https://public-keys.prod.verified-access.us-east-1.amazonaws.com/"
            "f47ac10b-58cc-4372-a567-0e02b2c3d479",
        ),
        (
            "eu-west-2",
            "00000000-0000-0000-0000-000000000000",
            "https://public-keys.prod.verified-access.eu-west-2.amazonaws.com/"
            "00000000-0000-0000-0000-000000000000",
        ),
        (
            "ap-southeast-3",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "https://public-keys.prod.verified-access.ap-southeast-3.amazonaws.com/"
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
        ),
        (
            "sa-east-1",
            "f47ac10b-58cc-4372-a567-0e02b2c3d479",
            "https://public-keys.prod.verified-access.sa-east-1.amazonaws.com/"
            "f47ac10b-58cc-4372-a567-0e02b2c3d479",
        ),
        (
            "eu-central-1",
            "00000000-0000-0000-0000-000000000000",
            "https://public-keys.prod.verified-access.eu-central-1.amazonaws.com/"
            "00000000-0000-0000-0000-000000000000",
        ),
    ],
)
def test_build_url_spelled_out_golden_values(
    region: str, kid: str, expected: str
) -> None:
    """Fully-spelled-out golden values catch drift in the URL template itself."""
    assert build_url(region, kid) == expected


# ---------------------------------------------------------------------------
# Postcondition: output matches AVA_URL_REGEX
# ---------------------------------------------------------------------------
#
# ``build_url`` asserts this internally as defense in depth (design
# §"URL construction", property P4). We assert it here at the API
# boundary so the regex guarantee is visible to readers of the test
# suite and so P4's property test has a smaller surface to verify.


@pytest.mark.parametrize("kid", _KIDS)
@pytest.mark.parametrize("region", _REGIONS)
def test_build_url_matches_ava_url_regex(region: str, kid: str) -> None:
    """Every constructed URL fullmatches ``AVA_URL_REGEX``."""
    url = build_url(region, kid)
    assert AVA_URL_REGEX.fullmatch(url) is not None, (
        f"constructed URL does not match AVA_URL_REGEX: {url!r}"
    )
