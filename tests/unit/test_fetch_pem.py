"""Unit tests for :func:`src.fetcher.handler.fetch_pem`.

Validates: Requirements R7.3, R7.4, R7.5, R8.2, R8.3, R8.4.

``fetch_pem`` is the sole network-I/O site in the fetcher module. Its
contract is narrow by design: one GET, one fixed ``User-Agent``, no
caller headers, no redirects, bounded timeout, clean mapping from every
upstream failure mode to a dedicated internal exception. Any drift in
this contract directly widens the attack surface covered by threats T1
and T4 (caller-influenced destination / arbitrary fetch primitive), so
these tests pin every branch of the function's error-mapping table.

The tests below exercise:

* **Happy path (HTTP 200)** — body is returned verbatim as :class:`bytes`.
* **HTTP 404** — mapped to :class:`UpstreamNotFoundError` with
  ``status == 404``.
* **HTTP 5xx** — mapped to :class:`UpstreamError` carrying the integer
  status code (parametrized over 500/502/503/504).
* **Other non-2xx** — 4xx that is not 404 (401, 403, 429) mapped to
  :class:`UpstreamError` with the status preserved.
* **Socket timeout raised directly** — mapped to
  :class:`UpstreamTimeoutError`.
* **URLError wrapping socket.timeout / TimeoutError** — mapped to
  :class:`UpstreamTimeoutError`. Modern Python aliases ``socket.timeout``
  to ``TimeoutError``; we accept either as a timeout signal.
* **URLError with non-timeout reason** — mapped to plain
  :class:`UpstreamError("url error")` with ``status is None``.
* **Redirects are refused** — the ``_NoRedirect`` handler overrides every
  ``http_error_30x`` method to raise :class:`UpstreamError`. We verify
  this directly at the handler level (driving a real redirect through
  the full opener would require standing up an HTTP server; testing
  ``_NoRedirect`` at the unit level proves the redirect-refusal
  contract is enforced at the right layer).
* **Outgoing request headers** — the :class:`urllib.request.Request`
  passed to the opener carries exactly one caller-visible header,
  ``User-Agent``, equal to :data:`_USER_AGENT`. The function takes no
  headers parameter, so there is nothing for a caller to override; the
  test pins the positive assertion so a future refactor that
  accidentally adds a caller-controlled header would fail here.

No test performs real network I/O. ``urllib.request.build_opener`` is
patched with :mod:`unittest.mock` so that no socket is ever opened.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from unittest.mock import MagicMock, patch

import pytest

from src.fetcher.handler import (
    _USER_AGENT,
    UpstreamError,
    UpstreamNotFoundError,
    UpstreamTimeoutError,
    _NoRedirect,
    fetch_pem,
)

# ---------------------------------------------------------------------------
# Fixtures & helpers
# ---------------------------------------------------------------------------
#
# A valid-shape URL that fullmatches ``AVA_URL_REGEX``. Every test that
# exercises ``fetch_pem`` end-to-end uses this URL so the function's
# defensive pre-assertion passes and the body of the function executes.
# The kid is taken from RFC 4122 §A so it is obviously a test fixture.

_VALID_URL = (
    "https://public-keys.prod.verified-access.us-east-1.amazonaws.com/"
    "f47ac10b-58cc-4372-a567-0e02b2c3d479"
)


def _make_mock_response(body: bytes) -> MagicMock:
    """Build a mock object usable as the return value of ``opener.open``.

    ``fetch_pem`` uses the result as a context manager::

        with opener.open(request, timeout=...) as response:
            return response.read()

    :class:`MagicMock` auto-implements ``__enter__``/``__exit__``; we wire
    ``__enter__`` to return the mock itself (so the ``as response`` bind
    yields the same mock) and configure ``.read()`` to return the body.
    """
    response = MagicMock()
    response.read.return_value = body
    response.__enter__.return_value = response
    return response


def _make_http_error(code: int, url: str = _VALID_URL) -> urllib.error.HTTPError:
    """Construct a realistic :class:`urllib.error.HTTPError` for tests.

    ``HTTPError.__init__`` takes ``(url, code, msg, hdrs, fp)``. We pass
    ``fp=None`` because ``fetch_pem`` never reads the error body — only
    the integer status code matters to its error-mapping logic.
    """
    return urllib.error.HTTPError(
        url=url, code=code, msg=f"HTTP {code}", hdrs=None, fp=None
    )


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_returns_body_bytes_on_http_200() -> None:
    """A 200 response: body bytes are returned verbatim, no decoding."""
    expected = b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
    opener = MagicMock()
    opener.open.return_value = _make_mock_response(expected)

    with patch("urllib.request.build_opener", return_value=opener):
        result = fetch_pem(_VALID_URL)

    assert result == expected
    # Exactly one network call per fetch.
    assert opener.open.call_count == 1


def test_body_bytes_are_not_modified() -> None:
    """Arbitrary binary bytes round-trip unchanged (no encoding applied)."""
    expected = bytes(range(256))  # every possible byte value
    opener = MagicMock()
    opener.open.return_value = _make_mock_response(expected)

    with patch("urllib.request.build_opener", return_value=opener):
        result = fetch_pem(_VALID_URL)

    assert result == expected


# ---------------------------------------------------------------------------
# HTTP 404 -> UpstreamNotFoundError
# ---------------------------------------------------------------------------


def test_http_404_raises_upstream_not_found() -> None:
    """A 404 response is mapped to ``UpstreamNotFoundError`` with status=404."""
    opener = MagicMock()
    opener.open.side_effect = _make_http_error(404)

    with patch("urllib.request.build_opener", return_value=opener):
        with pytest.raises(UpstreamNotFoundError) as exc_info:
            fetch_pem(_VALID_URL)

    assert exc_info.value.status == 404
    # ``UpstreamNotFoundError`` is a subclass of ``UpstreamError``. Callers
    # that catch ``UpstreamError`` broadly must still see the 404 case.
    assert isinstance(exc_info.value, UpstreamError)


# ---------------------------------------------------------------------------
# HTTP 5xx -> UpstreamError (status preserved)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status_code", [500, 502, 503, 504])
def test_http_5xx_raises_upstream_error_with_status(status_code: int) -> None:
    """Server-error responses are mapped to ``UpstreamError`` with the code."""
    opener = MagicMock()
    opener.open.side_effect = _make_http_error(status_code)

    with patch("urllib.request.build_opener", return_value=opener):
        with pytest.raises(UpstreamError) as exc_info:
            fetch_pem(_VALID_URL)

    # Must be the base class, NOT the 404 subclass.
    assert not isinstance(exc_info.value, UpstreamNotFoundError)
    assert not isinstance(exc_info.value, UpstreamTimeoutError)
    assert exc_info.value.status == status_code


# ---------------------------------------------------------------------------
# Other non-2xx (non-404 4xx) -> UpstreamError
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status_code", [400, 401, 403, 405, 429])
def test_non_404_4xx_raises_upstream_error_with_status(status_code: int) -> None:
    """Non-404 4xx responses are mapped to ``UpstreamError`` with the code."""
    opener = MagicMock()
    opener.open.side_effect = _make_http_error(status_code)

    with patch("urllib.request.build_opener", return_value=opener):
        with pytest.raises(UpstreamError) as exc_info:
            fetch_pem(_VALID_URL)

    assert not isinstance(exc_info.value, UpstreamNotFoundError)
    assert not isinstance(exc_info.value, UpstreamTimeoutError)
    assert exc_info.value.status == status_code


# ---------------------------------------------------------------------------
# Timeouts -> UpstreamTimeoutError
# ---------------------------------------------------------------------------
#
# Timeouts can surface along three code paths:
#
#   (a) ``socket.timeout`` raised directly by ``opener.open`` (typically
#       from ``response.read()`` or a blocking socket layer that does not
#       wrap in ``URLError``).
#   (b) ``urllib.error.URLError`` whose ``.reason`` is a
#       ``socket.timeout`` instance (connect-phase timeout wrapping).
#   (c) ``urllib.error.URLError`` whose ``.reason`` is a ``TimeoutError``
#       instance (modern Python aliases ``socket.timeout`` to
#       ``TimeoutError``; both spellings must map to the same case).
#
# All three paths MUST map to ``UpstreamTimeoutError`` with ``status`` left
# as ``None``. Preserving this union is what lets downstream error
# mapping distinguish "upstream was slow" from "upstream said no".


def test_bare_socket_timeout_raises_upstream_timeout() -> None:
    """A direct ``socket.timeout`` from the opener is a timeout."""
    opener = MagicMock()
    opener.open.side_effect = TimeoutError("timed out")

    with patch("urllib.request.build_opener", return_value=opener):
        with pytest.raises(UpstreamTimeoutError) as exc_info:
            fetch_pem(_VALID_URL)

    assert exc_info.value.status is None
    assert isinstance(exc_info.value, UpstreamError)


def test_url_error_wrapping_socket_timeout_is_upstream_timeout() -> None:
    """``URLError(reason=socket.timeout(...))`` is a timeout."""
    opener = MagicMock()
    opener.open.side_effect = urllib.error.URLError(reason=TimeoutError("timed out"))

    with patch("urllib.request.build_opener", return_value=opener):
        with pytest.raises(UpstreamTimeoutError) as exc_info:
            fetch_pem(_VALID_URL)

    assert exc_info.value.status is None


def test_url_error_wrapping_timeout_error_is_upstream_timeout() -> None:
    """``URLError(reason=TimeoutError(...))`` is a timeout."""
    opener = MagicMock()
    opener.open.side_effect = urllib.error.URLError(reason=TimeoutError("timed out"))

    with patch("urllib.request.build_opener", return_value=opener):
        with pytest.raises(UpstreamTimeoutError) as exc_info:
            fetch_pem(_VALID_URL)

    assert exc_info.value.status is None


# ---------------------------------------------------------------------------
# Non-timeout URLError -> UpstreamError (no status)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reason",
    [
        ConnectionRefusedError("connection refused"),
        ConnectionResetError("connection reset"),
        OSError("dns failure"),
        # A plain-string reason — ``URLError`` accepts strings as well as
        # exception instances. ``fetch_pem`` must still map this to the
        # generic ``UpstreamError`` bucket.
        "name or service not known",
    ],
)
def test_non_timeout_url_error_raises_upstream_error(reason: object) -> None:
    """Non-timeout ``URLError`` reasons map to generic ``UpstreamError``."""
    opener = MagicMock()
    opener.open.side_effect = urllib.error.URLError(reason=reason)

    with patch("urllib.request.build_opener", return_value=opener):
        with pytest.raises(UpstreamError) as exc_info:
            fetch_pem(_VALID_URL)

    # Must NOT be mis-classified as a timeout or a 404.
    assert not isinstance(exc_info.value, UpstreamTimeoutError)
    assert not isinstance(exc_info.value, UpstreamNotFoundError)
    # No HTTP status is available for these cases.
    assert exc_info.value.status is None


# ---------------------------------------------------------------------------
# Redirects are refused (_NoRedirect handler)
# ---------------------------------------------------------------------------
#
# The ``_NoRedirect`` handler is installed into the opener constructed by
# ``fetch_pem``. Following redirects would reopen threats T1/T4: a
# compromised upstream could point us at an attacker-controlled host and
# turn ``fetch_pem`` into a general-purpose fetch primitive. Each
# overridden ``http_error_30x`` method on ``_NoRedirect`` must raise
# :class:`UpstreamError` with the redirect status preserved and a fixed
# message (no upstream-controlled strings in the message).
#
# Driving a real redirect through the full opener stack at the unit layer
# would require standing up an HTTP server; testing the handler directly
# is the right granularity and pins the contract where it is enforced.


@pytest.mark.parametrize("method_name", [
    "http_error_301",
    "http_error_302",
    "http_error_303",
    "http_error_307",
    "http_error_308",
])
def test_no_redirect_handler_refuses_all_redirect_methods(method_name: str) -> None:
    """Every ``http_error_30x`` on ``_NoRedirect`` raises ``UpstreamError``."""
    handler = _NoRedirect()
    method = getattr(handler, method_name)

    # ``req``, ``fp``, ``msg``, and ``headers`` are opaque to our override —
    # the overridden method does not inspect them before raising. We pass
    # simple placeholders so the signature is satisfied.
    status_code = int(method_name.split("_")[-1])

    with pytest.raises(UpstreamError) as exc_info:
        method(req=None, fp=None, code=status_code, msg="redirect", headers=None)

    # The handler passes the redirect status code through so it is visible
    # in logs without requiring the caller to parse the message.
    assert exc_info.value.status == status_code
    # The exception message must NOT contain any upstream-controlled data
    # (e.g. the Location header). We cannot check "not containing" a value
    # we did not supply, but we can pin the exact fixed message.
    assert str(exc_info.value) == "upstream redirect not permitted"


def test_no_redirect_is_an_http_redirect_handler() -> None:
    """``_NoRedirect`` is-a :class:`urllib.request.HTTPRedirectHandler`.

    This lets ``urllib.request.build_opener`` install it in place of the
    default redirect handler. If a future refactor drops the base class
    the opener would silently fall back to following redirects.
    """
    assert isinstance(_NoRedirect(), urllib.request.HTTPRedirectHandler)


# ---------------------------------------------------------------------------
# Outgoing request headers
# ---------------------------------------------------------------------------
#
# The outbound ``Request`` object must carry exactly one caller-visible
# header: ``User-Agent`` set to :data:`_USER_AGENT`. This is load-bearing
# for threat T4 — if a caller could influence any header on the
# outbound request, they could (for instance) smuggle a ``Host`` header
# and reach an attacker-controlled origin, or set ``Cookie`` headers
# that reach upstream. ``fetch_pem`` has no headers parameter, so there
# is no API surface for a caller to add headers; the tests below pin
# that guarantee so a future refactor that accidentally exposes one
# would fail here.
#
# Note on urllib normalization: ``urllib.request.Request`` capitalizes
# the first letter and lowercases the rest of header keys, so the key
# we asserted as "User-Agent" comes back as "User-agent" on the
# request object. We use ``get_header("User-agent")`` which is the
# canonical accessor for this stored form.


def _capture_request() -> tuple[MagicMock, list[urllib.request.Request]]:
    """Build an opener mock that records each ``Request`` passed to it.

    Returns a ``(opener, captured)`` pair where ``captured`` is a list
    that is appended to every time ``opener.open`` is invoked. The
    opener returns a canned 200 response so ``fetch_pem`` completes
    normally.
    """
    captured: list[urllib.request.Request] = []

    def fake_open(request: urllib.request.Request, timeout: float) -> MagicMock:
        captured.append(request)
        return _make_mock_response(b"ok")

    opener = MagicMock()
    opener.open.side_effect = fake_open
    return opener, captured


def test_outgoing_request_carries_fixed_user_agent() -> None:
    """The outbound request sets ``User-Agent`` to ``_USER_AGENT``."""
    opener, captured = _capture_request()

    with patch("urllib.request.build_opener", return_value=opener):
        fetch_pem(_VALID_URL)

    assert len(captured) == 1
    request = captured[0]
    assert request.get_header("User-agent") == _USER_AGENT


def test_outgoing_request_has_no_caller_influenced_headers() -> None:
    """Only ``User-Agent`` appears among caller-visible request headers.

    ``Request.header_items()`` returns the headers set on the object at
    construction time — not the ones ``urllib`` adds at open-time
    (``Host``, ``Accept-Encoding``, etc., which are a function of the
    URL and the runtime, not the caller). Asserting the caller-visible
    set is exactly ``{"User-Agent": _USER_AGENT}`` pins the surface we
    care about.
    """
    opener, captured = _capture_request()

    with patch("urllib.request.build_opener", return_value=opener):
        fetch_pem(_VALID_URL)

    request = captured[0]
    items = request.header_items()
    # Keys as stored by urllib (first letter capitalized, rest lowercase).
    assert items == [("User-agent", _USER_AGENT)]


def test_outgoing_request_uses_get_method() -> None:
    """The outbound request method is ``GET`` — no verb confusion."""
    opener, captured = _capture_request()

    with patch("urllib.request.build_opener", return_value=opener):
        fetch_pem(_VALID_URL)

    request = captured[0]
    assert request.get_method() == "GET"


def test_outgoing_request_targets_exact_url() -> None:
    """The outbound request URL is byte-identical to the input URL."""
    opener, captured = _capture_request()

    with patch("urllib.request.build_opener", return_value=opener):
        fetch_pem(_VALID_URL)

    request = captured[0]
    assert request.full_url == _VALID_URL
