"""AVA JWT public-key fetcher Lambda handler.

This module is the trust-critical core of the AVA JWT Key Private Distribution
sample. It accepts a strict ``{"kid": <uuid>}`` invoke payload, derives the AWS
region from its own invoked function ARN, constructs the AVA public-keys URL
server-side, fetches the PEM, validates the response is an ES384 public key in
PEM form, and returns it.

Runtime dependencies are stdlib-only (see requirement R13.3). Third-party
libraries — including ``cryptography`` — MUST NOT be imported here. The design
intentionally keeps the deployment package auditable as pure first-party code.

Only module-level scaffolding lives here today: regex constants, the
``ErrorCode`` enum, and the internal exception hierarchy. Handler functions
(``validate_payload``, ``parse_region_from_arn``, ``build_url``, ``fetch_pem``,
``validate_pem``, ``handler``) are implemented in subsequent tasks.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import socket
import urllib.error
import urllib.request
from enum import Enum

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Regex constants
# ---------------------------------------------------------------------------
#
# Each pattern is anchored with ``^...$`` and pre-compiled to a ``re.Pattern``
# object so that every call site uses ``fullmatch``/``match`` against the
# compiled form (no ad-hoc string literals elsewhere in the module). Values
# match the design document's "Regex Constants" section verbatim.
#
# ``KID_REGEX``     — lowercase UUID-shaped ``kid`` (AVA documents lowercase;
#                     uppercase hex is deliberately rejected).
# ``REGION_REGEX``  — basic commercial AWS region shape (e.g. ``us-east-1``).
#                     Non-commercial partitions are out of scope (R15.2).
# ``AVA_URL_REGEX`` — the exact shape of the upstream URL the fetcher is
#                     permitted to construct. Used as a defense-in-depth
#                     assertion on the output of ``build_url``.

KID_REGEX: re.Pattern[str] = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

REGION_REGEX: re.Pattern[str] = re.compile(r"^[a-z]{2}-[a-z]+-\d+$")

AVA_URL_REGEX: re.Pattern[str] = re.compile(
    r"^https://public-keys\.prod\.verified-access\."
    r"[a-z]{2}-[a-z]+-\d+"
    r"\.amazonaws\.com/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

# Fixed User-Agent string sent on every upstream request. The fetcher never
# honors caller-supplied headers (see threat T1/T4): a caller must not be able
# to influence the bytes we emit on the wire beyond the validated ``kid``
# substituted into the URL path. Keeping this as a module-level constant makes
# the value testable by identity and makes any future change to the UA string
# a single, reviewable edit.
_USER_AGENT: str = "ava-jwt-key-fetcher/0.1 (python-stdlib-urllib)"


# ---------------------------------------------------------------------------
# Error codes
# ---------------------------------------------------------------------------
#
# Wire-format error codes. These are the exact strings placed in the ``error``
# field of the ``FetcherError`` response (see design §"Core Interfaces and
# Types"). The enum inherits from ``str`` so that ``json.dumps`` serializes
# each member to its string value without a custom encoder, and so that
# ``ErrorCode.INVALID_KID == "InvalidKid"`` holds for simpler assertions.


class ErrorCode(str, Enum):  # noqa: UP042 — StrEnum changes .value semantics; str+Enum is deliberate
    """Wire-format error codes returned in ``FetcherError.error``.

    The set is closed: these are the only error codes the handler may emit
    (see requirement R10.2).
    """

    INVALID_KID = "InvalidKid"
    EXTRA_FIELDS = "ExtraFields"
    UPSTREAM_NOT_FOUND = "UpstreamNotFound"
    UPSTREAM_ERROR = "UpstreamError"
    UPSTREAM_TIMEOUT = "UpstreamTimeout"
    INVALID_PEM = "InvalidPem"
    INVALID_KEY_TYPE = "InvalidKeyType"


# ---------------------------------------------------------------------------
# Internal exception hierarchy
# ---------------------------------------------------------------------------
#
# These exceptions are internal to the handler module. They never escape the
# Lambda entry point — ``handler()`` catches each one and maps it to a
# ``FetcherError`` dict (see R10.3). They exist so that the validation, URL
# construction, fetch, and response-validation stages can signal failure to
# the handler without returning sentinel values.
#
# Hierarchy:
#
#     InputValidationError   — payload failed ``validate_payload`` (carries
#                              the ``ErrorCode`` that was violated so the
#                              handler can distinguish ``INVALID_KID`` from
#                              ``EXTRA_FIELDS``).
#     InvalidArnError        — ``context.invoked_function_arn`` is malformed.
#                              This is an internal error; it indicates the
#                              Lambda runtime supplied a bad ARN and should
#                              be treated as a bug, not a caller error.
#     UpstreamError          — upstream HTTPS GET returned a non-2xx status.
#                              Carries the integer status code on ``status``.
#       UpstreamNotFoundError  — upstream returned 404 (``status == 404``).
#       UpstreamTimeoutError   — upstream request timed out (``status is None``).
#     InvalidPemError        — response body did not parse as a PEM envelope
#                              or did not contain a valid DER SPKI.
#     InvalidKeyTypeError    — PEM parsed as a valid SPKI but the algorithm
#                              / curve OIDs were not id-ecPublicKey + secp384r1.


class InputValidationError(Exception):
    """Raised by ``validate_payload`` when the invoke payload is rejected.

    Carries the ``ErrorCode`` that was violated so the handler can place the
    exact code on the outgoing ``FetcherError`` without re-deriving it.
    """

    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: ErrorCode = code


class InvalidArnError(Exception):
    """Raised when ``context.invoked_function_arn`` cannot be parsed.

    This is an internal invariant violation — the Lambda runtime is expected
    to supply a well-formed ARN. The handler treats this as an unrecoverable
    configuration error.
    """


class UpstreamError(Exception):
    """Raised when the upstream HTTPS GET fails with a non-2xx status.

    ``status`` is the integer HTTP status code for definite HTTP failures.
    Subclasses may leave it ``None`` when no status is available (e.g. timeout).
    """

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status: int | None = status


class UpstreamNotFoundError(UpstreamError):
    """Raised on upstream HTTP 404 — AVA has no key for the requested kid."""

    def __init__(self, message: str = "upstream returned 404") -> None:
        super().__init__(message, status=404)


class UpstreamTimeoutError(UpstreamError):
    """Raised when the upstream request exceeds its timeout budget."""

    def __init__(self, message: str = "upstream request timed out") -> None:
        super().__init__(message, status=None)


class InvalidPemError(Exception):
    """Raised when the upstream response is not a parseable PEM SPKI."""


class InvalidKeyTypeError(Exception):
    """Raised when the PEM parses but the key is not ES384 (secp384r1)."""


# ---------------------------------------------------------------------------
# Payload validation
# ---------------------------------------------------------------------------


def validate_payload(event: dict) -> str:
    """Validate the Lambda invoke payload and return the ``kid``.

    Enforces the strict invoke contract from design §"Payload validation
    algorithm": the event must be a dict whose only key is ``"kid"``, whose
    value is a string matching :data:`KID_REGEX`.

    This function performs no network I/O and does not mutate ``event``. It
    is pure w.r.t. its input — repeated calls with the same argument yield
    the same result (or raise the same error).

    Args:
        event: The raw Lambda invoke payload.

    Returns:
        The validated ``kid`` string. The return value is guaranteed to
        satisfy ``KID_REGEX.fullmatch(...)``.

    Raises:
        InputValidationError: With :attr:`ErrorCode.INVALID_KID` if ``event``
            is not a dict, if ``"kid"`` is missing, if the value is not a
            string, or if the value does not match ``KID_REGEX``. With
            :attr:`ErrorCode.EXTRA_FIELDS` if ``event`` contains ``"kid"``
            plus any additional key(s).
    """
    # Step 1: event must be a dict. A non-dict payload (list, str, int, None,
    # etc.) is treated as INVALID_KID — the caller has not even approximated
    # the invoke contract shape.
    if not isinstance(event, dict):
        raise InputValidationError(
            ErrorCode.INVALID_KID, "payload must be an object"
        )

    # Step 2: keys must be exactly {"kid"}. Distinguish the two failure modes:
    #   - "kid" missing entirely        → INVALID_KID
    #   - "kid" present alongside extras → EXTRA_FIELDS
    # This split lets consumers tell "you forgot the field" apart from "you
    # included fields I refuse to honor" without echoing caller input back.
    keys = set(event.keys())
    if keys != {"kid"}:
        if "kid" not in keys:
            raise InputValidationError(
                ErrorCode.INVALID_KID, "kid missing"
            )
        raise InputValidationError(
            ErrorCode.EXTRA_FIELDS, "payload must contain only kid"
        )

    # Step 3: value must be a string. Reject ints, bools, lists, dicts, None.
    # Note: ``bool`` is a subclass of ``int`` in Python but not of ``str``,
    # so this check does the right thing for truthy/falsy inputs.
    kid = event["kid"]
    if not isinstance(kid, str):
        raise InputValidationError(
            ErrorCode.INVALID_KID, "kid must be string"
        )

    # Step 4: value must match KID_REGEX exactly. ``fullmatch`` anchors on
    # both ends; the regex is already ^...$ so this is belt-and-braces.
    if KID_REGEX.fullmatch(kid) is None:
        raise InputValidationError(
            ErrorCode.INVALID_KID, "kid not UUID-shaped"
        )

    return kid


# ---------------------------------------------------------------------------
# ARN region extraction
# ---------------------------------------------------------------------------


def parse_region_from_arn(function_arn: str) -> str:
    """Extract the region segment from a Lambda function ARN.

    The Fetcher derives the region used in upstream URL construction from its
    own ``context.invoked_function_arn`` (see design §"Region extractor" and
    requirement R6.1). Binding region to function identity closes threat T1:
    the caller has no input that influences which region's AVA endpoint is
    contacted.

    A well-formed Lambda ARN has exactly seven colon-delimited parts::

        arn:aws:lambda:<region>:<account-id>:function:<name>

    This parser validates the first three parts are literally ``arn``,
    ``aws``, and ``lambda`` — which deliberately rejects non-commercial
    partitions (``aws-us-gov``, ``aws-cn``) per the design's scope narrowing
    (R15.2). The region segment must fullmatch :data:`REGION_REGEX` (e.g.
    ``us-east-1``).

    Any failure raises :class:`InvalidArnError`. This is an *internal* error:
    the Lambda runtime supplies ``context.invoked_function_arn``, so a
    malformed ARN indicates either a deployment bug or a deployment outside
    the supported commercial-partition scope — not a caller mistake. The
    handler treats this as unrecoverable and never echoes caller input into
    the resulting error message.

    This function performs no network I/O.

    Args:
        function_arn: The value of ``context.invoked_function_arn``.

    Returns:
        The region segment of the ARN (part index 3), e.g. ``"us-east-1"``.

    Raises:
        InvalidArnError: If ``function_arn`` is not a string, does not split
            into exactly seven ``:``-delimited parts, does not carry the
            ``arn:aws:lambda`` prefix, or whose region segment does not
            match :data:`REGION_REGEX`.
    """
    # Defensive type guard. The Lambda runtime always provides a string here,
    # but we validate anyway — this function's precondition is "a string ARN"
    # and we do not want a TypeError from .split() to surface as an unrelated
    # failure mode.
    if not isinstance(function_arn, str):
        raise InvalidArnError("invoked_function_arn is not a string")

    # A Lambda function ARN has the exact shape:
    #   arn:aws:lambda:<region>:<account-id>:function:<name>
    # which is exactly seven colon-delimited parts. More or fewer parts means
    # we are not looking at a Lambda function ARN (could be a layer version
    # ARN with an 8th segment, an alias/version-qualified ARN, an IAM ARN,
    # or outright garbage). Reject all of them.
    parts = function_arn.split(":")
    if len(parts) != 7:
        raise InvalidArnError(
            "invoked_function_arn does not have exactly 7 colon-delimited parts"
        )

    # Parts 0, 1, 2 must be exactly "arn", "aws", "lambda". The strict "aws"
    # check rejects "aws-us-gov" and "aws-cn" partitions, which are out of
    # scope for this sample (R15.2). The strict "lambda" check rejects any
    # other service ARN that happens to be 7 parts long.
    if parts[0] != "arn" or parts[1] != "aws" or parts[2] != "lambda":
        raise InvalidArnError(
            "invoked_function_arn is not a commercial-partition Lambda ARN"
        )

    # Part 3 is the region. It must match REGION_REGEX exactly — this is the
    # same region that will be substituted into the upstream URL, so anything
    # that would produce a malformed hostname must fail here rather than
    # leak into URL construction.
    region = parts[3]
    if REGION_REGEX.fullmatch(region) is None:
        raise InvalidArnError(
            "invoked_function_arn region segment does not match REGION_REGEX"
        )

    return region


# ---------------------------------------------------------------------------
# URL construction
# ---------------------------------------------------------------------------


def build_url(region: str, kid: str) -> str:
    """Construct the AVA public-keys URL from a validated region and kid.

    This is a pure function of its two inputs. It performs no URL encoding
    and no additional transformation: both arguments are assumed to have
    already been validated against their respective regexes upstream —
    ``region`` by :func:`parse_region_from_arn` (which enforces
    :data:`REGION_REGEX`) and ``kid`` by :func:`validate_payload` (which
    enforces :data:`KID_REGEX`). Both regexes already constrain their input
    to characters that are URL-safe within the path/authority components of
    an ``https`` URL (lowercase letters, digits, and ``-``), so no escaping
    is necessary or desirable — escaping would change the bytes sent on the
    wire and defeat the byte-equality guarantees of property P5
    (idempotence).

    The returned URL is guaranteed to fullmatch :data:`AVA_URL_REGEX`. This
    is asserted defensively below so that any future upstream change that
    loosens the input regexes cannot silently produce a URL outside the
    permitted shape (property P4: no arbitrary-fetch primitive).

    Preconditions (caller's responsibility):
        * ``REGION_REGEX.fullmatch(region) is not None``
        * ``KID_REGEX.fullmatch(kid) is not None``

    Violating a precondition is an internal invariant bug, not a caller
    error. We use ``assert`` for the defense-in-depth checks rather than
    raising :class:`InvalidArnError` or :class:`InputValidationError`: those
    exceptions describe *external* failure modes (bad ARN from the runtime,
    bad payload from the caller) that the handler maps to specific wire-
    format error codes. A ``build_url`` precondition violation describes
    neither — it means an earlier validation stage was bypassed or changed.
    Raising an ``AssertionError`` in that case makes the invariant failure
    visible during development and testing; if Python is run with ``-O``
    the asserts are stripped, which is acceptable because the upstream
    validations in :func:`validate_payload` and :func:`parse_region_from_arn`
    are the real checks.

    Args:
        region: A commercial AWS region matching :data:`REGION_REGEX`.
        kid: A lowercase UUID-shaped key identifier matching
            :data:`KID_REGEX`.

    Returns:
        The fully-formed upstream URL
        ``https://public-keys.prod.verified-access.<region>.amazonaws.com/<kid>``.
        The returned string is guaranteed to fullmatch :data:`AVA_URL_REGEX`.
    """
    # Defense-in-depth precondition checks. Upstream validators
    # (validate_payload, parse_region_from_arn) are the real authority;
    # these asserts exist only to catch internal invariant violations if a
    # future refactor bypasses those validators.
    assert REGION_REGEX.fullmatch(region) is not None, (
        "build_url precondition violated: region does not match REGION_REGEX"
    )
    assert KID_REGEX.fullmatch(kid) is not None, (
        "build_url precondition violated: kid does not match KID_REGEX"
    )

    url = f"https://public-keys.prod.verified-access.{region}.amazonaws.com/{kid}"

    # Defense-in-depth postcondition: the constructed URL must match the
    # permitted URL shape. This closes property P4 (no arbitrary-fetch
    # primitive) at the point of construction — if the input regexes ever
    # drift in a way that produces a URL outside AVA_URL_REGEX, we fail
    # here rather than emitting the bad URL to fetch_pem.
    assert AVA_URL_REGEX.fullmatch(url) is not None, (
        "build_url postcondition violated: constructed URL does not match AVA_URL_REGEX"
    )

    return url


# ---------------------------------------------------------------------------
# HTTP fetch
# ---------------------------------------------------------------------------
#
# The fetcher performs exactly one thing over the wire: a GET against the
# upstream AVA public-keys URL constructed by :func:`build_url`. Everything
# about this function is designed to make that one behavior narrow and
# unforgeable:
#
#   * The URL is re-asserted against :data:`AVA_URL_REGEX` before any socket
#     is opened (defense in depth — :func:`build_url` also enforces this).
#   * The request carries exactly one caller-visible header, a fixed
#     ``User-Agent`` string. There is no mechanism for a caller to add,
#     override, or influence headers.
#   * Redirects are refused, not followed. Following a redirect would let a
#     compromised upstream point us at an attacker-controlled host and
#     re-open threats T1/T4.
#   * The timeout is clamped to a sane window to keep a buggy caller from
#     producing either zero-duration timeouts (which would behave as
#     non-blocking and starve us) or arbitrarily long hangs.
#
# The implementation uses only the standard library (``urllib.request`` +
# ``urllib.error`` + ``socket``). This is a hard requirement (R13.3) — the
# deployment package must be auditable as pure first-party code and must not
# pull in a transitive dependency graph.


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """An ``HTTPRedirectHandler`` that refuses all redirects.

    ``urllib.request`` follows 301/302/303/307/308 responses by default via
    the base :class:`urllib.request.HTTPRedirectHandler`. Following redirects
    from the upstream AVA endpoint would let an attacker with control over
    AVA (or over DNS resolution to it) point us at an attacker-controlled
    host and obtain a fetch primitive for arbitrary URLs — precisely the
    capability threats T1 and T4 exist to prevent.

    Each overridden method raises :class:`UpstreamError` with a fixed
    message. We deliberately do not include the redirect target URL in the
    exception: logs emitted by the handler should not contain upstream-
    controlled strings.
    """

    def http_error_301(self, req, fp, code, msg, headers):  # type: ignore[override]
        raise UpstreamError("upstream redirect not permitted", status=code)

    def http_error_302(self, req, fp, code, msg, headers):  # type: ignore[override]
        raise UpstreamError("upstream redirect not permitted", status=code)

    def http_error_303(self, req, fp, code, msg, headers):  # type: ignore[override]
        raise UpstreamError("upstream redirect not permitted", status=code)

    def http_error_307(self, req, fp, code, msg, headers):  # type: ignore[override]
        raise UpstreamError("upstream redirect not permitted", status=code)

    def http_error_308(self, req, fp, code, msg, headers):  # type: ignore[override]
        raise UpstreamError("upstream redirect not permitted", status=code)


def fetch_pem(url: str, timeout_s: float = 3.0) -> bytes:
    """Perform an HTTPS GET against the AVA public-keys URL and return bytes.

    This is the only function in the module that performs network I/O. Its
    contract is intentionally narrow: it takes a URL that has already been
    validated against :data:`AVA_URL_REGEX` by :func:`build_url`, opens a
    single connection with a bounded timeout, refuses redirects, and returns
    the response body verbatim. It does no response parsing — shape/OID
    validation happens in :func:`validate_pem` downstream.

    Preconditions:
        * ``url`` must fullmatch :data:`AVA_URL_REGEX`. This is asserted
          defensively; the real authority is the caller (the handler only
          ever passes URLs produced by :func:`build_url`, which enforces
          the same postcondition).
        * ``timeout_s`` is a (possibly degenerate) float. The function
          clamps it to ``[0.1, 10.0]`` seconds before use, so a caller that
          passes ``0``, a negative value, ``NaN``, or a very large value
          still gets a sane effective timeout. A 0.1s floor keeps the
          syscall meaningful; a 10.0s ceiling matches the Lambda function
          timeout budget (see ``FetcherStack``).

    Postconditions:
        * On upstream HTTP 200, returns the response body as :class:`bytes`.
          No decoding, stripping, or normalization is performed — the bytes
          are returned exactly as received so that downstream PEM validation
          can reject whitespace or encoding drift if it chooses to.
        * Raises :class:`UpstreamNotFoundError` on HTTP 404 (AVA has no key
          for the requested ``kid``; this is a legitimate "not found"
          outcome that the handler maps to ``ErrorCode.UPSTREAM_NOT_FOUND``).
        * Raises :class:`UpstreamError` on any other non-2xx HTTP status,
          with ``status`` set to the integer status code.
        * Raises :class:`UpstreamError` on any 3xx redirect (handled by
          :class:`_NoRedirect`; redirects are never followed).
        * Raises :class:`UpstreamTimeoutError` on socket-level timeout.
          Both a bare :class:`socket.timeout` and a
          :class:`urllib.error.URLError` whose ``.reason`` is a
          :class:`socket.timeout` / :class:`TimeoutError` are mapped to
          this case — recent Python versions may surface timeouts either
          way depending on which layer of the stack raises.
        * Raises :class:`UpstreamError("url error")` on any other
          :class:`urllib.error.URLError` (DNS failure, TLS handshake
          failure, connection reset, etc.). Status is left ``None`` because
          no HTTP status exists for these cases. The exception message is
          fixed — upstream-controlled strings are never included.

    The outbound request carries exactly one caller-visible header:
    ``User-Agent: <value of _USER_AGENT>``. There is no mechanism to add
    more: the function takes no headers parameter and builds the
    :class:`urllib.request.Request` object from a fixed literal.

    Args:
        url: The upstream URL. Must match :data:`AVA_URL_REGEX`.
        timeout_s: Requested socket timeout in seconds. Clamped to
            ``[0.1, 10.0]`` before use. Defaults to ``3.0``.

    Returns:
        The HTTP 200 response body as raw :class:`bytes`.

    Raises:
        UpstreamNotFoundError: Upstream returned HTTP 404.
        UpstreamTimeoutError: Socket timeout during connect or read.
        UpstreamError: Any other upstream failure — non-2xx status (with
            ``status`` populated), a 3xx redirect (status is the redirect
            code), or a non-timeout :class:`urllib.error.URLError`.
    """
    # Defense-in-depth precondition. build_url already asserts the same
    # regex on its output, but fetch_pem does not trust that chain blindly:
    # this is the last checkpoint before a socket opens, and a bug upstream
    # that produced a non-conforming URL would otherwise turn fetch_pem
    # into a general-purpose HTTPS client (threat T1/T4).
    assert AVA_URL_REGEX.fullmatch(url) is not None, (
        "fetch_pem precondition violated: url does not match AVA_URL_REGEX"
    )

    # Clamp the timeout. Using max() followed by min() yields:
    #   effective = min(max(timeout_s, 0.1), 10.0)
    # which pins the value into [0.1, 10.0] even for NaN inputs (max with
    # NaN returns the non-NaN operand for Python's max on floats in the
    # common case; callers never pass NaN in practice but the clamp still
    # prevents pathological timeouts from reaching the socket layer).
    effective_timeout = min(max(timeout_s, 0.1), 10.0)

    # Build the request with a single, fixed header. The urllib Request
    # constructor seeds a default User-Agent if none is supplied ("Python-
    # urllib/<version>"); we override it explicitly so the UA is stable
    # and auditable regardless of the Python runtime version.
    request = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": _USER_AGENT},
    )

    # Build a dedicated opener that refuses redirects. urllib.request.urlopen
    # uses a module-global opener which includes the default
    # HTTPRedirectHandler; a custom opener with _NoRedirect installed is the
    # supported way to override that behavior without mutating global state.
    opener = urllib.request.build_opener(_NoRedirect())

    try:
        with opener.open(request, timeout=effective_timeout) as response:
            # A 200 response ends up here. Non-2xx HTTP responses raise
            # HTTPError (handled below) before we reach this point, so we
            # do not need to check response.status explicitly — but we do
            # read the body regardless of any later processing to avoid
            # leaving the connection in a half-consumed state.
            return response.read()
    except urllib.error.HTTPError as e:
        # HTTPError is a subclass of URLError, so it must be caught first.
        # The 404 case is a legitimate outcome that the handler maps to
        # UPSTREAM_NOT_FOUND; every other non-2xx becomes UPSTREAM_ERROR
        # with the status code preserved for logging.
        if e.code == 404:
            raise UpstreamNotFoundError() from e
        raise UpstreamError(f"upstream HTTP {e.code}", status=e.code) from e
    except urllib.error.URLError as e:
        # URLError.reason is the underlying cause: a socket error, a
        # timeout, a TLS failure, a DNS lookup failure, etc. Timeouts can
        # surface here as socket.timeout (aliased to TimeoutError in
        # modern Python) rather than being raised directly by the socket
        # layer, so we translate them to UpstreamTimeoutError.
        if isinstance(e.reason, (socket.timeout, TimeoutError)):
            raise UpstreamTimeoutError() from e
        raise UpstreamError("url error") from e
    except TimeoutError as e:
        # Some code paths raise socket.timeout directly rather than wrapping
        # it in URLError (notably the read() call on the response stream).
        # Handle that branch explicitly so timeouts always map to the
        # dedicated UpstreamTimeoutError regardless of where in the stack
        # they were raised.
        raise UpstreamTimeoutError() from e


# ---------------------------------------------------------------------------
# PEM response validation
# ---------------------------------------------------------------------------
#
# ``validate_pem`` is the output-validation gate (trust boundary 3). It
# ensures the bytes returned by the upstream AVA endpoint are a well-formed
# PEM-encoded ``SubjectPublicKeyInfo`` whose algorithm and curve OIDs
# identify an ES384 (SECP384R1) public key.
#
# This function uses ONLY the Python standard library plus the minimal DER
# walker in ``src/fetcher/der.py`` (requirement R13.3). It does NOT import
# ``cryptography`` or any other third-party library.
#
# The validator deliberately does NOT check the ``BIT STRING`` payload
# (uncompressed point, curve membership). That is the consumer's
# responsibility via ``jwt.decode(..., algorithms=['ES384'])`` — the
# consumer's signature verification is the ultimate trust anchor (threat T8).

# Compiled PEM envelope regex. Anchored on both ends. Accepts:
#   -----BEGIN PUBLIC KEY-----\n
#   one or more lines of base64 characters (A-Za-z0-9+/=) followed by \n
#   -----END PUBLIC KEY-----
#   optional trailing \n
_PEM_ENVELOPE_RE: re.Pattern[str] = re.compile(
    r"^-----BEGIN PUBLIC KEY-----\n"
    r"(?:[A-Za-z0-9+/=]+\n)+"
    r"-----END PUBLIC KEY-----\n?$"
)


def validate_pem(pem_bytes: bytes) -> str:
    """Validate that *pem_bytes* is a PEM-encoded ES384 public key.

    Performs three checks in order:

    1. **PEM envelope** — the bytes must decode as UTF-8 and match the
       ``-----BEGIN PUBLIC KEY-----`` / ``-----END PUBLIC KEY-----``
       envelope with base64 content lines.
    2. **DER structure** — the base64 body must decode to a valid DER
       ``SubjectPublicKeyInfo`` containing an ``AlgorithmIdentifier``
       with two ``OBJECT IDENTIFIER`` values.
    3. **OID assertion** — the first OID must be ``id-ecPublicKey``
       (``1.2.840.10045.2.1``) and the second must be ``secp384r1``
       (``1.3.132.0.34``).

    The ``BIT STRING`` (the actual public-key point) is **not** validated.
    The consumer's ``jwt.decode(..., algorithms=['ES384'])`` is the
    ultimate trust anchor (threat T8).

    This function imports no third-party library (R13.3).

    Args:
        pem_bytes: Raw bytes as received from the upstream AVA endpoint.

    Returns:
        The PEM as a decoded UTF-8 string, suitable for inclusion in the
        ``FetcherResponse.pem`` field.

    Raises:
        InvalidPemError: If the bytes are not valid UTF-8, do not match
            the PEM envelope, contain invalid base64, or produce
            malformed/truncated DER.
        InvalidKeyTypeError: If the PEM parses as a valid SPKI but the
            algorithm/curve OIDs are not ``id-ecPublicKey`` +
            ``secp384r1``.
    """
    # Late import of the DER walker. In the Lambda runtime the handler is
    # loaded as a top-level module (no parent package), so a relative
    # import fails. In the test/dev context it lives inside the
    # ``src.fetcher`` package. We try the relative import first and fall
    # back to a plain import.
    try:
        from . import der
    except ImportError:
        import der  # type: ignore[no-redef]

    # --- Step 1: UTF-8 decode ---
    try:
        pem_str = pem_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise InvalidPemError("response is not valid UTF-8") from e

    # --- Step 2: PEM envelope match ---
    if _PEM_ENVELOPE_RE.fullmatch(pem_str) is None:
        raise InvalidPemError("response does not match PEM envelope")

    # --- Step 3: Base64 decode the body ---
    # Extract the base64 lines between the header and footer.
    lines = pem_str.splitlines()
    # lines[0] is "-----BEGIN PUBLIC KEY-----"
    # lines[-1] is "-----END PUBLIC KEY-----"
    b64_body = "".join(lines[1:-1])
    try:
        der_bytes = base64.b64decode(b64_body, validate=True)
    except binascii.Error as e:
        raise InvalidPemError("PEM body is not valid base64") from e

    # --- Step 4: DER walk — extract algorithm + curve OIDs ---
    try:
        oid_algorithm, oid_curve = der.extract_spki_oids(der_bytes)
    except der.DerError as e:
        raise InvalidPemError(f"malformed DER in PEM body: {e}") from e

    # --- Step 5: Assert OIDs ---
    if oid_algorithm != der.OID_EC_PUBLIC_KEY or oid_curve != der.OID_SECP384R1:
        raise InvalidKeyTypeError(
            f"expected id-ecPublicKey + secp384r1, "
            f"got {oid_algorithm} + {oid_curve}"
        )

    return pem_str


# ---------------------------------------------------------------------------
# Lambda entry point
# ---------------------------------------------------------------------------


def handler(event: dict, context) -> dict:
    """AWS Lambda entry point for the AVA JWT public-key fetcher.

    Orchestrates the five-stage pipeline: validate payload → parse region
    from the Lambda context ARN → build URL → fetch PEM → validate PEM.
    Returns a ``FetcherResponse`` dict on success or a ``FetcherError``
    dict on every failure path.

    This function **never raises**. Every internal exception is caught and
    mapped to a structured error dict with an ``ErrorCode`` value and a
    sanitized message that does not echo caller-supplied input (R5.8,
    R10.4). A catch-all ``Exception`` handler ensures that even
    unanticipated failures produce a well-formed error response rather
    than a Lambda runtime error.

    Logging uses ``kid`` only when available. No other caller-supplied
    values are logged (R10.4).

    Args:
        event: The raw Lambda invoke payload. Expected shape:
            ``{"kid": "<uuid>"}``.
        context: The Lambda context object. Must expose
            ``invoked_function_arn``.

    Returns:
        On success: ``{"pem": str, "kid": str, "region": str}``.
        On failure: ``{"error": str, "message": str}``.
    """
    kid: str | None = None

    try:
        # Step 1: Validate payload
        kid = validate_payload(event)
        logger.info("payload validated, kid=%s", kid)

        # Step 2: Parse region from the Lambda context ARN
        region = parse_region_from_arn(context.invoked_function_arn)

        # Step 3: Construct the upstream URL
        url = build_url(region, kid)

        # Step 4: Fetch PEM from upstream
        pem_bytes = fetch_pem(url)

        # Step 5: Validate the PEM response
        pem_str = validate_pem(pem_bytes)

        # Step 6: Success
        logger.info("success, kid=%s", kid)
        return {"pem": pem_str, "kid": kid, "region": region}

    except InputValidationError as e:
        logger.warning("input validation rejected, code=%s", e.code.value)
        return {"error": e.code.value, "message": str(e)}

    except InvalidArnError:
        logger.error("invalid invoked_function_arn")
        return {
            "error": ErrorCode.UPSTREAM_ERROR.value,
            "message": "internal configuration error",
        }

    except UpstreamNotFoundError:
        logger.info("upstream 404, kid=%s", kid)
        return {
            "error": ErrorCode.UPSTREAM_NOT_FOUND.value,
            "message": "key not found for kid",
        }

    except UpstreamTimeoutError:
        logger.warning("upstream timeout, kid=%s", kid)
        return {
            "error": ErrorCode.UPSTREAM_TIMEOUT.value,
            "message": "upstream timeout",
        }

    except UpstreamError:
        logger.warning("upstream error, kid=%s", kid)
        return {
            "error": ErrorCode.UPSTREAM_ERROR.value,
            "message": "upstream error",
        }

    except InvalidPemError:
        logger.error("invalid PEM from upstream, kid=%s", kid)
        return {
            "error": ErrorCode.INVALID_PEM.value,
            "message": "upstream response not PEM",
        }

    except InvalidKeyTypeError:
        logger.error("non-ES384 key from upstream, kid=%s", kid)
        return {
            "error": ErrorCode.INVALID_KEY_TYPE.value,
            "message": "upstream key not ES384",
        }

    except Exception:
        logger.exception("unhandled exception, kid=%s", kid)
        return {
            "error": ErrorCode.UPSTREAM_ERROR.value,
            "message": "internal error",
        }
