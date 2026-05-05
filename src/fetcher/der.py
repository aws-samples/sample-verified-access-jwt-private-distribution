"""Minimal DER tag/length/value walker for SubjectPublicKeyInfo inspection.

This module exists so that ``validate_pem`` in ``handler.py`` can assert the
two OIDs inside a DER-encoded ``SubjectPublicKeyInfo`` structure without
importing any third-party library (requirement R13.3).

Only the subset of ASN.1 DER needed for ``SubjectPublicKeyInfo`` is handled:

* ``SEQUENCE`` (tag 0x30)
* ``OBJECT IDENTIFIER`` (tag 0x06)
* ``BIT STRING`` (tag 0x03)

Indefinite-length encoding is rejected — it is not used by conforming
``SubjectPublicKeyInfo`` encodings and accepting it would complicate the
walker for no benefit.

The walker does **not** validate the ``BIT STRING`` payload (the actual
public-key point). That validation is the consumer's responsibility via
``jwt.decode(..., algorithms=['ES384'])`` (threat T8).
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# OID constants
# ---------------------------------------------------------------------------

OID_EC_PUBLIC_KEY: str = "1.2.840.10045.2.1"
"""id-ecPublicKey — the algorithm OID for elliptic-curve public keys."""

OID_SECP384R1: str = "1.3.132.0.34"
"""secp384r1 — the named-curve OID for the P-384 curve used by ES384."""

# ---------------------------------------------------------------------------
# ASN.1 DER tags we care about
# ---------------------------------------------------------------------------

_TAG_SEQUENCE: int = 0x30
_TAG_OBJECT_IDENTIFIER: int = 0x06
_TAG_BIT_STRING: int = 0x03


# ---------------------------------------------------------------------------
# DER parsing helpers
# ---------------------------------------------------------------------------


class DerError(Exception):
    """Raised on any malformed or unsupported DER encoding."""


def _read_tag(data: bytes, offset: int) -> tuple[int, int]:
    """Read a single-byte DER tag at *offset*.

    Returns ``(tag, new_offset)``.

    Raises :class:`DerError` if the data is truncated.
    """
    if offset >= len(data):
        raise DerError("truncated: no tag byte")
    return data[offset], offset + 1


def _read_length(data: bytes, offset: int) -> tuple[int, int]:
    """Read a DER definite-length field at *offset*.

    Returns ``(length, new_offset)`` where *new_offset* points to the first
    byte of the value octets.

    Raises :class:`DerError` on:
    * truncated data
    * indefinite-length form (``0x80``) — not used by ``SubjectPublicKeyInfo``
    * long-form lengths that exceed the remaining data
    """
    if offset >= len(data):
        raise DerError("truncated: no length byte")

    first = data[offset]
    offset += 1

    if first == 0x80:
        raise DerError("indefinite-length form not supported")

    if first < 0x80:
        # Short form: the byte itself is the length.
        return first, offset

    # Long form: low 7 bits give the number of subsequent length bytes.
    num_bytes = first & 0x7F
    if num_bytes == 0:
        # 0x80 is already handled above; this guards against future drift.
        raise DerError("indefinite-length form not supported")  # pragma: no cover
    if offset + num_bytes > len(data):
        raise DerError("truncated: long-form length bytes missing")

    length = 0
    for i in range(num_bytes):
        length = (length << 8) | data[offset + i]
    offset += num_bytes

    return length, offset


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one complete TLV (tag-length-value) element.

    Returns ``(tag, value_bytes, new_offset)`` where *new_offset* points
    past the value octets.

    Raises :class:`DerError` on any truncation or encoding error.
    """
    tag, offset = _read_tag(data, offset)
    length, offset = _read_length(data, offset)

    if offset + length > len(data):
        raise DerError("truncated: value extends past end of data")

    value = data[offset : offset + length]
    return tag, value, offset + length


def _decode_oid(value: bytes) -> str:
    """Decode a DER-encoded OBJECT IDENTIFIER value to dotted-decimal string.

    The first byte encodes the first two arcs as ``40 * arc1 + arc2``.
    Subsequent arcs use base-128 encoding with the high bit as a
    continuation flag.

    Raises :class:`DerError` on malformed OID encoding.
    """
    if len(value) < 1:
        raise DerError("OID value is empty")

    first_byte = value[0]
    arcs: list[int] = [first_byte // 40, first_byte % 40]

    i = 1
    while i < len(value):
        arc = 0
        while True:
            if i >= len(value):
                raise DerError("truncated OID arc")
            byte = value[i]
            i += 1
            arc = (arc << 7) | (byte & 0x7F)
            if not (byte & 0x80):
                break
        arcs.append(arc)

    return ".".join(str(a) for a in arcs)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def extract_spki_oids(der_bytes: bytes) -> tuple[str, str]:
    """Extract the algorithm and curve OIDs from a DER ``SubjectPublicKeyInfo``.

    The expected structure is::

        SEQUENCE {                          -- outer SubjectPublicKeyInfo
            SEQUENCE {                      -- AlgorithmIdentifier
                OBJECT IDENTIFIER           -- algorithm OID (e.g. id-ecPublicKey)
                OBJECT IDENTIFIER           -- curve OID (e.g. secp384r1)
            }
            BIT STRING                      -- subjectPublicKey (not validated)
        }

    Returns ``(algorithm_oid, curve_oid)`` as dotted-decimal strings.

    Raises :class:`DerError` on any structural or encoding error.
    """
    # Outer SEQUENCE
    tag, outer_value, _ = _read_tlv(der_bytes, 0)
    if tag != _TAG_SEQUENCE:
        raise DerError(f"expected outer SEQUENCE (0x30), got 0x{tag:02x}")

    # Inner AlgorithmIdentifier SEQUENCE
    tag, algo_value, inner_offset = _read_tlv(outer_value, 0)
    if tag != _TAG_SEQUENCE:
        raise DerError(f"expected AlgorithmIdentifier SEQUENCE (0x30), got 0x{tag:02x}")

    # First OID inside AlgorithmIdentifier
    tag, oid1_value, oid_offset = _read_tlv(algo_value, 0)
    if tag != _TAG_OBJECT_IDENTIFIER:
        raise DerError(f"expected OBJECT IDENTIFIER (0x06), got 0x{tag:02x}")
    oid1 = _decode_oid(oid1_value)

    # Second OID inside AlgorithmIdentifier (curve parameter)
    tag, oid2_value, _ = _read_tlv(algo_value, oid_offset)
    if tag != _TAG_OBJECT_IDENTIFIER:
        raise DerError(f"expected OBJECT IDENTIFIER (0x06), got 0x{tag:02x}")
    oid2 = _decode_oid(oid2_value)

    return oid1, oid2
