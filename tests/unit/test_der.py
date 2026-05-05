"""Unit tests for :mod:`src.fetcher.der` — the minimal DER TLV walker.

Validates: Requirements R8.5, R8.6, R8.7.

The DER walker exists so that ``validate_pem`` can assert the two OIDs
inside a ``SubjectPublicKeyInfo`` without importing any third-party
library. These tests exercise the walker directly with hand-crafted TLV
fixtures to verify correct parsing of:

* Single-byte (short-form) lengths
* Multi-byte (long-form) lengths
* Truncated data (tag, length, value)
* Indefinite-length form rejection
* Wrong-tag rejection
* OID decoding (dotted-decimal)
* ``extract_spki_oids`` on well-formed and malformed inputs

No test performs network I/O.
"""

from __future__ import annotations

import pytest

from src.fetcher.der import (
    _TAG_BIT_STRING,
    _TAG_OBJECT_IDENTIFIER,
    _TAG_SEQUENCE,
    OID_EC_PUBLIC_KEY,
    OID_SECP384R1,
    DerError,
    _decode_oid,
    _read_length,
    _read_tag,
    _read_tlv,
    extract_spki_oids,
)

# -----------------------------------------------------------------------
# _read_tag
# -----------------------------------------------------------------------


class TestReadTag:
    """Tests for ``_read_tag``."""

    def test_reads_sequence_tag(self) -> None:
        tag, offset = _read_tag(bytes([_TAG_SEQUENCE, 0x00]), 0)
        assert tag == _TAG_SEQUENCE
        assert offset == 1

    def test_reads_oid_tag(self) -> None:
        tag, offset = _read_tag(bytes([_TAG_OBJECT_IDENTIFIER, 0x03]), 0)
        assert tag == _TAG_OBJECT_IDENTIFIER
        assert offset == 1

    def test_reads_bit_string_tag(self) -> None:
        tag, offset = _read_tag(bytes([_TAG_BIT_STRING, 0x10]), 0)
        assert tag == _TAG_BIT_STRING
        assert offset == 1

    def test_reads_tag_at_nonzero_offset(self) -> None:
        data = bytes([0xFF, _TAG_SEQUENCE, 0x00])
        tag, offset = _read_tag(data, 1)
        assert tag == _TAG_SEQUENCE
        assert offset == 2

    def test_truncated_empty_data(self) -> None:
        with pytest.raises(DerError, match="truncated"):
            _read_tag(b"", 0)

    def test_truncated_offset_past_end(self) -> None:
        with pytest.raises(DerError, match="truncated"):
            _read_tag(bytes([0x30]), 1)


# -----------------------------------------------------------------------
# _read_length
# -----------------------------------------------------------------------


class TestReadLength:
    """Tests for ``_read_length``."""

    def test_short_form_zero(self) -> None:
        length, offset = _read_length(bytes([0x00]), 0)
        assert length == 0
        assert offset == 1

    def test_short_form_small(self) -> None:
        length, offset = _read_length(bytes([0x7F]), 0)
        assert length == 127
        assert offset == 1

    def test_short_form_typical(self) -> None:
        length, offset = _read_length(bytes([0x03]), 0)
        assert length == 3
        assert offset == 1

    def test_long_form_one_byte(self) -> None:
        # 0x81 means "1 subsequent byte holds the length"
        data = bytes([0x81, 0x80])  # length = 128
        length, offset = _read_length(data, 0)
        assert length == 128
        assert offset == 2

    def test_long_form_two_bytes(self) -> None:
        # 0x82 means "2 subsequent bytes hold the length"
        data = bytes([0x82, 0x01, 0x00])  # length = 256
        length, offset = _read_length(data, 0)
        assert length == 256
        assert offset == 3

    def test_long_form_large_value(self) -> None:
        # 0x82 0xFF 0xFF → length = 65535
        data = bytes([0x82, 0xFF, 0xFF])
        length, offset = _read_length(data, 0)
        assert length == 65535
        assert offset == 3

    def test_indefinite_form_rejected(self) -> None:
        with pytest.raises(DerError, match="indefinite"):
            _read_length(bytes([0x80]), 0)

    def test_truncated_no_length_byte(self) -> None:
        with pytest.raises(DerError, match="truncated"):
            _read_length(b"", 0)

    def test_truncated_long_form_missing_bytes(self) -> None:
        # 0x82 says "2 bytes follow" but only 1 is present
        with pytest.raises(DerError, match="truncated"):
            _read_length(bytes([0x82, 0x01]), 0)

    def test_at_nonzero_offset(self) -> None:
        data = bytes([0xFF, 0x05])
        length, offset = _read_length(data, 1)
        assert length == 5
        assert offset == 2


# -----------------------------------------------------------------------
# _read_tlv
# -----------------------------------------------------------------------


class TestReadTlv:
    """Tests for ``_read_tlv``."""

    def test_valid_short_tlv(self) -> None:
        # tag=0x06, length=3, value=b'\x01\x02\x03'
        data = bytes([0x06, 0x03, 0x01, 0x02, 0x03])
        tag, value, offset = _read_tlv(data, 0)
        assert tag == 0x06
        assert value == bytes([0x01, 0x02, 0x03])
        assert offset == 5

    def test_valid_zero_length_tlv(self) -> None:
        data = bytes([0x06, 0x00])
        tag, value, offset = _read_tlv(data, 0)
        assert tag == 0x06
        assert value == b""
        assert offset == 2

    def test_valid_long_form_tlv(self) -> None:
        # tag=0x30, long-form length 0x81 0x80 = 128 bytes of value
        payload = bytes(range(128))
        data = bytes([0x30, 0x81, 0x80]) + payload
        tag, value, offset = _read_tlv(data, 0)
        assert tag == 0x30
        assert value == payload
        assert offset == 3 + 128

    def test_truncated_value(self) -> None:
        # tag=0x06, length=5, but only 2 value bytes present
        data = bytes([0x06, 0x05, 0xAA, 0xBB])
        with pytest.raises(DerError, match="truncated"):
            _read_tlv(data, 0)

    def test_truncated_no_data(self) -> None:
        with pytest.raises(DerError, match="truncated"):
            _read_tlv(b"", 0)


# -----------------------------------------------------------------------
# _decode_oid
# -----------------------------------------------------------------------


class TestDecodeOid:
    """Tests for ``_decode_oid``."""

    def test_ec_public_key_oid(self) -> None:
        # 1.2.840.10045.2.1 encoded as DER OID value bytes
        oid_bytes = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
        assert _decode_oid(oid_bytes) == "1.2.840.10045.2.1"

    def test_secp384r1_oid(self) -> None:
        # 1.3.132.0.34 encoded as DER OID value bytes
        oid_bytes = bytes([0x2B, 0x81, 0x04, 0x00, 0x22])
        assert _decode_oid(oid_bytes) == "1.3.132.0.34"

    def test_simple_oid(self) -> None:
        # 1.2.3 → first byte = 40*1+2 = 42 (0x2A), then 3
        oid_bytes = bytes([0x2A, 0x03])
        assert _decode_oid(oid_bytes) == "1.2.3"

    def test_empty_oid_raises(self) -> None:
        with pytest.raises(DerError, match="empty"):
            _decode_oid(b"")

    def test_truncated_multi_byte_arc(self) -> None:
        # A continuation byte (high bit set) with no following byte
        with pytest.raises(DerError, match="truncated"):
            _decode_oid(bytes([0x2A, 0x80]))


# -----------------------------------------------------------------------
# extract_spki_oids
# -----------------------------------------------------------------------


def _build_spki_der(algo_oid_bytes: bytes, curve_oid_bytes: bytes) -> bytes:
    """Build a minimal DER SubjectPublicKeyInfo with given OID value bytes.

    Structure::

        SEQUENCE {
            SEQUENCE {                      -- AlgorithmIdentifier
                OBJECT IDENTIFIER algo_oid
                OBJECT IDENTIFIER curve_oid
            }
            BIT STRING (dummy payload)
        }
    """

    def _tlv(tag: int, value: bytes) -> bytes:
        length = len(value)
        if length < 0x80:
            return bytes([tag, length]) + value
        elif length < 0x100:
            return bytes([tag, 0x81, length]) + value
        else:
            return bytes([tag, 0x82, (length >> 8) & 0xFF, length & 0xFF]) + value

    oid1 = _tlv(_TAG_OBJECT_IDENTIFIER, algo_oid_bytes)
    oid2 = _tlv(_TAG_OBJECT_IDENTIFIER, curve_oid_bytes)
    algo_id = _tlv(_TAG_SEQUENCE, oid1 + oid2)
    bit_string = _tlv(_TAG_BIT_STRING, b"\x00" + b"\x04" + b"\x00" * 96)
    outer = _tlv(_TAG_SEQUENCE, algo_id + bit_string)
    return outer


# Raw OID value bytes for known OIDs
_EC_PUBLIC_KEY_OID_BYTES = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
_SECP384R1_OID_BYTES = bytes([0x2B, 0x81, 0x04, 0x00, 0x22])
_SECP256R1_OID_BYTES = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])


class TestExtractSpkiOids:
    """Tests for ``extract_spki_oids``."""

    def test_valid_ec_secp384r1(self) -> None:
        der = _build_spki_der(_EC_PUBLIC_KEY_OID_BYTES, _SECP384R1_OID_BYTES)
        algo, curve = extract_spki_oids(der)
        assert algo == OID_EC_PUBLIC_KEY
        assert curve == OID_SECP384R1

    def test_valid_ec_secp256r1(self) -> None:
        der = _build_spki_der(_EC_PUBLIC_KEY_OID_BYTES, _SECP256R1_OID_BYTES)
        algo, curve = extract_spki_oids(der)
        assert algo == OID_EC_PUBLIC_KEY
        assert curve == "1.2.840.10045.3.1.7"  # secp256r1

    def test_wrong_outer_tag(self) -> None:
        der = _build_spki_der(_EC_PUBLIC_KEY_OID_BYTES, _SECP384R1_OID_BYTES)
        # Replace outer SEQUENCE tag with BIT STRING tag
        bad = bytes([_TAG_BIT_STRING]) + der[1:]
        with pytest.raises(DerError, match="expected outer SEQUENCE"):
            extract_spki_oids(bad)

    def test_wrong_inner_tag(self) -> None:
        der = _build_spki_der(_EC_PUBLIC_KEY_OID_BYTES, _SECP384R1_OID_BYTES)
        # Find the inner SEQUENCE and replace its tag
        # The inner SEQUENCE starts at offset 2 (after outer tag + length)
        outer_tag, outer_value, _ = _read_tlv(der, 0)
        # Replace the first byte of outer_value (inner SEQUENCE tag)
        bad_inner = bytes([_TAG_BIT_STRING]) + outer_value[1:]
        # Rebuild outer
        bad = bytes([_TAG_SEQUENCE, len(bad_inner)]) + bad_inner
        with pytest.raises(DerError, match="expected AlgorithmIdentifier SEQUENCE"):
            extract_spki_oids(bad)

    def test_truncated_der(self) -> None:
        der = _build_spki_der(_EC_PUBLIC_KEY_OID_BYTES, _SECP384R1_OID_BYTES)
        with pytest.raises(DerError):
            extract_spki_oids(der[:5])

    def test_empty_bytes(self) -> None:
        with pytest.raises(DerError):
            extract_spki_oids(b"")
