"""Unit tests for :func:`src.fetcher.handler.validate_pem`.

Validates: Requirements R8.5, R8.6, R8.7.

``validate_pem`` is the output-validation gate (trust boundary 3). It
ensures the bytes returned by the upstream AVA endpoint are a well-formed
PEM-encoded ``SubjectPublicKeyInfo`` whose algorithm and curve OIDs
identify an ES384 (SECP384R1) public key.

Positive tests use ``cryptography.hazmat`` (a dev-only dependency) to
generate real SECP384R1 key pairs and serialize them to PEM, then assert
``validate_pem`` round-trips successfully.

Negative tests cover:

* Wrong curve (SECP256R1, SECP521R1) → ``InvalidKeyTypeError``
* Wrong algorithm (RSA) → ``InvalidKeyTypeError``
* Truncated PEM body
* Wrong PEM envelope headers (``PRIVATE KEY``, ``CERTIFICATE``)
* Non-UTF-8 bytes
* Empty bytes
* Correct envelope but corrupted base64 body
* Base64 body that decodes but produces invalid DER

No test performs network I/O.
"""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from src.fetcher.handler import InvalidKeyTypeError, InvalidPemError, validate_pem

# -----------------------------------------------------------------------
# Helpers — generate real PEM material via cryptography
# -----------------------------------------------------------------------


def _generate_ec_pem(curve: ec.EllipticCurve) -> bytes:
    """Generate an EC public key PEM on the given curve."""
    private_key = ec.generate_private_key(curve)
    return private_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )


def _generate_rsa_pem() -> bytes:
    """Generate an RSA public key PEM (2048-bit)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )


# -----------------------------------------------------------------------
# Positive tests
# -----------------------------------------------------------------------


class TestValidatePemPositive:
    """Positive cases: valid SECP384R1 PEM round-trips."""

    def test_secp384r1_pem_round_trips(self) -> None:
        pem_bytes = _generate_ec_pem(ec.SECP384R1())
        result = validate_pem(pem_bytes)
        assert isinstance(result, str)
        assert result == pem_bytes.decode("utf-8")

    def test_secp384r1_multiple_keys(self) -> None:
        """Different generated keys all pass validation."""
        for _ in range(3):
            pem_bytes = _generate_ec_pem(ec.SECP384R1())
            result = validate_pem(pem_bytes)
            assert "BEGIN PUBLIC KEY" in result
            assert "END PUBLIC KEY" in result

    def test_result_contains_pem_envelope(self) -> None:
        pem_bytes = _generate_ec_pem(ec.SECP384R1())
        result = validate_pem(pem_bytes)
        assert result.startswith("-----BEGIN PUBLIC KEY-----\n")
        assert "-----END PUBLIC KEY-----" in result


# -----------------------------------------------------------------------
# Negative tests — wrong curve / algorithm → InvalidKeyTypeError
# -----------------------------------------------------------------------


class TestValidatePemWrongKeyType:
    """PEM parses but key type is not ES384 → ``InvalidKeyTypeError``."""

    def test_secp256r1_raises_invalid_key_type(self) -> None:
        pem_bytes = _generate_ec_pem(ec.SECP256R1())
        with pytest.raises(InvalidKeyTypeError):
            validate_pem(pem_bytes)

    def test_secp521r1_raises_invalid_key_type(self) -> None:
        pem_bytes = _generate_ec_pem(ec.SECP521R1())
        with pytest.raises(InvalidKeyTypeError):
            validate_pem(pem_bytes)

    def test_rsa_rejected(self) -> None:
        """RSA PEM is rejected — either as InvalidKeyTypeError (wrong OIDs)
        or InvalidPemError (DER walker can't find two OIDs because RSA's
        AlgorithmIdentifier uses a NULL parameter instead of a curve OID).
        """
        pem_bytes = _generate_rsa_pem()
        with pytest.raises((InvalidKeyTypeError, InvalidPemError)):
            validate_pem(pem_bytes)


# -----------------------------------------------------------------------
# Negative tests — malformed PEM → InvalidPemError
# -----------------------------------------------------------------------


class TestValidatePemMalformed:
    """Inputs that fail PEM envelope, base64, or DER parsing."""

    def test_non_utf8_bytes(self) -> None:
        with pytest.raises(InvalidPemError):
            validate_pem(b"\x80\x81\x82\x83")

    def test_empty_bytes(self) -> None:
        with pytest.raises(InvalidPemError):
            validate_pem(b"")

    def test_wrong_header_private_key(self) -> None:
        """PEM with ``PRIVATE KEY`` envelope is rejected."""
        pem_bytes = _generate_ec_pem(ec.SECP384R1())
        pem_str = pem_bytes.decode("utf-8")
        bad = pem_str.replace("BEGIN PUBLIC KEY", "BEGIN PRIVATE KEY")
        bad = bad.replace("END PUBLIC KEY", "END PRIVATE KEY")
        with pytest.raises(InvalidPemError):
            validate_pem(bad.encode("utf-8"))

    def test_wrong_header_certificate(self) -> None:
        """PEM with ``CERTIFICATE`` envelope is rejected."""
        pem_bytes = _generate_ec_pem(ec.SECP384R1())
        pem_str = pem_bytes.decode("utf-8")
        bad = pem_str.replace("BEGIN PUBLIC KEY", "BEGIN CERTIFICATE")
        bad = bad.replace("END PUBLIC KEY", "END CERTIFICATE")
        with pytest.raises(InvalidPemError):
            validate_pem(bad.encode("utf-8"))

    def test_truncated_pem_body(self) -> None:
        """PEM with the base64 body cut short."""
        pem_bytes = _generate_ec_pem(ec.SECP384R1())
        pem_str = pem_bytes.decode("utf-8")
        lines = pem_str.splitlines()
        # Keep header, first base64 line only, and footer
        truncated = lines[0] + "\n" + lines[1] + "\n" + lines[-1] + "\n"
        with pytest.raises((InvalidPemError, InvalidKeyTypeError)):
            validate_pem(truncated.encode("utf-8"))

    def test_corrupted_base64_body(self) -> None:
        """Correct envelope but base64 body contains invalid characters."""
        bad_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            "!!!not-valid-base64!!!\n"
            "-----END PUBLIC KEY-----\n"
        )
        with pytest.raises(InvalidPemError):
            validate_pem(bad_pem.encode("utf-8"))

    def test_valid_base64_but_invalid_der(self) -> None:
        """Base64 body decodes successfully but produces garbage DER."""
        # Encode some random bytes as base64 and wrap in PEM envelope
        garbage_der = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b"
        b64_body = base64.b64encode(garbage_der).decode("ascii")
        bad_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            f"{b64_body}\n"
            "-----END PUBLIC KEY-----\n"
        )
        with pytest.raises(InvalidPemError):
            validate_pem(bad_pem.encode("utf-8"))

    def test_plain_text_not_pem(self) -> None:
        with pytest.raises(InvalidPemError):
            validate_pem(b"this is not a PEM at all")

    def test_pem_missing_footer(self) -> None:
        pem_bytes = _generate_ec_pem(ec.SECP384R1())
        pem_str = pem_bytes.decode("utf-8")
        # Remove the footer line
        lines = pem_str.splitlines()
        no_footer = "\n".join(lines[:-1]) + "\n"
        with pytest.raises(InvalidPemError):
            validate_pem(no_footer.encode("utf-8"))

    def test_pem_missing_header(self) -> None:
        pem_bytes = _generate_ec_pem(ec.SECP384R1())
        pem_str = pem_bytes.decode("utf-8")
        lines = pem_str.splitlines()
        no_header = "\n".join(lines[1:]) + "\n"
        with pytest.raises(InvalidPemError):
            validate_pem(no_header.encode("utf-8"))
