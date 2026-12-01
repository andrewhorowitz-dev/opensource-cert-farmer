"""Unit tests for the S/MIME extractor (fixtures are real signed mail,
generated with openssl; the expired fixture is built with `cryptography`
at test time so its dates are always in the past)."""

import base64
from datetime import datetime, timezone

from certfarmer.extract import extract_message

from conftest import read_fixture

# Fixed "now" inside every fixture cert's validity window, so status
# assertions don't depend on when the suite runs.
FIXED_NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


def test_extract_detached_signed_message_yields_signer_cert():
    result = extract_message(read_fixture("alice-detached.eml"), now=FIXED_NOW)
    assert result.is_signed
    assert result.sender == "alice@example.com"
    assert len(result.certs) == 1
    cert = result.certs[0]
    assert cert.email == "alice@example.com"
    assert "alice@example.com" in cert.emails
    assert cert.status == "valid"
    assert cert.pem().startswith("-----BEGIN CERTIFICATE-----")


def test_extract_opaque_signed_message_yields_signer_cert():
    result = extract_message(read_fixture("alice-opaque.eml"))
    assert result.is_signed
    assert [c.email for c in result.certs] == ["alice@example.com"]


def test_extract_unsigned_message_yields_nothing():
    result = extract_message(read_fixture("unsigned.eml"))
    assert not result.is_signed
    assert result.certs == []


def test_extract_skips_cert_when_from_does_not_match():
    # Signed with Alice's certificate, but the From is Mallory: the cert
    # must not be filed under Mallory, nor harvested at all.
    result = extract_message(read_fixture("mismatched-from.eml"))
    assert result.is_signed
    assert result.sender == "mallory@example.com"
    assert result.certs == []
    assert result.skipped_no_match == 1


def test_extract_ignores_extra_chain_cert():
    # The message embeds Bob's cert alongside Alice's signer cert; only
    # the signer (From match) is harvested.
    result = extract_message(read_fixture("alice-chain.eml"))
    assert [c.email for c in result.certs] == ["alice@example.com"]
    assert result.skipped_no_match == 1


def _expired_signed_message() -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Eve Expired"),
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, "eve@example.com"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2021, 1, 1, tzinfo=timezone.utc))
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name("eve@example.com")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    data = (
        b"From: eve@example.com\r\nTo: andrew@example.com\r\n"
        b"Subject: old\r\n\r\nold signed mail\r\n"
    )
    der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(data)
        .add_signer(cert, key, hashes.SHA256())
        .sign(
            serialization.Encoding.DER,
            [pkcs7.PKCS7Options.Binary, pkcs7.PKCS7Options.DetachedSignature],
        )
    )
    b64 = base64.encodebytes(der).decode("ascii")
    eml = (
        "From: eve@example.com\r\nTo: andrew@example.com\r\nSubject: old\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/signed; protocol="application/pkcs7-signature"; '
        'boundary="BB"\r\n\r\n'
        "--BB\r\n" + data.decode("ascii") + "--BB\r\n"
        'Content-Type: application/pkcs7-signature; name="smime.p7s"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\n" + b64 + "\r\n--BB--\r\n"
    )
    return eml.encode("ascii")


def test_extract_expired_cert_is_flagged_expired():
    result = extract_message(_expired_signed_message())
    assert result.is_signed
    assert len(result.certs) == 1
    assert result.certs[0].email == "eve@example.com"
    assert result.certs[0].status == "expired"
