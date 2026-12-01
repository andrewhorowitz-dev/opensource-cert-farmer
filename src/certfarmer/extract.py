"""Extract S/MIME signer certificates from raw RFC 822 messages.

The parse is deliberately narrow (see docs/spec.md): find the PKCS#7
signature blobs, read their embedded certificates with `cryptography`,
and keep only the certificates that (a) name the message's sender address
in their email SANs and (b) are not CA certificates. No message body is
retained anywhere — the result carries certificates and counts only.
"""

from __future__ import annotations

import email
import email.utils
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage

from cryptography import x509
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import NameOID

SIGNATURE_TYPES = {"application/pkcs7-signature", "application/x-pkcs7-signature"}
SIGNED_DATA_TYPES = {"application/pkcs7-mime", "application/x-pkcs7-mime"}


@dataclass
class HarvestedCert:
    """A signer certificate matched to the sender of one message."""

    certificate: x509.Certificate
    email: str  # the sender address it matched (lowercase)
    emails: list[str]  # every email address the certificate names
    status: str  # "valid" | "expired" | "not-yet-valid"

    @property
    def fingerprint_sha256(self) -> str:
        return self.certificate.fingerprint(SHA256()).hex()

    def pem(self) -> str:
        return self.certificate.public_bytes(Encoding.PEM).decode("ascii")


@dataclass
class ExtractionResult:
    sender: str | None
    message_id: str | None
    certs: list[HarvestedCert] = field(default_factory=list)
    signed_blobs: int = 0
    unparseable_blobs: int = 0
    skipped_no_match: int = 0

    @property
    def is_signed(self) -> bool:
        return self.signed_blobs > 0


def _header_address(msg: EmailMessage, header: str) -> str | None:
    value = msg.get(header)
    if not value:
        return None
    _, addr = email.utils.parseaddr(str(value))
    return addr.strip().lower() or None


def _sender_and_id(msg: EmailMessage) -> tuple[str | None, str | None]:
    """Sender + Message-ID from the top level, falling back to the first
    part of a multipart/signed message (openssl-style messages carry their
    RFC 822 headers there)."""
    sender = _header_address(msg, "From")
    message_id = msg.get("Message-ID")
    if (sender is None or message_id is None) and msg.get_content_type() == "multipart/signed":
        parts = list(msg.iter_parts())
        if parts:
            if sender is None:
                sender = _header_address(parts[0], "From")
            if message_id is None:
                message_id = parts[0].get("Message-ID")
    if message_id is not None:
        message_id = str(message_id).strip().strip("<>") or None
    return sender, message_id


def _pkcs7_blobs(msg: EmailMessage) -> list[bytes]:
    blobs: list[bytes] = []

    def consider(part: EmailMessage) -> None:
        ctype = part.get_content_type()
        if ctype in SIGNATURE_TYPES:
            payload = part.get_payload(decode=True)
            if payload:
                blobs.append(payload)
        elif ctype in SIGNED_DATA_TYPES:
            smime_type = (part.get_param("smime-type") or "").lower()
            # Enveloped data is encrypted content, not a signature.
            if smime_type in ("", "signed-data"):
                payload = part.get_payload(decode=True)
                if payload:
                    blobs.append(payload)

    if msg.is_multipart():
        for part in msg.walk():
            if part is not msg:
                consider(part)
    else:
        consider(msg)
    return blobs


def _cert_emails(cert: x509.Certificate) -> list[str]:
    emails: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        emails.extend(san.get_values_for_type(x509.RFC822Name))
    except x509.ExtensionNotFound:
        pass
    if not emails:
        attrs = cert.subject.get_attributes_for_oid(NameOID.EMAIL_ADDRESS)
        emails.extend(attr.value for attr in attrs)
    return [e.strip().lower() for e in emails if e and e.strip()]


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        return bool(bc.ca)
    except x509.ExtensionNotFound:
        return False


def _status(cert: x509.Certificate, now: datetime) -> str:
    if now < cert.not_valid_before_utc:
        return "not-yet-valid"
    if now > cert.not_valid_after_utc:
        return "expired"
    return "valid"


def extract_message(raw: bytes, *, now: datetime | None = None) -> ExtractionResult:
    """Harvest signer certificates from one raw RFC 822 message."""
    now = now or datetime.now(timezone.utc)
    msg = email.message_from_bytes(raw, policy=policy.default)
    sender, message_id = _sender_and_id(msg)
    result = ExtractionResult(sender=sender, message_id=message_id)

    for blob in _pkcs7_blobs(msg):
        result.signed_blobs += 1
        try:
            embedded = pkcs7.load_der_pkcs7_certificates(blob)
        except Exception:
            result.unparseable_blobs += 1
            continue
        for cert in embedded:
            emails = _cert_emails(cert)
            if sender is None or sender not in emails or _is_ca(cert):
                result.skipped_no_match += 1
                continue
            result.certs.append(
                HarvestedCert(
                    certificate=cert,
                    email=sender,
                    emails=emails,
                    status=_status(cert, now),
                )
            )
    return result
