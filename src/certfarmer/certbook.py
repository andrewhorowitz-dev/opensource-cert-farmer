"""The cert book: a JSON file mapping email address -> certificate entries.

Identity of a certificate is its SHA-256 fingerprint. Re-sighting a known
fingerprint refreshes `last_seen`; a new fingerprint for a known address is
appended (renewals and re-keys keep their history). Writes are atomic.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.hashes import SHA256

from .extract import HarvestedCert
from .model import iso_z, parse_iso_z, validity_status

BOOK_VERSION = 1


class CertBook:
    def __init__(self, data: dict | None = None):
        self.data = data or {"version": BOOK_VERSION, "certificates": {}}

    # -- persistence -----------------------------------------------------

    @classmethod
    def load(cls, path: str | Path) -> "CertBook":
        path = Path(path)
        if not path.exists():
            return cls()
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if data.get("version") != BOOK_VERSION:
            raise ValueError(f"unsupported cert book version: {data.get('version')!r}")
        return cls(data)

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".book-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=2, sort_keys=True)
                fh.write("\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # -- mutation --------------------------------------------------------

    def add(
        self,
        harvested: HarvestedCert,
        *,
        source: str,
        source_message_id: str | None,
        seen_at: datetime,
    ) -> str:
        """File a harvested cert. Returns "added" or "refreshed"."""
        cert = harvested.certificate
        entries = self.data["certificates"].setdefault(harvested.email, [])
        fingerprint = harvested.fingerprint_sha256
        for entry in entries:
            if entry["fingerprint_sha256"] == fingerprint:
                entry["last_seen"] = iso_z(seen_at)
                entry["source"] = source
                entry["source_message_id"] = source_message_id
                return "refreshed"
        entries.append(
            {
                "fingerprint_sha256": fingerprint,
                "pem": harvested.pem(),
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "serial_hex": format(cert.serial_number, "X"),
                "not_before": iso_z(cert.not_valid_before_utc),
                "not_after": iso_z(cert.not_valid_after_utc),
                "emails": harvested.emails,
                "first_seen": iso_z(seen_at),
                "last_seen": iso_z(seen_at),
                "source": source,
                "source_message_id": source_message_id,
            }
        )
        return "added"

    def remove(self, address: str) -> bool:
        return self.data["certificates"].pop(address.strip().lower(), None) is not None

    # -- queries ---------------------------------------------------------

    def addresses(self) -> list[str]:
        return sorted(self.data["certificates"])

    def entries(self, address: str) -> list[dict]:
        return list(self.data["certificates"].get(address.strip().lower(), []))

    def entry_status(self, entry: dict, *, now: datetime | None = None) -> str:
        now = now or datetime.now(timezone.utc)
        return validity_status(
            parse_iso_z(entry["not_before"]), parse_iso_z(entry["not_after"]), now
        )

    def export_map(
        self, *, include_expired: bool = False, now: datetime | None = None
    ) -> dict[str, str]:
        """One PEM per address: the usable cert with the latest expiry."""
        now = now or datetime.now(timezone.utc)
        out: dict[str, str] = {}
        for address in self.addresses():
            candidates = []
            for entry in self.entries(address):
                status = self.entry_status(entry, now=now)
                if status == "valid" or (include_expired and status == "expired"):
                    candidates.append(entry)
            if not candidates:
                continue
            best = max(
                candidates,
                key=lambda e: (parse_iso_z(e["not_after"]), parse_iso_z(e["last_seen"])),
            )
            out[address] = best["pem"]
        return out


def fingerprint_of_pem(pem: str) -> str:
    """SHA-256 fingerprint (hex) of a PEM certificate — test/debug helper."""
    from cryptography import x509

    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    return cert.fingerprint(SHA256()).hex()
