"""Unit tests for the cert book: dedupe/refresh, renewal history,
export selection, removal, persistence."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from certfarmer.certbook import CertBook
from certfarmer.extract import extract_message

from conftest import read_fixture

T0 = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


def _harvest(name: str):
    result = extract_message(read_fixture(name))
    assert len(result.certs) == 1
    return result.certs[0]


def test_add_new_cert_returns_added_and_stores_metadata():
    book = CertBook()
    outcome = book.add(
        _harvest("alice-detached.eml"), source="dir", source_message_id="m1", seen_at=T0
    )
    assert outcome == "added"
    (entry,) = book.entries("alice@example.com")
    assert entry["subject"].startswith("CN=Alice Sender") or "Alice Sender" in entry["subject"]
    assert entry["issuer"] == entry["subject"]  # self-signed fixture
    assert entry["emails"] == ["alice@example.com"]
    assert entry["first_seen"] == entry["last_seen"] == "2026-11-30T12:00:00Z"
    assert entry["source"] == "dir"
    assert entry["source_message_id"] == "m1"
    assert entry["pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert len(entry["fingerprint_sha256"]) == 64


def test_add_same_cert_twice_refreshes_last_seen_without_duplicating():
    book = CertBook()
    cert = _harvest("alice-detached.eml")
    book.add(cert, source="dir", source_message_id="m1", seen_at=T0)
    later = T0 + timedelta(days=1)
    outcome = book.add(cert, source="gmail", source_message_id="m2", seen_at=later)
    assert outcome == "refreshed"
    (entry,) = book.entries("alice@example.com")
    assert entry["first_seen"] == "2026-11-30T12:00:00Z"
    assert entry["last_seen"] == "2026-12-01T12:00:00Z"
    assert entry["source_message_id"] == "m2"


def test_add_second_cert_for_same_address_appends():
    book = CertBook()
    book.add(_harvest("alice-detached.eml"), source="dir", source_message_id="m1", seen_at=T0)
    outcome = book.add(
        _harvest("alice-renewed.eml"), source="dir", source_message_id="m2", seen_at=T0
    )
    assert outcome == "added"
    entries = book.entries("alice@example.com")
    assert len(entries) == 2
    assert entries[0]["fingerprint_sha256"] != entries[1]["fingerprint_sha256"]


def test_remove_address():
    book = CertBook()
    book.add(_harvest("bob-detached.eml"), source="dir", source_message_id="m1", seen_at=T0)
    assert book.remove("BOB@example.com") is True  # case-insensitive
    assert book.addresses() == []
    assert book.remove("bob@example.com") is False


def _entry(pem: str, not_before: str, not_after: str, last_seen: str) -> dict:
    return {
        "fingerprint_sha256": "ab" * 32,
        "pem": pem,
        "subject": "CN=X",
        "issuer": "CN=X",
        "serial_hex": "01",
        "not_before": not_before,
        "not_after": not_after,
        "emails": ["x@example.com"],
        "first_seen": last_seen,
        "last_seen": last_seen,
        "source": "dir",
        "source_message_id": "m",
    }


def test_export_map_picks_latest_expiry_valid_cert():
    book = CertBook(
        {
            "version": 1,
            "certificates": {
                "x@example.com": [
                    _entry("PEM-OLD", "2025-01-01T00:00:00Z", "2026-06-01T00:00:00Z", "2026-01-01T00:00:00Z"),
                    _entry("PEM-NEW", "2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", "2026-02-01T00:00:00Z"),
                ]
            },
        }
    )
    now = datetime(2026, 3, 1, tzinfo=timezone.utc)
    assert book.export_map(now=now) == {"x@example.com": "PEM-NEW"}


def test_export_map_excludes_expired_unless_included():
    book = CertBook(
        {
            "version": 1,
            "certificates": {
                "x@example.com": [
                    _entry("PEM-OLD", "2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z", "2020-06-01T00:00:00Z")
                ]
            },
        }
    )
    now = datetime(2026, 3, 1, tzinfo=timezone.utc)
    assert book.export_map(now=now) == {}
    assert book.export_map(now=now, include_expired=True) == {"x@example.com": "PEM-OLD"}


def test_save_and_load_roundtrip(tmp_path):
    path = tmp_path / "book.json"
    book = CertBook()
    book.add(_harvest("alice-detached.eml"), source="dir", source_message_id="m1", seen_at=T0)
    book.save(path)
    loaded = CertBook.load(path)
    assert loaded.data == book.data
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["version"] == 1
    assert (path.stat().st_mode & 0o777) == 0o600


def test_load_missing_file_is_empty_book(tmp_path):
    book = CertBook.load(tmp_path / "nope.json")
    assert book.addresses() == []


def test_load_rejects_unknown_version(tmp_path):
    path = tmp_path / "book.json"
    path.write_text(json.dumps({"version": 99, "certificates": {}}), encoding="utf-8")
    with pytest.raises(ValueError):
        CertBook.load(path)
