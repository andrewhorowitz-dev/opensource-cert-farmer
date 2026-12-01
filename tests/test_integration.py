"""Integration tests: sources layered over extraction over the cert book,
the way the CLI drives them — with fakes at the edges, no network."""

import json
from datetime import datetime, timezone

from certfarmer.certbook import CertBook
from certfarmer.extract import extract_message
from certfarmer.sources import DirectorySource, GmailSource

from conftest import FIXTURES, read_fixture
from test_sources import FakeGmailService

T0 = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


def _harvest_into_book(source, book: CertBook) -> None:
    for message in source.iter_messages():
        result = extract_message(message.raw)
        for cert in result.certs:
            book.add(
                cert,
                source=message.source,
                source_message_id=result.message_id or message.message_id,
                seen_at=T0,
            )


def test_harvest_directory_into_book_then_export_for_quillsend(tmp_path):
    book = CertBook()
    _harvest_into_book(DirectorySource(FIXTURES), book)
    book_path = tmp_path / "book.json"
    book.save(book_path)

    # Alice: original + renewal (2 entries, export picks the renewal —
    # latest expiry). Bob: 1 entry. Mallory: nothing (cert/From mismatch).
    assert book.addresses() == ["alice@example.com", "bob@example.com"]
    assert len(book.entries("alice@example.com")) == 2
    assert len(book.entries("bob@example.com")) == 1

    # A "now" inside both Alice certs' validity; the renewal expires
    # later (2036 vs 2027), so export must choose it.
    export = book.export_map(now=datetime(2026, 12, 15, tzinfo=timezone.utc))
    renewed_pem = extract_message(read_fixture("alice-renewed.eml")).certs[0].pem()
    assert export["alice@example.com"] == renewed_pem

    payload = {
        "format": "quillsend-cert-book/v1",
        "certificates": export,
    }
    assert json.loads(json.dumps(payload))["certificates"].keys() == export.keys()


def test_book_stores_no_message_bodies(tmp_path):
    """Privacy invariant: the book holds certs + metadata only — never a
    subject or body from any harvested message."""
    book = CertBook()
    _harvest_into_book(DirectorySource(FIXTURES), book)
    book_path = tmp_path / "book.json"
    book.save(book_path)
    text = book_path.read_text(encoding="utf-8")
    for leaked in ("Signed hello", "Hi Andrew", "Bob here", "Renewed cert", "Not my cert"):
        assert leaked not in text


def test_gmail_source_end_to_end_into_book():
    raws = {
        "g1": read_fixture("alice-detached.eml"),
        "g2": read_fixture("bob-detached.eml"),
        "g3": read_fixture("unsigned.eml"),
    }
    book = CertBook()
    _harvest_into_book(GmailSource(service=FakeGmailService(raws), sleep=lambda s: None), book)
    assert book.addresses() == ["alice@example.com", "bob@example.com"]
    (entry,) = book.entries("bob@example.com")
    assert entry["source"] == "gmail"
    assert entry["source_message_id"] == "g2"
