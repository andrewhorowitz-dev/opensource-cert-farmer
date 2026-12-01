"""cert-farmer command line: harvest / list / export / remove."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .certbook import CertBook
from .extract import extract_message
from .model import iso_z
from .sources import CmCacheSource, DirectorySource, GmailSource
from .sources.gmail_api import DEFAULT_QUERY

DEFAULT_BOOK = Path.home() / ".cert-farmer" / "book.json"
EXPORT_FORMAT = "quillsend-cert-book/v1"


@dataclass
class HarvestStats:
    scanned: int = 0
    signed: int = 0
    added: int = 0
    refreshed: int = 0
    skipped_no_match: int = 0
    unparseable_blobs: int = 0
    errors: int = 0


def _build_source(args: argparse.Namespace):
    if args.source == "dir":
        if not args.path:
            raise SystemExit("harvest --source dir needs --path")
        return DirectorySource(args.path)
    if args.source == "gmail":
        return GmailSource(
            query=args.query,
            max_messages=args.max_messages,
            credentials_file=args.credentials,
            token_file=args.token,
        )
    if args.source == "cm-cache":
        if not args.account:
            raise SystemExit("harvest --source cm-cache needs --account")
        return CmCacheSource(args.account, base_url=args.base_url)
    raise SystemExit(f"unknown source: {args.source}")


def cmd_harvest(args: argparse.Namespace) -> int:
    source = _build_source(args)
    book = CertBook.load(args.book)
    stats = HarvestStats()
    for message in source.iter_messages():
        stats.scanned += 1
        try:
            result = extract_message(message.raw)
        except Exception:
            # One hostile or malformed message must not abort a harvest.
            stats.errors += 1
            continue
        if result.is_signed:
            stats.signed += 1
        stats.skipped_no_match += result.skipped_no_match
        stats.unparseable_blobs += result.unparseable_blobs
        seen_at = datetime.now(timezone.utc)
        for cert in result.certs:
            outcome = book.add(
                cert,
                source=message.source,
                source_message_id=result.message_id or message.message_id,
                seen_at=seen_at,
            )
            if outcome == "added":
                stats.added += 1
            else:
                stats.refreshed += 1
    book.save(args.book)
    print(f"scanned {stats.scanned} message(s); {stats.signed} signed")
    print(f"certificates: {stats.added} added, {stats.refreshed} refreshed")
    if stats.skipped_no_match or stats.unparseable_blobs or stats.errors:
        print(
            f"skipped: {stats.skipped_no_match} non-signer embedded cert(s), "
            f"{stats.unparseable_blobs} unparseable signature blob(s), "
            f"{stats.errors} message(s) that failed to parse"
        )
    print(f"book: {args.book} ({len(book.addresses())} address(es))")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    book = CertBook.load(args.book)
    now = datetime.now(timezone.utc)
    addresses = book.addresses()
    if not addresses:
        print("cert book is empty")
        return 0
    for address in addresses:
        for entry in book.entries(address):
            status = book.entry_status(entry, now=now)
            print(
                f"{address}  {status}  expires {entry['not_after']}  "
                f"fp {entry['fingerprint_sha256'][:16]}…  "
                f"issuer {entry['issuer']}"
            )
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    book = CertBook.load(args.book)
    payload = {
        "format": EXPORT_FORMAT,
        "exported_at": iso_z(datetime.now(timezone.utc)),
        "certificates": book.export_map(include_expired=args.include_expired),
    }
    text = json.dumps(payload, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"exported {len(payload['certificates'])} certificate(s) to {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    book = CertBook.load(args.book)
    if book.remove(args.address):
        book.save(args.book)
        print(f"removed {args.address.strip().lower()}")
        return 0
    print(f"not in book: {args.address.strip().lower()}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--book",
        default=str(DEFAULT_BOOK),
        help=f"cert book path (default: {DEFAULT_BOOK})",
    )

    parser = argparse.ArgumentParser(
        prog="cert-farmer",
        description="Harvest S/MIME signer certificates from received mail.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    harvest = sub.add_parser("harvest", parents=[common], help="harvest certificates")
    harvest.add_argument("--source", required=True, choices=["gmail", "dir", "cm-cache"])
    harvest.add_argument("--path", help="directory for --source dir")
    harvest.add_argument("--query", default=DEFAULT_QUERY, help="Gmail search query")
    harvest.add_argument("--max-messages", type=int, default=100)
    harvest.add_argument("--credentials", help="OAuth client secrets file (gmail)")
    harvest.add_argument("--token", help="OAuth token file (gmail)")
    harvest.add_argument("--account", help="account ID for --source cm-cache")
    harvest.add_argument("--base-url", help="collector base URL for --source cm-cache")
    harvest.set_defaults(func=cmd_harvest)

    list_cmd = sub.add_parser("list", parents=[common], help="list the cert book")
    list_cmd.set_defaults(func=cmd_list)

    export = sub.add_parser("export", parents=[common], help="export for QuillSend")
    export.add_argument("--out", help="output file (default: stdout)")
    export.add_argument("--include-expired", action="store_true")
    export.set_defaults(func=cmd_export)

    remove = sub.add_parser("remove", parents=[common], help="remove an address")
    remove.add_argument("address")
    remove.set_defaults(func=cmd_remove)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except NotImplementedError as err:
        print(str(err), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
