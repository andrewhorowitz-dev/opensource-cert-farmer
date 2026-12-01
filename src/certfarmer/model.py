"""Shared data types and small helpers for cert-farmer."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class SourceMessage:
    """One raw message handed from a source to the extractor."""

    message_id: str
    raw: bytes
    source: str


def iso_z(dt: datetime) -> str:
    """Format a datetime as an ISO-8601 UTC string ending in 'Z'."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_z(text: str) -> datetime:
    """Parse an ISO-8601 string ('Z' suffix allowed) to an aware datetime."""
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def validity_status(not_before: datetime, not_after: datetime, now: datetime) -> str:
    """Chain-of-one validity of a certificate at a moment in time."""
    if now < not_before:
        return "not-yet-valid"
    if now > not_after:
        return "expired"
    return "valid"
