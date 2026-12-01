"""Catchment Mirror cache source — interface + stub.

The Catchment Mirror collector caches the user's mail (3-day retention)
behind a reader API (`POST /read` returns items whose `payload` is the
full Gmail message resource). It is the intended long-term source: new
signed mail shows up in the cache within minutes, with no Gmail API cost.

This stub exists so the interface is real and tested today; it raises
NotImplementedError because the collector's sync was not live when the
MVP was built. Implementation plan (docs/spec.md): page `POST /read` per
account, reconstruct each message's MIME tree from the Gmail resource
(`payload.parts[].body.data`, base64url) into RFC 822 bytes, and yield
SourceMessages into the unchanged extractor.
"""

from __future__ import annotations

from collections.abc import Iterator

from ..model import SourceMessage
from .base import MessageSource

NOT_IMPLEMENTED_MESSAGE = (
    "The Catchment Mirror cache source is not implemented yet: the "
    "collector's sync is not live. See docs/spec.md ('Catchment Mirror "
    "cache source') for the implementation plan; the gmail and dir "
    "sources work today."
)


class CmCacheSource(MessageSource):
    name = "cm-cache"

    def __init__(self, account_id: str, *, base_url: str | None = None):
        self.account_id = account_id
        self.base_url = base_url

    def iter_messages(self) -> Iterator[SourceMessage]:
        raise NotImplementedError(NOT_IMPLEMENTED_MESSAGE)
