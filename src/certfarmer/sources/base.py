"""The source interface.

A source yields SourceMessages. The extractor and the cert book never
know which source produced a message, so new sources (a mail cache, an
mbox file, another mail API) plug in without touching them.
"""

from __future__ import annotations

from collections.abc import Iterator

from ..model import SourceMessage


class MessageSource:
    """Base class for message sources."""

    name: str = "base"

    def iter_messages(self) -> Iterator[SourceMessage]:
        raise NotImplementedError
