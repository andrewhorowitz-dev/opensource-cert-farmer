"""Directory source: read *.eml files from a folder.

For manual imports (an exported mailbox folder, a maildir-ish dump) and
for tests. Files are read in name order; the file stem is the fallback
message ID (the extractor prefers the Message-ID header when present).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from ..model import SourceMessage
from .base import MessageSource


class DirectorySource(MessageSource):
    name = "dir"

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def iter_messages(self) -> Iterator[SourceMessage]:
        if not self.path.is_dir():
            raise NotADirectoryError(f"not a directory: {self.path}")
        for file in sorted(self.path.glob("*.eml")):
            yield SourceMessage(
                message_id=file.stem,
                raw=file.read_bytes(),
                source=self.name,
            )
