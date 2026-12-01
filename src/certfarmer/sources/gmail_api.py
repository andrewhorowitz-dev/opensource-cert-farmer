"""Gmail API source.

Lists messages matching a search query and fetches each as raw RFC 822
(`format=raw`). The query is only a pre-filter — the extractor decides
what is actually signed — so correctness never depends on Gmail search
syntax.

Rate-limit posture (written after a real connector rate-limit incident):
a harvest is capped (`max_messages`), paginated, and retries transient
errors with exponential backoff a bounded number of times, then gives up
on that request. It never storms the API.

The Google client libraries are an optional extra (`cert-farmer[gmail]`)
and are imported lazily, so the core package works without them. A
prebuilt `service` object may be injected (tests do this with a fake).
"""

from __future__ import annotations

import base64
import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from ..model import SourceMessage
from .base import MessageSource

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
DEFAULT_QUERY = "has:attachment (filename:p7s OR filename:p7m OR filename:smime.p7s)"
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
MAX_ATTEMPTS = 3


def write_token_file(path: str | Path, creds) -> None:
    """Persist OAuth credentials with owner-only permissions (0600):
    a token file is a credential and is never left world-readable."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(creds.to_json())


def _is_retryable(err: BaseException) -> bool:
    status = getattr(err, "status", None)
    if status is None:
        status = getattr(getattr(err, "resp", None), "status", None)
    if status in RETRYABLE_STATUS:
        return True
    # Gmail reports per-user rate limits as 403 + a rateLimit reason.
    return status == 403 and "ratelimit" in str(err).lower().replace(" ", "")


class GmailSource(MessageSource):
    name = "gmail"

    def __init__(
        self,
        service=None,
        *,
        query: str = DEFAULT_QUERY,
        max_messages: int = 100,
        user_id: str = "me",
        credentials_file: str | Path | None = None,
        token_file: str | Path | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self._service = service
        self.query = query
        self.max_messages = max_messages
        self.user_id = user_id
        self.credentials_file = credentials_file
        self.token_file = token_file
        self._sleep = sleep

    # -- service construction (lazy; Google libraries optional) ---------

    def _build_service(self):
        try:
            from google.auth.transport.requests import Request
            from google.oauth2.credentials import Credentials
            from google_auth_oauthlib.flow import InstalledAppFlow
            from googleapiclient.discovery import build
        except ImportError as exc:  # pragma: no cover - exercised by hand
            raise RuntimeError(
                "Gmail source needs the optional Google libraries: "
                "pip install 'cert-farmer[gmail]'"
            ) from exc

        creds = None
        if self.token_file and Path(self.token_file).exists():
            creds = Credentials.from_authorized_user_file(str(self.token_file), SCOPES)
        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
            else:
                if not self.credentials_file:
                    raise RuntimeError(
                        "Gmail source needs --credentials (OAuth client file) "
                        "when no valid --token file exists"
                    )
                flow = InstalledAppFlow.from_client_secrets_file(
                    str(self.credentials_file), SCOPES
                )
                creds = flow.run_local_server(port=0)
            if self.token_file:
                write_token_file(self.token_file, creds)
        return build("gmail", "v1", credentials=creds, cache_discovery=False)

    # -- fetching ---------------------------------------------------------

    def _execute(self, request):
        """Execute one API request with bounded exponential backoff."""
        for attempt in range(MAX_ATTEMPTS):
            try:
                return request.execute()
            except Exception as err:
                if attempt == MAX_ATTEMPTS - 1 or not _is_retryable(err):
                    raise
                self._sleep(2**attempt * 2.0)
        raise AssertionError("unreachable")  # pragma: no cover

    def iter_messages(self) -> Iterator[SourceMessage]:
        service = self._service or self._build_service()
        users = service.users()
        fetched = 0
        page_token: str | None = None
        while fetched < self.max_messages:
            page_size = min(100, self.max_messages - fetched)
            listing = self._execute(
                users.messages().list(
                    userId=self.user_id,
                    q=self.query,
                    pageToken=page_token,
                    maxResults=page_size,
                )
            )
            for ref in listing.get("messages", []):
                if fetched >= self.max_messages:
                    break
                full = self._execute(
                    users.messages().get(
                        userId=self.user_id, id=ref["id"], format="raw"
                    )
                )
                raw_b64 = full.get("raw")
                if not raw_b64:
                    continue
                raw = base64.urlsafe_b64decode(raw_b64.encode("ascii"))
                fetched += 1
                yield SourceMessage(
                    message_id=full.get("id", ref["id"]),
                    raw=raw,
                    source=self.name,
                )
            page_token = listing.get("nextPageToken")
            if not page_token:
                break
