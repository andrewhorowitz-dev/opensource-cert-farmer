"""Unit tests for the sources: directory, Gmail (fake service), CM stub."""

import base64
from types import SimpleNamespace

import pytest

from certfarmer.sources import CmCacheSource, DirectorySource, GmailSource

from conftest import FIXTURES, read_fixture


# -- directory ------------------------------------------------------------


def test_directory_source_yields_eml_files_in_order(tmp_path):
    for name in ("b.eml", "a.eml"):
        (tmp_path / name).write_bytes(read_fixture("unsigned.eml"))
    (tmp_path / "ignore.txt").write_bytes(b"nope")
    messages = list(DirectorySource(tmp_path).iter_messages())
    assert [m.message_id for m in messages] == ["a", "b"]
    assert all(m.source == "dir" for m in messages)


def test_directory_source_rejects_missing_dir(tmp_path):
    with pytest.raises(NotADirectoryError):
        list(DirectorySource(tmp_path / "missing").iter_messages())


# -- gmail (fake service) ---------------------------------------------------


class _Request:
    def __init__(self, fn):
        self._fn = fn

    def execute(self):
        return self._fn()


class _Messages:
    def __init__(self, service):
        self._service = service

    def list(self, **kwargs):
        return _Request(lambda: self._service.list_page(kwargs))

    def get(self, **kwargs):
        return _Request(lambda: self._service.get_message(kwargs["id"]))


class _Users:
    def __init__(self, service):
        self._service = service

    def messages(self):
        return _Messages(self._service)


class FakeGmailService:
    """Minimal stand-in for the googleapiclient Gmail service object."""

    def __init__(self, raws: dict[str, bytes]):
        self.raws = raws
        self.get_calls: list[str] = []

    def users(self):
        return _Users(self)

    def list_page(self, kwargs):
        return {"messages": [{"id": mid} for mid in self.raws]}

    def get_message(self, message_id):
        self.get_calls.append(message_id)
        return {
            "id": message_id,
            "raw": base64.urlsafe_b64encode(self.raws[message_id]).decode("ascii"),
        }


class FakeHttpError(Exception):
    def __init__(self, status: int):
        super().__init__(f"HTTP {status}")
        self.resp = SimpleNamespace(status=status)


def test_gmail_source_with_fake_service_yields_raw_messages():
    raws = {"1": read_fixture("alice-detached.eml"), "2": read_fixture("unsigned.eml")}
    source = GmailSource(service=FakeGmailService(raws), sleep=lambda s: None)
    messages = list(source.iter_messages())
    assert [m.message_id for m in messages] == ["1", "2"]
    assert messages[0].raw == raws["1"]
    assert all(m.source == "gmail" for m in messages)


def test_gmail_source_retries_rate_limit_then_succeeds():
    class FlakyService(FakeGmailService):
        def __init__(self, raws):
            super().__init__(raws)
            self.attempts = 0

        def get_message(self, message_id):
            self.attempts += 1
            if self.attempts == 1:
                raise FakeHttpError(429)
            return super().get_message(message_id)

    service = FlakyService({"1": read_fixture("alice-detached.eml")})
    source = GmailSource(service=service, sleep=lambda s: None)
    messages = list(source.iter_messages())
    assert len(messages) == 1
    assert service.attempts == 2


def test_gmail_source_gives_up_after_bounded_retries():
    class AlwaysLimited(FakeGmailService):
        def get_message(self, message_id):
            raise FakeHttpError(429)

    source = GmailSource(
        service=AlwaysLimited({"1": b"x"}), sleep=lambda s: None
    )
    with pytest.raises(FakeHttpError):
        list(source.iter_messages())


def test_gmail_source_respects_max_messages():
    raws = {str(i): read_fixture("unsigned.eml") for i in range(3)}
    service = FakeGmailService(raws)
    source = GmailSource(service=service, max_messages=2, sleep=lambda s: None)
    messages = list(source.iter_messages())
    assert len(messages) == 2
    assert len(service.get_calls) == 2


def test_gmail_token_file_is_written_owner_only(tmp_path):
    from certfarmer.sources.gmail_api import write_token_file

    class FakeCreds:
        def to_json(self):
            return '{"refresh_token": "x"}'

    path = tmp_path / "token.json"
    write_token_file(path, FakeCreds())
    assert path.read_text(encoding="utf-8") == '{"refresh_token": "x"}'
    assert (path.stat().st_mode & 0o777) == 0o600


# -- cm-cache stub ----------------------------------------------------------


def test_cm_cache_source_is_a_documented_stub():
    source = CmCacheSource("101160831779494411941")
    with pytest.raises(NotImplementedError, match="not implemented yet"):
        list(source.iter_messages())
