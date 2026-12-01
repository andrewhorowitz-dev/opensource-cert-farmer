"""CLI tests: harvest from the fixture directory, list, export, remove."""

import json

from certfarmer.cli import main

from conftest import FIXTURES


def test_cli_harvest_list_export_remove(tmp_path, capsys):
    book = tmp_path / "book.json"
    out = tmp_path / "export.json"

    assert main(["harvest", "--book", str(book), "--source", "dir", "--path", str(FIXTURES)]) == 0
    harvest_out = capsys.readouterr().out
    assert "added" in harvest_out

    assert main(["list", "--book", str(book)]) == 0
    list_out = capsys.readouterr().out
    assert "alice@example.com" in list_out
    assert "bob@example.com" in list_out
    assert "mallory@example.com" not in list_out

    assert main(["export", "--book", str(book), "--out", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["format"] == "quillsend-cert-book/v1"
    assert sorted(payload["certificates"]) == ["alice@example.com", "bob@example.com"]
    assert payload["certificates"]["alice@example.com"].startswith(
        "-----BEGIN CERTIFICATE-----"
    )

    assert main(["remove", "--book", str(book), "alice@example.com"]) == 0
    assert main(["remove", "--book", str(book), "alice@example.com"]) == 1


def test_cli_harvest_survives_a_message_that_breaks_extraction(tmp_path, capsys, monkeypatch):
    import certfarmer.cli as cli
    from certfarmer.extract import extract_message as real_extract

    def flaky(raw, **kwargs):
        if b"Plain mail" in raw:
            raise ValueError("boom")
        return real_extract(raw, **kwargs)

    monkeypatch.setattr(cli, "extract_message", flaky)
    book = tmp_path / "book.json"
    rc = main(["harvest", "--book", str(book), "--source", "dir", "--path", str(FIXTURES)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "1 message(s) that failed to parse" in out
    assert main(["list", "--book", str(book)]) == 0
    assert "alice@example.com" in capsys.readouterr().out


def test_cli_harvest_cm_cache_reports_not_implemented(tmp_path, capsys):
    book = tmp_path / "book.json"
    rc = main(
        [
            "harvest",
            "--book",
            str(book),
            "--source",
            "cm-cache",
            "--account",
            "101160831779494411941",
        ]
    )
    assert rc == 2
    assert "not implemented yet" in capsys.readouterr().err
