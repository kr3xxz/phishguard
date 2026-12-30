"""v1.4 Phase A tests for the frozen hold-out wrapper."""

from __future__ import annotations

import json

import pandas as pd
import pytest

from phishguard import data, holdout, holdout_v14
from phishguard.integrity import sha256_file


def test_source_limitation_is_explicit_and_not_a_later_month_claim():
    text = holdout_v14.HOLDOUT_V14_SOURCE_LIMITATION
    assert "November 2026" in text
    assert "not a later-month" in text.lower()


def test_existing_frozen_bytes_are_returned_and_verified(tmp_path):
    table = tmp_path / holdout_v14.HOLDOUT_V14_FILENAME
    report = tmp_path / holdout_v14.HOLDOUT_V14_REPORT
    table.write_bytes(b"url,label\nhttps://example.test/,0\n")
    digest = sha256_file(table)
    payload = {"rows": 1, "sha256": digest, "source_limitation": holdout_v14.HOLDOUT_V14_SOURCE_LIMITATION}
    report.write_text(json.dumps(payload), encoding="utf-8")
    assert holdout_v14._frozen_report(table, report, digest) == payload
    table.write_bytes(table.read_bytes() + b"\n")
    with pytest.raises(data.HashMismatchError, match="frozen report"):
        holdout_v14._frozen_report(table, report, digest)


def test_missing_table_report_is_not_silently_rebuilt(tmp_path):
    table = tmp_path / holdout_v14.HOLDOUT_V14_FILENAME
    report = tmp_path / holdout_v14.HOLDOUT_V14_REPORT
    report.write_text(json.dumps({"sha256": "a" * 64}), encoding="utf-8")
    with pytest.raises(data.HashMismatchError, match="is missing"):
        holdout_v14._frozen_report(table, report, None)


def test_new_table_is_written_with_a_report_and_the_source_limitation(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    processed = tmp_path / "processed"
    reports = tmp_path / "reports"
    raw.mkdir()
    processed.mkdir()

    monkeypatch.setattr(
        holdout_v14,
        "_raw_by_kind",
        lambda _raw: {
            "phishing_links": [raw / "old"],
            "phishing_links_newer": [raw / "new"],
            "gdelt_holdout_v13": [],
        },
    )
    monkeypatch.setattr(holdout_v14, "_table_domains", lambda _processed: {"seen.example"})
    monkeypatch.setattr(holdout_v14, "_set_domains", lambda: {"target.example"})
    monkeypatch.setattr(
        holdout,
        "read_lines",
        lambda path: ["https://fresh.example/login"] if path.name == "new" else ["https://old.example/"],
    )
    monkeypatch.setattr(holdout, "registered_domains_of", lambda urls: {"old.example"} if urls else set())
    monkeypatch.setattr(holdout_v14, "_read_gdelt", lambda paths: [])
    monkeypatch.setattr(
        holdout,
        "load_bundled",
        lambda *args, **kwargs: pd.DataFrame(columns=["url", "kind", "domain_pages"]),
    )
    monkeypatch.setattr(
        data,
        "load_split",
        lambda *args, **kwargs: pd.DataFrame(
            {
                "url": ["https://validation.example/"],
                "label": [0],
                "source": ["x"],
                "domain": ["validation.example"],
            }
        ),
    )

    chosen = pd.DataFrame(
        {
            "url": ["https://fresh.example/login"],
            "label": [1],
            "source": ["phishing_database"],
            "domain": ["fresh.example"],
        }
    )
    monkeypatch.setattr(
        holdout,
        "build_holdout",
        lambda **kwargs: (chosen, {"rows": 1, "distinct_domains": 1, "targets": {}}),
    )
    stats = holdout_v14.prepare_holdout_v14(raw, processed, reports, n_rows=1, log=lambda _: None)
    assert stats["rows"] == 1
    assert stats["source_limitation"] == holdout_v14.HOLDOUT_V14_SOURCE_LIMITATION
    saved = holdout_v14.HOLDOUT_V14_REPORT
    assert (reports / saved).is_file()
    assert sha256_file(processed / holdout_v14.HOLDOUT_V14_FILENAME) == stats["sha256"]

