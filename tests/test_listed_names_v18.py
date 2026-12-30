"""Candidate 1 of v1.8 (docs/BRIEF_V1_8.md): a name that a phishing list of the build names is never spared by the rule of 1.7.

The lists are those that the project reads (Phishing.Database, MetaMask, the link lists), never CERT Polska's. Only a model
whose metadata names the list (listed_names) applies it; model 1.7 names none and judges as before.
"""

from __future__ import annotations

import gzip
import json

import numpy as np
import pandas as pd
import pytest

from phishguard import cli, config, data, holdout_v16, known_names, model
from phishguard.features import build_feature_frame
from phishguard.model import TrainedModel

KNOWN = {"kamuhaber.xyz", "old-scam.top", "store.my.id"}


class _Calibrator:
    def predict_proba(self, frame: pd.DataFrame) -> np.ndarray:
        p = np.where(frame["tld"].isin(config.DISTRUSTED_ENDINGS), 0.9, 0.1)
        return np.column_stack([1 - p, p])


def _model(listed) -> TrainedModel:
    return TrainedModel(pipeline=None, calibrator=_Calibrator(), threshold=0.8, threshold_low=0.4, calibration="sigmoid", version="test", known=KNOWN, listed=listed)


def _frame(*urls: str) -> pd.DataFrame:
    frame = build_feature_frame(list(urls))
    frame.insert(0, "url", list(urls))
    return frame


def test_a_listed_name_is_never_spared_and_an_unlisted_one_still_is():
    judged = _model({"old-scam.top"}).judge(_frame("https://old-scam.top/", "https://www.old-scam.top/login", "https://kamuhaber.xyz/"))
    assert judged.probabilities.tolist() == [0.9, 0.9, 0.1] and judged.by_age.tolist() == [False, False, True]
    assert known_names.as_com("https://old-scam.top/", KNOWN, {"old-scam.top"}) is None
    assert known_names.as_com("https://old-scam.top/", KNOWN) == "https://old-scam.com/"


def test_without_a_list_of_listed_names_the_rule_is_that_of_17():
    assert _model(None).judge(_frame("https://old-scam.top/", "https://kamuhaber.xyz/")).probabilities.tolist() == [0.1, 0.1]


def test_the_list_holds_the_names_under_the_distrusted_endings_that_the_lists_of_the_build_name(monkeypatch, tmp_path):
    cyrillic = "".join(map(chr, (0x43F, 0x440, 0x438, 0x43C, 0x435, 0x440))) + ".xyz"
    monkeypatch.setattr(holdout_v16, "other_lists", lambda raw_dir: {"old-scam.top", "paypal-login.com", "shop.my.id", cyrillic, "example.com.cn"})
    assert known_names.listed_names(tmp_path) == {"old-scam.top", "shop.my.id", "xn--e1afmkfd.xyz"}


def test_the_list_is_written_the_same_every_time_and_refused_when_it_differs_from_its_pin(monkeypatch, tmp_path):
    monkeypatch.setattr(holdout_v16, "other_lists", lambda raw_dir: {"old-scam.top", "b.xyz"})
    monkeypatch.setattr(known_names, "LISTED_SHA256", "")
    first = known_names.prepare_listed_names(raw_dir=tmp_path, processed_dir=tmp_path / "processed", log=lambda text: None)
    path = tmp_path / "processed" / known_names.LISTED_FILENAME
    assert gzip.decompress(path.read_bytes()) == b"b.xyz\nold-scam.top\n" and first == {"names": 2, "sha256": known_names.sha256_bytes(path.read_bytes())}
    monkeypatch.setattr(known_names, "LISTED_SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError, match="pinned"):
        known_names.prepare_listed_names(raw_dir=tmp_path, processed_dir=tmp_path / "other", log=lambda text: None)
    assert not (tmp_path / "other" / known_names.LISTED_FILENAME).exists()


def test_the_list_travels_with_the_model_and_a_changed_list_is_refused(tmp_path, tiny_model_dir):
    names = tmp_path / known_names.LISTED_FILENAME
    names.write_bytes(gzip.compress(b"old-scam.top\n", mtime=0))
    trained, metadata = model.load_model(tiny_model_dir)
    trained.listed = known_names.KnownNames.from_file(names, known_names.sha256_bytes(names.read_bytes()))
    saved = model.save_model(trained, metadata, tmp_path / "model")
    assert saved["listed_names"] == {"file": known_names.LISTED_FILENAME, "sha256": known_names.sha256_bytes(names.read_bytes()), "names": 1}
    (tmp_path / "model" / known_names.LISTED_FILENAME).write_bytes(names.read_bytes())
    loaded, _ = model.load_model(tmp_path / "model")
    assert "old-scam.top" in loaded.listed
    (tmp_path / "model" / known_names.LISTED_FILENAME).write_bytes(gzip.compress(b"x.top\n", mtime=0))
    with pytest.raises(model.ModelIntegrityError, match="names"):
        model.load_model(tmp_path / "model")


def test_the_data_command_builds_the_list_of_listed_names_after_every_table(monkeypatch, build_steps_replaced):
    from phishguard import holdout_v17

    calls: list[str] = []
    monkeypatch.setattr(holdout_v17, "prepare_holdout_v17", lambda: calls.append("holdout_v17") or {"rows": 1})
    monkeypatch.setattr(known_names, "prepare_listed_names", lambda: calls.append("listed_names") or {"names": 1, "sha256": "a" * 64})
    written: dict = {}
    monkeypatch.setattr(data, "write_sources_md", lambda records, derived: written.update(derived))
    assert cli.main(["data"]) == 0
    assert calls == ["holdout_v17", "listed_names"] and "listed_names_v18" in written


def test_the_live_model_17_carries_no_list_of_listed_names():
    path = config.MODELS_DIR / config.METADATA_FILENAME
    if not path.is_file():
        pytest.skip("run `phishguard train` first")
    metadata = json.loads(path.read_text(encoding="utf-8"))
    if metadata["model_version"] == "1.7":
        assert "listed_names" not in metadata and model.load_model()[0].listed is None


def test_the_real_list_is_the_pinned_one():
    from phishguard.integrity import sha256_file

    path = config.PROCESSED_DIR / known_names.LISTED_FILENAME
    if not path.is_file():
        pytest.skip("run `phishguard data` first")
    assert len(known_names.LISTED_SHA256) == 64 and sha256_file(path) == known_names.LISTED_SHA256
    assert len(known_names.load_listed()) > 1_000
