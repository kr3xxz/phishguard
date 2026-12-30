"""A name that the crawl of July 2026 fetched is judged without its ending held against it (v1.7, decision D-146).

The rule applies to an address whose ending is one of the 143 distrusted ones, whose host is the registered domain or
that domain with www., that is no lure name, holds no brand name and is not on a hosting platform, and whose registered
domain the July crawl fetched. It gets the lower of its probability and the probability of the same address with .com
in place of its ending, read as text and as category; every number stays that of the real address.
"""

from __future__ import annotations

import gzip
import json

import numpy as np
import pandas as pd
import pytest

from phishguard import config, explain, known_names, model, predict
from phishguard.features import build_feature_frame
from phishguard.model import TrainedModel

KNOWN = {"kamuhaber.xyz", "store.my.id", "web.app", "paypal-help.xyz", "paypa1.xyz", "xn--e1afmkfd.xyz"}


class _Calibrator:
    """Stands for the fitted model: 0.9 under a distrusted ending, ``other`` under any other."""

    def __init__(self, other: float = 0.1) -> None:
        self.other, self.rows = other, []

    def predict_proba(self, frame: pd.DataFrame) -> np.ndarray:
        self.rows.append(len(frame))
        p = np.where(frame["tld"].isin(config.DISTRUSTED_ENDINGS), 0.9, self.other)
        return np.column_stack([1 - p, p])


def _model(known=KNOWN, **values) -> TrainedModel:
    return TrainedModel(pipeline=None, calibrator=_Calibrator(**values), threshold=0.8, threshold_low=0.4, calibration="sigmoid", version="test", known=known)


def _frame(*urls: str) -> pd.DataFrame:
    frame = build_feature_frame(list(urls))
    frame.insert(0, "url", list(urls))
    return frame


@pytest.mark.parametrize("url", ["https://kamuhaber.xyz/", "https://www.kamuhaber.xyz/2025/08/news?id=3", "http://KAMUHABER.xyz:8080/", "https://store.my.id/",
                                 "https://" + "".join(map(chr, (0x43F, 0x440, 0x438, 0x43C, 0x435, 0x440))) + ".xyz/"])
def test_a_name_that_july_fetched_is_judged_as_if_it_ended_in_com(url):
    judged = _model().judge(_frame(url))
    assert judged.probabilities.tolist() == [0.1] and judged.by_age.tolist() == [True] and judged.as_written.tolist() == [0.9]


@pytest.mark.parametrize("url", ["https://other.xyz/",  # not fetched in July
                                 "https://shop.kamuhaber.xyz/",  # a subdomain: its owner may hand out names
                                 "https://web.app/",  # a hosting platform
                                 "https://paypal-help.xyz/",  # a brand name in it
                                 "https://paypa1.xyz/"])  # a lure name (D-127)
def test_no_other_address_is_touched(url):
    judged = _model().judge(_frame(url))
    assert judged.probabilities.tolist() == [0.9] and judged.by_age.tolist() == [False]


def test_the_rule_never_raises_a_probability_and_asks_the_model_only_about_the_rows_it_applies_to():
    calibrator = _Calibrator(other=0.95)
    judged = TrainedModel(pipeline=None, calibrator=calibrator, threshold=0.8, threshold_low=0.4, calibration="sigmoid", version="test", known=KNOWN).judge(
        _frame("https://kamuhaber.xyz/", "https://other.xyz/", "https://garden.com/"))
    assert judged.probabilities.tolist() == [0.9, 0.9, 0.95] and judged.by_age.tolist() == [False, False, False]
    assert calibrator.rows == [3, 1]


def test_without_a_list_or_without_the_typed_address_nothing_changes():
    assert _model(known=None).judge(_frame("https://kamuhaber.xyz/")).probabilities.tolist() == [0.9]
    assert _model().judge(build_feature_frame(["https://kamuhaber.xyz/"])).probabilities.tolist() == [0.9]


def test_only_the_text_and_the_category_of_the_ending_are_read_with_com():
    assert known_names.ENDING_COLUMNS == ("url_norm", "tld")
    frame = build_feature_frame(["https://kamuhaber.xyz/a?b=1"])
    assert [c for c in frame.columns if frame[c].dtype == object or str(frame[c].dtype).startswith("str")] == list(known_names.ENDING_COLUMNS)
    assert known_names.as_com("https://www.kamuhaber.xyz/a?b=1", KNOWN) == "https://www.kamuhaber.com/a?b=1"
    assert known_names.as_com("https://kamuhaber.com/", KNOWN) is None


def test_the_list_travels_with_the_model_and_a_changed_list_is_refused(tmp_path, tiny_model_dir):
    names = tmp_path / "names.txt.gz"
    names.write_bytes(gzip.compress(b"kamuhaber.xyz\nstore.my.id\n", mtime=0))
    digest = known_names.sha256_bytes(names.read_bytes())
    trained, metadata = model.load_model(tiny_model_dir)
    trained.known = known_names.KnownNames.from_file(names, digest)
    saved = model.save_model(trained, {k: v for k, v in metadata.items() if k not in ("known_names",)}, tmp_path / "model")
    assert saved["known_names"] == {"file": "names.txt.gz", "sha256": digest, "names": 2}
    for path in (tmp_path / "model" / "names.txt.gz",):
        path.write_bytes(names.read_bytes())
    loaded, _ = model.load_model(tmp_path / "model")
    assert "kamuhaber.xyz" in loaded.known and len(loaded.known) == 2
    (tmp_path / "model" / "names.txt.gz").write_bytes(gzip.compress(b"kamuhaber.xyz\n", mtime=0))
    with pytest.raises(model.ModelIntegrityError, match="names"):
        model.load_model(tmp_path / "model")
    data = json.loads((tmp_path / "model" / config.METADATA_FILENAME).read_text(encoding="utf-8"))
    assert data["known_names"]["sha256"] == digest


needs_real_model = pytest.mark.skipif(not (config.MODELS_DIR / config.MODEL_FILENAME).is_file(), reason="run `phishguard train` first")


@needs_real_model
def test_with_the_released_model_the_result_says_so_and_no_reason_blames_the_ending_or_quotes_text(monkeypatch):
    trained, metadata = model.load_model()
    if trained.known is None:  # model 1.6 has no list; the rule of 1.7 is tried with the bundled one
        trained.known = known_names.load_fetched()
    monkeypatch.setattr(predict, "get_model", lambda model_dir=None: (trained, metadata))
    result = predict.predict("https://kamuhaber.xyz/")
    assert "kamuhaber.xyz" in trained.known and result.note == explain.AGE_NOTE
    texts = [reason["text"] for reason in result.reasons]
    assert not any("ending" in text.lower() or text.startswith("The text '") for text in texts), texts
    unknown = predict.predict("https://qzv-unknown-name-4417.xyz/")
    assert unknown.note is None


def test_only_rows_under_a_distrusted_ending_are_looked_up(monkeypatch):
    """v1.8: the lookup is asked only about rows whose ending (the column tld) is one of the 143; the others could never be spared."""
    asked = []
    real = known_names.as_com
    monkeypatch.setattr(known_names, "as_com", lambda url, known, listed=None: asked.append(url) or real(url, known, listed))
    judged = _model().judge(_frame("https://kamuhaber.xyz/", "https://garden.com/", "https://shop.example.de/", "https://store.my.id/"))
    assert asked == ["https://kamuhaber.xyz/", "https://store.my.id/"] and judged.by_age.tolist() == [True, False, False, True]
