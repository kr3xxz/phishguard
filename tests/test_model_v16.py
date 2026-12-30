"""Training code of v1.6: which tables are fitted on.

They are those of 1.5. The additions that were built for 1.6 were tried and dropped (decision D-139). The recipe of
model 1.5 has to stay readable from the live code, because its scorecard is checked against it.
"""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import additions_v16, config, data, holdout_v15, holdout_v16, model, scorecard_v15
from phishguard.features import registered_domain

#: Every set that judged a release from 1.3 on, but for the one that limits the thresholds since 1.4.
EVALUATION = {"holdout_v14", "holdout_v14_december", "holdout_v15", "sold_endings_v15", "metamask_december_v15", *(name.removesuffix(".csv") for name in holdout_v16.FILENAMES)}


def test_v16_is_fitted_on_what_15_was_fitted_on_and_not_on_the_additions_that_were_dropped(tmp_path):
    assert data.TRAINING_ADDITIONS == data.TRAINING_ADDITIONS_V15 == ("train_additions", "train_additions_v12", "holdout", "holdout_v12", "train_additions_v15")
    for number, name in enumerate(("train", *data.TRAINING_ADDITIONS, additions_v16.STEM, *EVALUATION)):
        frame = pd.DataFrame({"url": [f"https://site{number}.org/"], "label": [0], "source": [name]})
        frame.assign(domain=frame["url"].map(registered_domain)).to_csv(tmp_path / f"{name}.csv", index=False, encoding="utf-8", lineterminator="\n")
    assert data.load_training_frame(tmp_path, popular=None)["source"].tolist() == ["train", *data.TRAINING_ADDITIONS]
    assert f"{additions_v16.STEM}.csv" not in model.TRAINING_TABLES


def test_no_set_that_judges_a_release_is_fitted_on_or_limits_a_threshold():
    everything = {name.removesuffix(".csv") for name in model.TRAINING_TABLES}
    assert everything == {"train", "validation", *data.TRAINING_ADDITIONS, *model.LONG_TAIL_TABLES}
    assert not everything & (EVALUATION | {"test"}) and EVALUATION <= set(data.FEATURE_TABLES)


def test_the_recipe_of_15_is_read_with_the_training_data_of_15(monkeypatch):
    asked = {}

    class Asked(Exception):
        pass

    def record(*args, **options):
        asked.update(options)
        raise Asked

    monkeypatch.setattr(data, "load_training_frame", record)
    monkeypatch.setattr(model, "load_model", lambda *args: (type("Trained", (), {"popular": None})(), {"long_tail_guard": {}}))
    with pytest.raises(Asked):
        scorecard_v15.recipe_fingerprint()
    assert asked["additions"] == data.TRAINING_ADDITIONS_V15


def test_the_sets_of_15_and_the_additions_of_16_keep_their_names_and_pins():  # the version of the code: tests/test_release_v17.py
    assert holdout_v15.FILENAME == "holdout_v15.csv" and config.ADDITIONS_V16_SHA256 and len(config.ADDITIONS_V16_SHA256) == 64
