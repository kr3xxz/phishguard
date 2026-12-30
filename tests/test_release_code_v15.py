"""The release code of v1.5: which table plays which part. The build order and the evaluate command are those of the live release (``test_release_code_v16.py``)."""

from __future__ import annotations

import pytest

from phishguard import config, data, model

EVALUATION = {"holdout_v15", "sold_endings_v15", "metamask_december_v15"}


def test_the_metamask_additions_are_fitted_on_and_no_evaluation_set_is():
    assert data.TRAINING_ADDITIONS_V15 == (*data.TRAINING_ADDITIONS_V14, "train_additions_v15") == data.TRAINING_ADDITIONS[:5]
    assert data.TRAINING_ADDITIONS_V14 == ("train_additions", "train_additions_v12", "holdout", "holdout_v12")
    everything = {name.removesuffix(".csv") for name in model.TRAINING_TABLES}
    assert everything == {"train", "validation", *data.TRAINING_ADDITIONS, *model.LONG_TAIL_TABLES}
    assert not everything & (EVALUATION | {"test", "holdout_v14", "holdout_v14_december"})


def test_every_table_of_v15_is_pinned():
    for digest in (config.HOLDOUT_V15_SHA256, config.SOLD_ENDINGS_V15_SHA256, config.METAMASK_DECEMBER_V15_SHA256, config.ADDITIONS_V15_SHA256, *config.BUNDLED_FILES_V15.values()):
        assert len(digest) == 64 and set(digest) <= set("0123456789abcdef")


@pytest.mark.parametrize("name", sorted(EVALUATION))
def test_an_evaluation_set_shares_no_domain_with_what_the_model_is_fitted_on(name):
    from phishguard.features import registered_domain

    if not (config.PROCESSED_DIR / f"{name}.csv").is_file() or not (config.PROCESSED_DIR / "train_additions_v15.csv").is_file():
        pytest.skip("run `phishguard data` first")
    judged = {registered_domain(url) for url in data.load_table(name)["url"]} - config.SOLD_ENDINGS  # S is split by the name that was bought
    for table in (*(path.removesuffix(".csv") for path in model.TRAINING_TABLES),):
        assert not judged & set(data.load_table(table)["domain"]), table
