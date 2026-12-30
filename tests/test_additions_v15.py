"""Training additions of v1.5: domains of MetaMask's block list, state of 30 November 2026.

They must stay clear of every evaluation set, or the sets of v1.5 would judge what was learned.
"""

from __future__ import annotations

import pandas as pd
import pytest
from test_holdout_v15 import environment  # noqa: F401  (the same small project)

from phishguard import additions_v15, config, data, holdout, holdout_v15
from phishguard.integrity import sha256_file


@pytest.fixture()
def built(environment, monkeypatch):  # noqa: F811
    monkeypatch.setattr(config, "ADDITIONS_V15_ROWS", 3)
    monkeypatch.setattr(config, "ADDITIONS_V15_SHA256", "")
    holdout_v15.prepare_holdout_v15(**environment)
    return environment


def test_the_rows_are_phishing_domains_that_no_table_or_set_has(built):
    additions_v15.prepare_additions_v15(**built)
    frame = data.load_table(additions_v15.STEM, built["processed_dir"])
    # the November state has bad23, wallet0, wallet1 and shop4.us.com; bad23 is on the CERT list as well, shop4 is a name of S
    assert set(frame["domain"]) == {"wallet0.xyz", "wallet1.xyz"} and set(frame["label"]) == {1} and set(frame["source"]) == {"metamask"}
    for name in holdout_v15.FILENAMES:
        table = pd.read_csv(built["processed_dir"] / name)
        assert not set(table["url"]) & set(frame["url"]), name


def test_nothing_of_the_cert_list_or_the_later_state_can_be_learned(built):
    additions_v15.prepare_additions_v15(**built)
    frame = data.load_table(additions_v15.STEM, built["processed_dir"])
    assert not set(frame["domain"]) & set(holdout_v15.load_cert_polska(built["bundled_dir"])["domain"])
    assert not set(frame["domain"]) & {f"wallet{n}.xyz" for n in range(2, 12)}


@pytest.mark.parametrize("name", holdout_v15.FILENAMES)
def test_without_the_evaluation_sets_there_are_no_additions(built, name):
    (built["processed_dir"] / name).unlink()
    with pytest.raises(FileNotFoundError, match=name.removesuffix(".csv")):
        additions_v15.prepare_additions_v15(**built)


def test_the_table_is_pinned(built, monkeypatch):
    first = additions_v15.prepare_additions_v15(**built)
    path = built["processed_dir"] / f"{additions_v15.STEM}.csv"
    assert first["sha256"] == sha256_file(path) == additions_v15.prepare_additions_v15(**built)["sha256"]
    before = path.read_bytes()
    monkeypatch.setattr(config, "ADDITIONS_V15_SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError):
        additions_v15.prepare_additions_v15(**built)
    assert path.read_bytes() == before


needs_real = pytest.mark.skipif(not (config.PROCESSED_DIR / "train_additions_v15.csv").is_file(), reason="run scripts/build_additions_v15.py first")


@needs_real
def test_the_real_additions_share_no_domain_with_any_evaluation_set():
    frame = data.load_table(additions_v15.STEM)
    assert sha256_file(config.PROCESSED_DIR / f"{additions_v15.STEM}.csv") == config.ADDITIONS_V15_SHA256 and frame["domain"].is_unique
    domains = set(frame["domain"])
    for name in (*config.SPLIT_NAMES, *holdout_v15.EARLIER_TABLES):
        assert not domains & set(data.load_table(name)["domain"]), name
    assert not domains & set(holdout.load_holdout(filename=holdout_v15.FILENAME)["domain"])
    assert not domains & set(pd.read_csv(config.PROCESSED_DIR / holdout_v15.METAMASK_FILENAME)["domain"])
    assert not domains & set(holdout_v15.load_cert_polska()["domain"])
