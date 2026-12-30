"""``scripts/compare_additions_v16.py``: the trials that decided against the training additions of v1.6 (D-139).

The flaw they were built to find: ordinary sites came into the training data with their pages, phishing domains without,
and a test set from the same builder had the same habit, so it praised the shortcut. The question that shows it is what
a phishing name gets when the path of an ordinary page stands behind it.
"""

from __future__ import annotations

import importlib.util
import json

import pandas as pd
import pytest

from phishguard import additions_v16, config, data


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("compare_additions_v16", config.PROJECT_ROOT / "scripts" / "compare_additions_v16.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_an_address_without_its_page_keeps_scheme_and_host(script):
    assert [script.bare(url) for url in ("http://www.a.xyz/shop/1.html?x=/y#z", "https://b.top", "https://c.top/")] == ["http://www.a.xyz/", "https://b.top/", "https://c.top/"]


def test_every_phishing_name_gets_three_paths_of_ordinary_pages_and_nothing_of_the_host_changes(script):
    names, ordinary = ["https://bad.xyz/", "http://worse.top/"], ["https://shop.org/a/b.html", "https://news.net/2026/12?id=3", "https://home.org/"]
    swapped = script.with_paths_of(names, ordinary, seed=1)
    assert len(swapped) == 6 and [script.bare(url) for url in swapped] == [name for name in names for _ in range(3)]
    assert {url.split("/", 3)[3] for url in swapped} <= {"a/b.html", "2026/12?id=3"}  # a home page has no path to give
    assert swapped == script.with_paths_of(names, ordinary, seed=1)


def test_links_with_a_path_take_the_place_of_listed_domains_ending_by_ending(script):
    listed = pd.DataFrame({"url": [f"https://bad{n}.xyz/" for n in range(20)] + [f"https://bad{n}.top/" for n in range(10)], "tld": ["xyz"] * 20 + ["top"] * 10})
    links = pd.DataFrame({"url": [f"https://link{n}.xyz/pay" for n in range(30)] + ["https://link.top/pay"], "ending": ["xyz"] * 30 + ["top"]})
    kept, taken = script.replace_by_links(listed, links, share=0.45, seed=1)
    assert taken["ending"].value_counts().to_dict() == {"xyz": 9, "top": 1}  # as many as there are
    assert kept["tld"].value_counts().to_dict() == {"xyz": 11, "top": 9} and len(kept) + len(taken) == len(listed)


BASE = {"names_with_ordinary_path_low": 0.235, "real_pages_high": 0.987, "n_home_high": 0.48, "n_home_weighted": 0.284, "ordinary_high": 0.0164, "phishing_high": 0.568, "phishing_at_equal_alarms": 0.568, "validation_recall": 0.697}
JUST_INSIDE = {"names_with_ordinary_path_low": 0.02, "real_pages_high": -0.01, "n_home_high": -0.10, "n_home_weighted": -0.05, "ordinary_high": 0.0, "phishing_high": -0.05, "phishing_at_equal_alarms": -0.01, "validation_recall": -0.01}


def test_half_of_the_listed_domains_is_half_of_each_ending_and_keeps_every_column(script):
    """`groupby(...).apply(...)` drops the column it groups by. A first trial lost the ending of 11,270 rows that way, and the
    variant looked as if it had no phishing at all (docs/PROGRESS.md, correction to Phase E2)."""
    listed = pd.DataFrame({"url": [f"https://a{i}.top/" for i in range(8)] + [f"https://b{i}.xyz/" for i in range(4)], "tld": ["top"] * 8 + ["xyz"] * 4, "label": 1})
    half = script.half_of(listed, seed=16)
    assert list(half.columns) == list(listed.columns) and half["tld"].value_counts().to_dict() == {"top": 4, "xyz": 2}
    assert all(url.rsplit(".", 1)[1] == f"{ending}/" for url, ending in zip(half["url"], half["tld"], strict=True))
    assert half["url"].is_unique and script.half_of(listed, seed=16).equals(half)


def test_a_variant_exactly_on_every_limit_passes(script):
    assert script.rules({key: BASE[key] + change for key, change in JUST_INSIDE.items()}, BASE) == {number: True for number in range(1, 7)}


@pytest.mark.parametrize(("key", "worse", "number"), [("names_with_ordinary_path_low", 0.001, 1), ("real_pages_high", -0.001, 2), ("n_home_high", 0.001, 3), ("n_home_weighted", 0.001, 3),
                                                      ("ordinary_high", 0.0002, 4), ("phishing_high", -0.001, 5), ("phishing_at_equal_alarms", -0.001, 5), ("validation_recall", -0.001, 6)])
def test_each_limit_is_the_one_that_was_written_down_before_the_trials(script, key, worse, number):
    row = {name: BASE[name] + change for name, change in JUST_INSIDE.items()}
    row[key] += worse
    assert script.rules(row, BASE) == {n: n != number for n in range(1, 7)}


def test_the_saved_trials_are_why_16_is_not_fitted_on_its_additions(script):
    path = config.REPORTS_DIR / f"{script.STEM}.json"
    if not path.is_file():
        pytest.skip(r"run scripts\compare_additions_v16.py first")
    variants = json.loads(path.read_text(encoding="utf-8"))["variants"]
    base = variants[script.REFERENCE]
    assert set(variants) == set(script.VARIANTS)
    passed = [name for name, row in variants.items() if name != script.REFERENCE and all(script.rules(row, base).values())]
    assert not passed and additions_v16.STEM not in data.TRAINING_ADDITIONS
    assert variants["as built"]["names_with_ordinary_path_low"] > 2 * base["names_with_ordinary_path_low"]  # the shortcut
