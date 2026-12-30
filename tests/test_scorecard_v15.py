"""The scorecard of v1.5: every limit is the one that docs/BRIEF_V1_5.md, section 5, wrote down before any score."""

from __future__ import annotations

import copy

import numpy as np
import pytest

from phishguard import scorecard_v14
from phishguard import scorecard_v15 as card


def _summary() -> dict:
    def tally(rows, high, medium=0):
        return {"rows": rows, "high": high, "medium": medium, "low": rows - high - medium, "errors": 0}

    sets = {
        "legit_signin": tally(440, 9, 10), "lookalike_tricks": tally(118, 118), "hosted_phishing": tally(78, 78), "legit_idn": tally(437, 22, 75),
        "blogspot_country": tally(40, 30, 10), "tenant_names": {**tally(80, 76, 2), "caught": 40, "of": 40, "not_low": 38, "plain": 40}, "lookalike_unlisted": tally(128, 97, 31),
    }
    blogspot = {"telltale_or_page": tally(30, 30), "bare_plain": tally(10, 0, 10)}
    return {
        "e": {"rows": 10_723, "phishing": 4_432, "legitimate_at_high": {"new": 0.018, "old": 0.0186}, "pr_auc": {"new": 0.90, "old": 0.8875},
              "recall_at_those": {"new": 0.54, "old": 0.508, "difference": 0.032}, "recall_at_own_threshold": {"new": 0.53, "old": 0.508, "difference": 0.022}},
        "m": {"rows": 2_000, "new": 0.60, "old": 0.425},
        "s": {"frozen": {"legitimate": {"rows": 1_535, "new": 0.10, "old": 0.868}, "phishing": {"rows": 1_046, "new": 0.95, "old": 0.972}}},
        "targeted": {"new": sets, "blogspot": blogspot, "old": copy.deepcopy(sets), "blogspot_old": copy.deepcopy(blogspot)},
        "validation": {"operating": {"recall": 0.697}}, "validation_recall_of_1_4": 0.7069,
        "baseline_on_file": True,
    }


def _verdicts(summary) -> dict[int, str]:
    return {line["number"]: line["verdict"] for line in card.targets(summary)}


def test_every_target_of_the_brief_has_a_line_and_a_good_release_passes_them():
    assert _verdicts(_summary()) == {**{number: "PASS" for number in range(1, 13)}, 13: "NOT VERIFIED"}


@pytest.mark.parametrize(
    ("number", "path", "value"),
    [
        (1, ("e", "rows"), 10_722),
        (2, ("baseline_on_file",), False),
        (3, ("e", "recall_at_those", "difference"), 0.0149),
        (4, ("e", "pr_auc", "new"), 0.8875),
        (5, ("e", "legitimate_at_high", "new"), 0.0201),
        (6, ("e", "recall_at_own_threshold", "difference"), -0.0001),
        (7, ("m", "new"), 0.5249),
        (8, ("s", "frozen", "legitimate", "new"), 0.4341),
        (9, ("s", "frozen", "phishing", "new"), 0.9219),
        (10, ("targeted", "new", "lookalike_unlisted", "low"), 1),
        (10, ("targeted", "new", "lookalike_tricks", "low"), 1),
        (11, ("targeted", "new", "legit_signin", "high"), 10),
        (11, ("targeted", "new", "legit_idn", "high"), 23),
        (11, ("targeted", "new", "hosted_phishing", "high"), 77),
        (11, ("targeted", "new", "lookalike_unlisted", "high"), 96),
        (11, ("targeted", "new", "tenant_names", "not_low"), 37),
        (11, ("targeted", "blogspot", "bare_plain", "low"), 1),
        (12, ("validation", "operating", "recall"), 0.6868),
    ],
)
def test_each_limit_is_the_one_that_was_written_down(number, path, value):
    summary = _summary()
    place = summary
    for key in path[:-1]:
        place = place[key]
    place[path[-1]] = value
    verdicts = _verdicts(summary)
    assert verdicts[number] == "FAIL"
    assert [key for key, verdict in verdicts.items() if verdict == "FAIL"] == [number]


def test_a_number_exactly_on_a_limit_is_inside_it():
    summary = _summary()
    summary["e"]["recall_at_those"]["difference"] = 0.015
    summary["e"]["legitimate_at_high"]["new"] = 0.02
    summary["e"]["recall_at_own_threshold"]["difference"] = 0.0
    summary["m"]["new"] = 0.425 + 0.10
    summary["s"]["frozen"]["legitimate"]["new"] = 0.434
    summary["s"]["frozen"]["phishing"]["new"] = 0.972 - 0.05
    summary["validation"]["operating"]["recall"] = 0.7069 - 0.02
    assert "FAIL" not in _verdicts(summary).values()


def test_phishing_listed_on_one_day_is_drawn_together():
    rng = np.random.default_rng(3)
    labels = np.repeat([0, 1], [2_000, 600])
    day = np.where(labels == 1, np.arange(2_600) % 6, -1)
    old = np.concatenate([rng.beta(1, 6, 2_000), rng.beta(4, 3, 600)])
    new = np.where((labels == 1) & (day < 3), np.minimum(old + 0.3, 1.0), old)  # half of the days are better, whole days at a time
    rows = {"new_threshold": 0.7, "old_threshold": 0.7, "blocks": np.where(labels == 0, np.arange(2_600) % 200, -1), "resamples": 300}
    alone, together = scorecard_v14.compare(labels, new, old, **rows), scorecard_v14.compare(labels, new, old, **rows, phishing_blocks=day)
    for name in ("recall_at_those", "recall_at_own_threshold"):
        assert together[name]["difference"] == alone[name]["difference"]
        assert together[name]["high"] - together[name]["low"] > 2 * (alone[name]["high"] - alone[name]["low"])  # six days say less than 600 rows
    assert together["phishing_blocks"] == 6 and "phishing_blocks" not in alone


def test_a_sold_name_is_found_by_any_page_under_it():
    import pandas as pd

    pages = pd.DataFrame({"url": ["https://www.firm.uk.com/about", "https://shop.other.sa.com/"], "block": ["7", "12"]})
    assert card.sold_blocks(["other.sa.com", "firm.uk.com"], pages).tolist() == [12, 7]


def test_the_scorecard_refuses_another_model(tiny_model_dir, monkeypatch, tmp_path):
    from phishguard import model

    trained, metadata = model.load_model(tiny_model_dir)
    monkeypatch.setattr(model, "load_model", lambda model_dir=None: (type(trained)(**{**trained.__dict__, "version": "1.4"}), metadata))
    with pytest.raises(ValueError, match="judges model 1.5"):
        card.run_release(tiny_model_dir, tmp_path)
    assert not list(tmp_path.iterdir())


def test_the_page_names_every_target_and_every_set():
    summary = _summary()
    part = {"new": 0.5, "old": 0.4, "difference": 0.1, "low": 0.05, "high": 0.15}
    summary.update(model_version="1.5", model_sha256="a" * 64, threshold=0.84, threshold_low=0.45, holdout_uses=[{}],
                   months={"2026-12": {"pages": 6_291, "rate": 0.018, "low": 0.01, "high": 0.02}}, challenge={"rows": 10, "correct": 9},
                   test_split_of_1_0={"pr_auc": 0.95, "recall": 0.7, "fpr": 0.005})
    summary["e"].update({key: {**part, "new": summary["e"][key]["new"], "old": summary["e"][key]["old"]} for key in ("recall_at_those", "pr_auc", "legitimate_at_high", "recall_at_own_threshold")},
                        blocks=900, phishing_blocks=22, false_alarms_of_the_old_model=117, false_alarms={"before": 117, "now": 110, "repaired": 20, "new": 13},
                        misses={"before": 2_181, "now": 2_080, "repaired": 201, "new": 100}, levels={"legitimate": {"High": 1, "Medium": 1, "Low": 1}, "phishing": {"High": 1, "Medium": 1, "Low": 1}}, raised={"legitimate": 0, "phishing": 3})
    summary["m"].update(difference=0.175, low=0.15, high=0.2)
    halves = {"legitimate": {"rows": 1_535, "new": 0.1, "old": 0.868, "low": 0.08, "high": 0.12}, "phishing": {"rows": 1_046, "new": 0.95, "old": 0.972, "low": 0.93, "high": 0.97}}
    summary["s"] = {"frozen": halves, "development": halves}
    summary["targets"] = card.targets(summary)
    text = card.render(summary)
    assert all(f"| {line['number']} | {line['target']} |" in text for line in summary["targets"])
    assert all(word in text for word in ("CERT Polska", "MetaMask", "sold", "`legit_signin`", "22 days"))
