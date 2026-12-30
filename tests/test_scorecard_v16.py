"""The scorecard of v1.6: every limit is the one that docs/BRIEF_V1_6.md, section 5, wrote down before any score."""

from __future__ import annotations

import copy

import numpy as np
import pandas as pd
import pytest

from phishguard import additions_v16, data, holdout_v16
from phishguard import scorecard_v16 as card


def _summary() -> dict:
    def tally(rows, high, medium=0):
        return {"rows": rows, "high": high, "medium": medium, "low": rows - high - medium, "errors": 0}

    sets = {
        "legit_signin": tally(440, 9, 9), "lookalike_tricks": tally(118, 118), "hosted_phishing": tally(78, 78), "legit_idn": tally(437, 19, 72),
        "blogspot_country": tally(40, 27, 13), "tenant_names": {**tally(80, 76, 2), "caught": 40, "of": 40, "not_low": 38, "plain": 40}, "lookalike_unlisted": tally(128, 96, 32),
    }
    blogspot = {"telltale_or_page": tally(30, 27, 3), "bare_plain": tally(10, 0, 10)}

    def pair(new, old):
        return {"new": new, "old": old, "difference": new - old}

    return {
        "f": {"rows": 10_723, "phishing": 4_432, "legitimate_at_high": pair(0.019, 0.0146), "recall_at_own_threshold": pair(0.52, 0.551), "medium_or_high": pair(0.80, 0.808)},
        "n": {"frozen": {"rows": 3_685, "high": pair(0.17, 0.453), "medium_or_high": pair(0.45, 0.807), "weighted": pair(0.12, 0.235)}},
        "separation": pair(0.58, 0.375),
        "lures": {kind: {"pages": 240, "milder": 0, "milder_in_1_5": 60} for kind in card.READ_KINDS} | {"typing error": {"pages": 240, "milder": 12, "milder_in_1_5": 9}},
        "spent": {"MetaMask": pair(0.648, 0.6405), "links": pair(0.79, 0.7833), "sold": pair(0.09, 0.0984)},
        "targeted": {"new": sets, "blogspot": blogspot, "old": copy.deepcopy(sets), "blogspot_old": copy.deepcopy(blogspot)},
        "validation": {"operating": {"recall": 0.7051}}, "validation_recall_of_1_5": 0.6985,
        "overlaps": {"domains": 0, "trained_on_the_material_of_n": False}, "baseline_on_file": True,
    }


def _verdicts(summary) -> dict[int, str]:
    return {line["number"]: line["verdict"] for line in card.targets(summary)}


def test_every_target_of_the_brief_has_a_line_and_a_good_release_passes_them():
    assert _verdicts(_summary()) == {**{number: "PASS" for number in range(1, 14)}, 14: "NOT VERIFIED"}


@pytest.mark.parametrize(
    ("number", "path", "value"),
    [
        (1, ("f", "rows"), 10_722),
        (1, ("overlaps", "domains"), 1),
        (1, ("overlaps", "trained_on_the_material_of_n"), True),
        (2, ("baseline_on_file",), False),
        (3, ("n", "frozen", "high", "new"), 0.2266),
        (4, ("n", "frozen", "medium_or_high", "new"), 0.5381),
        (5, ("n", "frozen", "weighted", "new"), 0.235),
        (6, ("f", "legitimate_at_high", "new"), 0.0201),
        (7, ("f", "recall_at_own_threshold", "difference"), -0.0701),
        (8, ("f", "medium_or_high", "difference"), -0.0201),
        (9, ("separation", "difference"), 0.0999),
        (10, ("lures", "digit", "milder"), 1),
        (10, ("lures", "hosted lure", "milder"), 1),
        (11, ("spent", "MetaMask", "difference"), -0.0101),
        (11, ("spent", "links", "difference"), -0.0101),
        (11, ("spent", "sold", "difference"), 0.0101),
        (12, ("targeted", "new", "lookalike_unlisted", "low"), 1),
        (12, ("targeted", "new", "lookalike_tricks", "low"), 1),
        (12, ("targeted", "new", "legit_signin", "high"), 10),
        (12, ("targeted", "new", "legit_idn", "high"), 20),
        (12, ("targeted", "new", "hosted_phishing", "high"), 77),
        (12, ("targeted", "new", "lookalike_unlisted", "high"), 95),
        (12, ("targeted", "new", "tenant_names", "not_low"), 37),
        (12, ("targeted", "blogspot", "bare_plain", "low"), 1),
        (13, ("validation", "operating", "recall"), 0.6884),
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
    summary["n"]["frozen"]["high"]["new"] = 0.453 / 2
    summary["n"]["frozen"]["medium_or_high"]["new"] = 0.807 * 2 / 3
    summary["f"]["legitimate_at_high"]["new"] = 0.02
    summary["f"]["recall_at_own_threshold"]["difference"] = -0.07
    summary["f"]["medium_or_high"]["difference"] = -0.02
    summary["separation"]["difference"] = 0.10
    summary["spent"]["MetaMask"]["difference"] = -0.01
    summary["spent"]["sold"]["difference"] = 0.01
    summary["validation"]["operating"]["recall"] = 0.6985 - 0.01
    assert "FAIL" not in _verdicts(summary).values()


# --------------------------------------------------------------------------------------------------
# how the numbers are made
# --------------------------------------------------------------------------------------------------


def test_a_paired_difference_is_drawn_in_whole_groups():
    before = np.tile([True, False], 300)
    now = before | (np.arange(600) < 100)  # the first hundred rows are better, all in one of six groups
    alone, together = card.paired(now, before), card.paired(now, before, np.arange(600) // 100)
    assert alone["difference"] == together["difference"] == pytest.approx(50 / 600) and (alone["new"], alone["old"], alone["rows"]) == (pytest.approx(350 / 600), 0.5, 600)
    assert together["high"] - together["low"] > 3 * (alone["high"] - alone["low"]) and together["low"] == 0.0


def test_the_recall_is_read_where_no_more_than_the_given_share_of_sites_is_flagged():
    sites, phishing = np.arange(100) / 100, np.array([0.895, 0.90, 0.89, 0.2])
    assert card.recall_when_flagged(phishing, sites, 0.10) == 0.5  # ten sites have 0.90 or more; the best threshold that spares the next one (0.89) is just above it
    assert card.recall_when_flagged(np.array([0.5, 0.6]), np.full(50, 0.5), 0.10) == 0.5  # equal scores: all of them or none


def test_the_comparison_within_an_ending_ignores_what_the_ending_itself_says():
    endings = np.repeat(["xyz", "org"], 40)
    base = np.where(endings == "xyz", 0.9, 0.1)  # the ending decides everything
    assert card.same_ending_auc(base, endings, base, endings) == 0.5
    rng = np.random.default_rng(1)
    noise = rng.uniform(0, 0.05, 80)
    assert card.same_ending_auc(base + noise + 0.05, endings, base + noise, endings) > 0.8
    assert np.isnan(card.same_ending_auc(base[:2], endings[:2], base, endings))  # too few of an ending say nothing


def test_the_weighted_rate_follows_the_share_of_the_endings():
    flagged, endings = np.array([1, 1, 0, 0, 0, 0]), np.array(["xyz", "xyz", "cn", "cn", "cn", "cn"])
    assert card.weighted_rate(flagged, endings, {"xyz": 0.001, "cn": 0.003, "org": 0.5}) == pytest.approx(0.25)


def test_a_page_counts_as_milder_when_its_level_is_below_that_of_the_bare_name():
    table = pd.DataFrame({"host": ["a", "a", "a", "b", "b", "b"], "behind": ["nothing", "ordinary page", "ordinary page"] * 2, "kind": ["digit"] * 3 + ["typing error"] * 3})
    levels = np.array(["Medium", "High", "Low", "Low", "Medium", "Low"])
    result = card.lures(table, levels, np.array(["High", "Medium", "High", "Low", "Low", "Low"]))
    assert (result["digit"]["pages"], result["digit"]["milder"], result["digit"]["milder_in_1_5"]) == (2, 1, 1)
    assert (result["typing error"]["milder"], result["typing error"]["milder_in_1_5"]) == (0, 0)
    assert result["digit"]["behind"] == {"High": 1, "Medium": 0, "Low": 1} and result["digit"]["alone_in_1_5"] == {"High": 1, "Medium": 0, "Low": 0}


def test_a_shared_domain_is_found_and_so_is_training_on_the_material_of_n(monkeypatch):
    tables = {holdout_v16.FILENAME.removesuffix(".csv"): ["new.org"], holdout_v16.SITES_FILENAME.removesuffix(".csv"): ["site.xyz"]}
    monkeypatch.setattr(data, "load_table", lambda name, *rest: pd.DataFrame({"domain": tables.get(name, ["old.org"])}))
    assert card.overlaps() == {"domains": 0, "trained_on_the_material_of_n": False}
    tables["train_additions_v15"] = ["new.org", "other.xyz"]
    monkeypatch.setattr(data, "TRAINING_ADDITIONS", (*data.TRAINING_ADDITIONS, additions_v16.STEM))
    assert card.overlaps() == {"domains": 1, "trained_on_the_material_of_n": True}


def test_the_scorecard_refuses_another_model(tiny_model_dir, monkeypatch, tmp_path):
    from phishguard import model

    trained, metadata = model.load_model(tiny_model_dir)
    monkeypatch.setattr(model, "load_model", lambda model_dir=None: (type(trained)(**{**trained.__dict__, "version": "1.5"}), metadata))
    with pytest.raises(ValueError, match="judges model 1.6"):
        card.run_release(tiny_model_dir, tmp_path)
    assert not list(tmp_path.iterdir())


def test_the_page_names_every_target_and_every_set():
    summary = _summary()
    part = {"rows": 10, "new": 0.5, "old": 0.4, "difference": 0.1, "low": 0.05, "high": 0.15}
    levels = {"High": 1, "Medium": 2, "Low": 3}
    summary.update(model_version="1.6", model_sha256="a" * 64, threshold=0.82, threshold_low=0.45, holdout_uses=[{}],
                   months={"2026-12": {"pages": 6_291, "rate": 0.018, "low": 0.01, "high": 0.02}}, challenge={"rows": 10, "correct": 9}, test_split_of_1_0={"pr_auc": 0.95, "recall": 0.7, "fpr": 0.005})
    summary["f"].update({key: {**part, **summary["f"].get(key, {})} for key in ("recall_at_those", "pr_auc", "legitimate_at_high", "recall_at_own_threshold", "medium_or_high")},
                        blocks=900, phishing_blocks=22, false_alarms_of_the_old_model=92, false_alarms={"before": 92, "now": 120, "repaired": 20, "new": 48},
                        misses={"before": 1_990, "now": 2_127, "repaired": 201, "new": 338}, levels={"legitimate": levels, "phishing": levels})
    for half in ("frozen", "development"):
        summary["n"][half] = {**{key: {**part, **summary["n"].get(half, {}).get(key, {})} for key in ("high", "medium_or_high", "weighted")}, "rows": 3_685, "endings": 139, "by_ending": {"xyz": {"rows": 40, "new": 0.7, "old": 0.9}}}
    summary["separation"].update(part, sites=3_685, phishing=3_000, share=0.1, same_ending_auc={"new": 0.86, "old": 0.78})
    for row in summary["lures"].values():
        row.update(hosts=60, alone=levels, behind=levels, alone_in_1_5=levels, behind_in_1_5=levels)
    summary["targets"] = card.targets(summary)
    text = card.render(summary)
    assert all(f"| {line['number']} | {line['target']} |" in text for line in summary["targets"])
    assert all(word in text for word in ("CERT Polska", "MetaMask", "typing error", "`legit_signin`", "22 days", "`.xyz`", "same ending"))
