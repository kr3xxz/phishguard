"""The v1.3 scorecard: the target table of the v1.3 brief and what a frozen summary holds.

The limits tested here were written into ``docs/BRIEF_V1_3.md`` before model 1.2 was scored on any
new set and before any v1.3 model existed. A test in this file fails when a limit is edited.
"""

from __future__ import annotations

import numpy as np
import pytest

from phishguard import scorecard_v13

# What the standing limits refer to: the frozen v1.0 baseline (validation recall, look-alikes caught).
V10 = {"validation": {"recall": 0.7635}, "targeted": {"lookalike_tricks": {"high": 117}}}
# 4,400 phishing rows, not the 4,432 of the real sets: 80% and 83% of it are whole numbers, so the curves are exact
N_LEGITIMATE, N_PHISHING, N_HOME, N_SUBDOMAIN = 7_568, 4_400, 6_111, 250


def _part(rows: int, high: int, medium: int = 0, by_category: dict | None = None) -> dict:
    part = {"rows": rows, "high": high, "medium": medium, "low": rows - high - medium, "errors": 0,
            "share_high": high / rows, "share_medium_or_high": (high + medium) / rows}
    if by_category is not None:
        part["by_category"] = by_category
    return part


def _kind(rows: int, high: int, medium: int = 0) -> dict:
    return {"rows": rows, "high": high, "medium": medium, "low": rows - high - medium, "errors": 0}


def _flat_curve(recall: float, length: int = 400) -> dict:
    """A model that catches the same share of phishing at every number of false alarms."""
    return {"legitimate": N_LEGITIMATE, "phishing": N_PHISHING, "true_positives": [round(recall * N_PHISHING)] * length}


def _long_tail(pr_auc: float, recall: float, false_alarms: int, home: int, subdomain: int, curve_recall: float | None) -> dict:
    part = {
        "pr_auc": pr_auc, "recall": recall, "fpr": false_alarms / N_LEGITIMATE,
        "confusion": {"fp": false_alarms, "tp": round(recall * N_PHISHING)},
        "home_pages": {"rows": N_HOME, "flagged": home, "rate": home / N_HOME},
        "subdomain": {"rows": N_SUBDOMAIN, "flagged": subdomain, "rate": subdomain / N_SUBDOMAIN},
    }
    if curve_recall is not None:
        part["tradeoff"] = _flat_curve(curve_recall)
    return part


def _summary(
    *, signin=(10, 13), lookalikes=118, hosted=78, idn=20, blogspot=(30, 0, 10, 0), tenant=(40, 20, 20, 0), unlisted=120,
    coverage=(19, 20), recall=0.75, fpr=0.0072, pr_auc=0.9450, limit=0.02, options=True,
    holdout=(0.9600, 0.83, 170, 140, 30), h12=(0.9600, 0.83, 170, 140, 30), curve=0.80,
) -> dict:
    """A v1.3 summary. ``blogspot`` = (tell-tale or page at High, plain at High, plain at Medium, plain at Low);
    ``tenant`` = (tell-tale and page at High, bare plain at High, at Medium, at Low);
    ``holdout`` and ``h12`` = (PR-AUC, recall, false alarms, home pages flagged, subdomain hosts flagged)."""
    telltale, plain_high, plain_medium, plain_low = blogspot
    caught, bare_high, bare_medium, bare_low = tenant
    result = {
        "targeted": {
            "legit_signin": _part(440, *signin), "lookalike_tricks": _part(118, lookalikes), "hosted_phishing": _part(78, hosted),
            "legit_idn": _part(200, idn), "blogspot_country": _part(40, telltale + plain_high, plain_medium),
            "tenant_names": _part(80, caught + bare_high, bare_medium, {
                "bare_telltale": _kind(20, caught // 2), "with_page": _kind(20, caught - caught // 2),
                "bare_plain": _kind(40, bare_high, bare_medium),
            }),
            "lookalike_unlisted": _part(128, unlisted),
        },
        "blogspot_kinds": {"telltale_or_page": _kind(30, telltale), "bare_plain": _kind(10, plain_high, plain_medium)},
        "platform_coverage": {"domains": coverage[1], "recognised": coverage[0], "share": coverage[0] / coverage[1],
                              "hosts": 400, "hosts_recognised": 380},
        "validation": {"pr_auc": pr_auc, "recall": recall, "fpr": fpr},
        "long_tail_limit": limit,
    }
    assert plain_high + plain_medium + plain_low == 10 and bare_high + bare_medium + bare_low == 40
    if options:
        result["long_tail_options"] = {"chosen": limit, "options": 6}
    if h12 is not None:
        result["validation_h12"] = _long_tail(*h12, curve_recall=curve)
    if holdout is not None:
        result["holdout"] = _long_tail(*holdout, curve_recall=curve)
    return result


# v1.2 as frozen: on both long-tail sets PR-AUC 0.9569, 174 false alarms, recall 81.84% at its own
# threshold and 80% once its threshold is moved to another number of false alarms; 16% of the
# legitimate hosts with a subdomain flagged; the new targeted sets as nobody has built for them.
V12 = _summary(
    signin=(10, 13), idn=31, blogspot=(30, 0, 8, 2), tenant=(36, 20, 12, 8), unlisted=40, coverage=(15, 20), recall=0.7371,
    holdout=(0.9569, 0.8184, 174, 162, 40), h12=(0.9569, 0.8184, 174, 162, 40), curve=0.80, options=False,
)


def _lines(now: dict) -> list[dict]:
    return scorecard_v13.targets(now, V12, V10)


def _verdicts(now: dict) -> list[str]:
    return [line["verdict"] for line in _lines(now)]


def test_the_table_has_one_line_per_measurable_target_with_both_releases():
    lines = _lines(_summary())
    assert len(lines) == 16 and all(set(line) == {"target", "v1.2", "v1.3", "verdict"} for line in lines)
    assert [line["verdict"] for line in lines] == ["PASS"] * 16
    assert "2.25%" in lines[0]["v1.3"] and "2.30%" in lines[0]["v1.2"]  # 170 and 174 of 7,568
    assert "80.00%" in lines[3]["v1.2"] and "170" in lines[3]["v1.2"]  # v1.2 at the false alarms of v1.3
    assert "12.00%" in lines[4]["v1.3"] and "16.00%" in lines[4]["v1.2"]  # 30 and 40 of 250


@pytest.mark.parametrize(
    ("changes", "failing"),
    [
        ({"holdout": (0.9600, 0.83, 190, 140, 30)}, 0),  # 2.51% of 7,568: just over the 2% limit plus half a point
        ({"holdout": (0.9600, 0.83, 170, 153, 30)}, 1),  # 2.504% of 6,111 home pages
        ({"holdout": (0.9249, 0.83, 170, 140, 30)}, 2),  # more than 0.02 below validation (0.9450)
        ({"pr_auc": 0.9805}, 2),  # above v1.2 by enough, but 0.0205 below a validation split that did better still
        # H12 showed a gain of 0.0031 in PR-AUC; half of it is 0.00155, and the hold-out shows 0.0015
        ({"holdout": (0.9584, 0.83, 170, 140, 30)}, 2),
        # H12 showed 3 points of recall at equal false alarms; half is 1.5, and the hold-out shows 1.4
        ({"holdout": (0.9600, 0.814, 170, 140, 30)}, 3),
        # H12 showed 4 points fewer subdomain hosts flagged (16% to 12%); half is 2, and the hold-out shows 1.6
        ({"holdout": (0.9600, 0.83, 170, 140, 36)}, 4),
        ({"fpr": 0.0101}, 5),
        ({"recall": 0.7434}, 6),  # more than 2 points below v1.0 (76.35%)
        ({"signin": (23, 0)}, 7),  # 5.2% at High
        ({"signin": (10, 35)}, 7),  # 10.2% at Medium or High
        ({"lookalikes": 116}, 8),  # above 95% of 118, but below the standing 117
        ({"hosted": 77}, 9),
        ({"idn": 21}, 10),  # 10.5% of 200
        ({"blogspot": (28, 0, 10, 0)}, 11),  # 28 of the 30 with a page or tell-tale words
        ({"blogspot": (30, 0, 9, 1)}, 11),  # one bare address with a name without meaning at Low
        ({"tenant": (37, 20, 20, 0)}, 12),  # 92.5% of the 40 with a page or a tell-tale name
        ({"tenant": (40, 20, 17, 3)}, 12),  # 92.5% of the 40 bare plain names at Medium or High
        ({"unlisted": 115}, 13),  # 89.8% of 128
        ({"coverage": (17, 20)}, 14),  # 85%
    ],
)
def test_each_target_fails_on_its_own_number_and_only_then(changes, failing):
    expected = ["PASS"] * 16
    expected[failing] = "FAIL"
    assert _verdicts(_summary(**changes)) == expected


@pytest.mark.parametrize(
    "changes",
    [
        {"holdout": (0.9600, 0.83, 189, 140, 30)},  # 2.497%
        {"holdout": (0.9600, 0.83, 170, 152, 30)},  # 2.487% of the home pages
        {"holdout": (0.9585, 0.83, 170, 140, 30)},  # 0.0016 above v1.2, half of H12's 0.0031 is 0.00155
        {"holdout": (0.9600, 0.83, 170, 140, 30), "pr_auc": 0.9800},  # exactly 0.02 below validation
        {"holdout": (0.9900, 0.83, 170, 140, 30)},  # a hold-out far above validation is no failure (D-072)
        {"holdout": (0.9600, 0.815, 170, 140, 30)},  # exactly half of H12's 3 points
        {"holdout": (0.9600, 0.83, 170, 140, 35)},  # exactly 2 points fewer subdomain hosts flagged
        {"recall": 0.7435},  # exactly two points below v1.0
        {"signin": (22, 22)},  # exactly 5% and 10%
        {"lookalikes": 117},
        {"idn": 20},  # exactly 10%
        {"blogspot": (29, 0, 10, 0)},  # 29 of 30, and no bare address at Low
        {"tenant": (38, 0, 38, 2)},  # exactly 95% twice
        {"unlisted": 116},  # 90.6% of 128
        {"coverage": (18, 20)},  # exactly 90%
    ],
)
def test_a_number_on_its_limit_is_inside_it(changes):
    assert _verdicts(_summary(**changes)) == ["PASS"] * 16


def test_targets_one_and_two_follow_the_long_tail_limit_that_the_model_was_built_with():
    looser = _summary(limit=0.025, holdout=(0.9600, 0.83, 225, 180, 30))  # 2.97% and 2.95% against 2.5% + 0.5
    assert _verdicts(looser)[:2] == ["PASS", "PASS"]
    stricter = _summary(limit=0.015, holdout=(0.9600, 0.83, 170, 140, 30))  # 2.25% against 1.5% + 0.5
    assert _verdicts(stricter)[:2] == ["FAIL", "FAIL"]
    assert "2.0%" in _lines(stricter)[0]["target"] and "3.0%" in _lines(looser)[0]["target"]


def test_a_release_that_shows_nothing_on_h12_must_still_not_be_worse_on_the_hold_out():
    # H12: exactly v1.2's numbers, so half of the gain is zero. The hold-out may not fall below v1.2.
    same = (0.9569, 0.80, 174, 162, 40)
    assert _verdicts(_summary(h12=same, holdout=(0.9569, 0.80, 174, 140, 40)))[2:5] == ["PASS", "PASS", "PASS"]
    assert _verdicts(_summary(h12=same, holdout=(0.9568, 0.80, 174, 140, 40)))[2] == "FAIL"
    assert _verdicts(_summary(h12=same, holdout=(0.9569, 0.799, 174, 140, 40)))[3] == "FAIL"
    assert _verdicts(_summary(h12=same, holdout=(0.9569, 0.80, 174, 140, 41)))[4] == "FAIL"
    # worse on H12 than v1.2: the bar does not sink below "not worse than v1.2"
    worse = (0.9500, 0.78, 174, 162, 50)
    assert _verdicts(_summary(h12=worse, holdout=(0.9569, 0.80, 174, 140, 40)))[2:5] == ["PASS", "PASS", "PASS"]


def test_the_hold_out_targets_are_not_verified_until_the_hold_out_has_been_scored():
    lines = _lines(_summary(holdout=None))
    assert [line["verdict"] for line in lines] == ["NOT VERIFIED"] * 5 + ["PASS"] * 11
    assert all(line["v1.3"] == "not scored" for line in lines[:5])
    # what the final model shows on H12 is already in the table: half of it is what the hold-out has to show
    assert "0.0031" in lines[2]["target"] and "3.00" in lines[3]["target"] and "4.00" in lines[4]["target"]


def test_the_table_of_the_long_tail_limit_is_a_target_of_its_own():
    lines = _lines(_summary(options=False))
    assert lines[15]["verdict"] == "NOT VERIFIED" and [line["verdict"] for line in lines[:15]] == ["PASS"] * 15
    moved = _summary()
    moved["long_tail_options"]["chosen"] = 0.025  # the table chose another limit than the model was built with
    assert _lines(moved)[15]["verdict"] == "FAIL"


def test_a_false_alarm_count_beyond_the_frozen_curve_cannot_pass_the_recall_target():
    short = {**V12, "holdout": {**V12["holdout"], "tradeoff": _flat_curve(0.80, length=100)}}
    lines = scorecard_v13.targets(_summary(), short, V10)
    assert lines[3]["verdict"] == "FAIL" and "beyond" in lines[3]["v1.2"]


# --------------------------------------------------------------------------------------------------
# what the hosting list recognises in a phishing file that it was not made from
# --------------------------------------------------------------------------------------------------


class _Popular:
    def __init__(self, domains: set[str]) -> None:
        self._domains = domains

    def rank(self, domain: str):
        return 1 if domain in self._domains else None


def test_platform_coverage_counts_ranked_domains_with_many_phishing_hosts_and_how_many_the_list_knows():
    urls = [f"https://tenant{n}.github.io/login" for n in range(6)]  # a listed platform: 6 hosts, all user content
    urls += [f"http://shop{n}.bigstore.com/" for n in range(5)]  # ranked, five hosts, not a platform
    urls += [f"http://u{n}.smallhost.net/x" for n in range(9)]  # many hosts, but not ranked: not counted
    urls += [f"http://www.few{n}.example.org/" for n in range(2)] + ["http://203.0.113.9/a", "not a url"]
    urls += [f"http://a{n}.rare.com/" for n in range(4)]  # ranked, but only four hosts
    popular = _Popular({"github.io", "bigstore.com", "rare.com", "example.org"})
    result = scorecard_v13.platform_coverage(urls, popular)
    assert result == {"domains": 2, "recognised": 1, "share": 0.5, "hosts": 11, "hosts_recognised": 6}
    assert scorecard_v13.platform_coverage([], popular) == {"domains": 0, "recognised": 0, "share": None, "hosts": 0, "hosts_recognised": 0}


def test_a_domain_counts_as_recognised_when_at_least_half_of_its_hosts_are_user_content():
    urls = [f"https://sites.google.com/view/page{n}" for n in range(3)]  # one host, user content
    urls += ["https://docs.google.com/forms/x", "https://drive.google.com/file/y"]  # two more user-content hosts
    urls += [f"https://app{n}.google.com/" for n in range(3)]  # three hosts that are not
    popular = _Popular({"google.com"})
    assert scorecard_v13.platform_coverage(urls, popular)["recognised"] == 1  # three of six hosts
    urls.append("https://another.google.com/")  # three of seven
    assert scorecard_v13.platform_coverage(urls, popular)["recognised"] == 0


# --------------------------------------------------------------------------------------------------
# row by row against the frozen verdicts of the release before
# --------------------------------------------------------------------------------------------------


def test_errors_are_compared_with_the_release_before_row_by_row():
    labels = np.array([0, 0, 0, 1, 1, 1])
    old = np.array(["High", "High", "Low", "Low", "Medium", "High"])
    flagged = np.array([True, False, True, True, False, True])
    result = scorecard_v13.against_baseline(labels, flagged, old)
    assert result["false_alarms"] == {"before": 2, "now": 2, "repaired": 1, "kept": 1, "new": 1}
    assert result["misses"] == {"before": 2, "now": 1, "repaired": 1, "kept": 1, "new": 0}
    with pytest.raises(ValueError, match="do not belong together"):
        scorecard_v13.against_baseline(labels, flagged, old[:-1])


# --------------------------------------------------------------------------------------------------
# the summary that is frozen as the v1.2 baseline and compared later
# --------------------------------------------------------------------------------------------------


def _card(tiny_frame, tiny_model_dir) -> tuple[dict, dict]:
    """A scorecard made of the tiny data, with the sources of a hold-out, and what the test knows about it."""
    from phishguard import config, model, scorecard, scorecard_v12

    frame = tiny_frame.copy()
    deep = (frame["path_length"] > 0) | (frame["query_length"] > 0)
    frame["source"] = np.where(frame["label"] == 1, "phishing_database", np.where(deep, "gdelt_2026", "commoncrawl"))
    trained, _ = model.load_model(tiny_model_dir)
    probabilities = trained.probabilities(frame)
    labelled = scorecard.score_frame(frame, model_dir=tiny_model_dir, ranks={})
    legitimate = (frame["label"] == 0).to_numpy()
    home = legitimate & ~deep.to_numpy()
    subdomain = legitimate & (frame["n_subdomains"] > 0).to_numpy()
    flagged = probabilities >= trained.threshold
    curve = scorecard_v12.tradeoff_curve(frame["label"].to_numpy(), probabilities, max_false_positives=int(legitimate.sum()))
    names = (*config.TARGETED_SETS, *config.TARGETED_SETS_V12, *config.TARGETED_SETS_V13)
    targeted = {name: {"rows": 4, "high": 1, "medium": 1, "low": 2, "errors": 0, "share_high": 0.25, "share_medium_or_high": 0.5,
                       "by_category": {"a": {"rows": 4, "high": 1, "medium": 1, "low": 2, "errors": 0}}, "items": []} for name in names}
    card = {
        "targeted": targeted,
        "blogspot_kinds": {"telltale_or_page": _kind(30, 30), "bare_plain": _kind(10, 0, 8)},
        "platform_coverage": {"domains": 20, "recognised": 15, "share": 0.75, "hosts": 300, "hosts_recognised": 250},
        "challenge": {"rows": 76, "correct": 70, "misses": []},
        "validation": labelled, "long_tail_validation": labelled, "test": labelled,
        "validation_h12": {**labelled, "tradeoff": curve}, "holdout": {**labelled, "tradeoff": curve},
        "long_tail_limit": 0.02,
        "model_version": labelled["model_version"], "model_sha256": labelled["model_sha256"],
    }
    known = {
        "home": {"rows": int(home.sum()), "flagged": int((flagged & home).sum())},
        "subdomain": {"rows": int(subdomain.sum()), "flagged": int((flagged & subdomain).sum())},
    }
    return card, known


def test_the_summary_keeps_what_the_targets_need_and_drops_the_bulk(tiny_frame, tiny_model_dir):
    card, known = _card(tiny_frame, tiny_model_dir)
    frozen = scorecard_v13.summary(card)
    assert set(frozen["targeted"]) == {"legit_signin", "lookalike_tricks", "hosted_phishing", "legit_idn", "blogspot_country",
                                       "tenant_names", "lookalike_unlisted"}
    assert "items" not in frozen["targeted"]["tenant_names"] and frozen["targeted"]["tenant_names"]["by_category"]["a"]["high"] == 1
    for name in ("validation", "long_tail_validation", "validation_h12", "test", "holdout"):
        assert frozen[name]["rows"] == len(tiny_frame) and 0.0 <= frozen[name]["pr_auc"] <= 1.0
        assert frozen[name]["confusion"]["fp"] == card[name]["operating"]["fp"]
    for name in ("long_tail_validation", "validation_h12", "holdout"):
        for slice_name in ("home", "subdomain"):
            entry = frozen[name]["home_pages" if slice_name == "home" else "subdomain"]
            assert (entry["rows"], entry["flagged"]) == (known[slice_name]["rows"], known[slice_name]["flagged"])
            # the tiny data has no legitimate host with a subdomain: a slice without rows has no rate
            assert entry["rate"] == (pytest.approx(entry["flagged"] / entry["rows"]) if entry["rows"] else None)
        assert frozen[name]["crawled_pages"]["rows"] >= frozen[name]["home_pages"]["rows"]
    assert frozen["holdout"]["tradeoff"] == card["holdout"]["tradeoff"] == frozen["validation_h12"]["tradeoff"]
    assert "tradeoff" not in frozen["validation"] and "home_pages" not in frozen["validation"]
    assert frozen["blogspot_kinds"]["bare_plain"]["medium"] == 8 and frozen["platform_coverage"]["recognised"] == 15
    assert frozen["long_tail_limit"] == 0.02


def test_a_summary_goes_through_the_target_table(tiny_frame, tiny_model_dir):
    card, _ = _card(tiny_frame, tiny_model_dir)
    frozen = scorecard_v13.summary(card)
    lines = scorecard_v13.targets(frozen, frozen, V10)
    assert len(lines) == 16 and {line["verdict"] for line in lines} <= {"PASS", "FAIL", "NOT VERIFIED"}
    # a model against itself: nothing gained on H12, so "not worse than before" is the bar. PR-AUC meets it
    # exactly; the recall line compares with the best the curve allows; the tiny data has no legitimate
    # host with a subdomain, and a slice without rows cannot be judged.
    assert lines[2]["verdict"] == "PASS" and lines[4]["verdict"] == "NOT VERIFIED"
    assert lines[15]["verdict"] == "NOT VERIFIED"  # no table of the long-tail limit in this card


def test_the_blogspot_set_splits_into_the_two_kinds_of_the_brief():
    items = [{"risk_level": "High"}] * 28 + [{"risk_level": "Medium"}] * 2 + [{"risk_level": "Medium"}] * 8 + [{"risk_level": "Low"}] * 2
    notes = ["brand in the blog name with a sign-in page"] * 30 + ["invented blog name without meaning; bare address"] * 10
    kinds = scorecard_v13.blogspot_kinds(items, notes)
    assert kinds == {
        "telltale_or_page": {"rows": 30, "high": 28, "medium": 2, "low": 0, "errors": 0},
        "bare_plain": {"rows": 10, "high": 0, "medium": 8, "low": 2, "errors": 0},
    }


# --------------------------------------------------------------------------------------------------
# the frozen baseline of v1.2
# --------------------------------------------------------------------------------------------------


def test_the_frozen_v12_baseline_is_the_released_model_on_the_frozen_sets_and_has_not_been_edited():
    import json

    from phishguard import config, scorecard_v12
    from phishguard.integrity import sha256_file

    assert config.BASELINE_V12_SHA256, "the v1.2 baseline must be frozen before any model change (v1.3, Phase A)"
    assert sha256_file(config.BASELINE_V12_PATH) == config.BASELINE_V12_SHA256
    text = config.BASELINE_V12_PATH.read_text(encoding="utf-8")
    baseline = json.loads(text)
    assert baseline["model_version"] == "1.2"
    assert baseline["model_sha256"] == "7a39565073087466a12567c950891ad1f2afc3061941908be16a15b437232e2f"  # the release of v1.2
    pinned = {**config.TARGETED_SHA256, **config.TARGETED_V12_SHA256, **config.TARGETED_V13_SHA256,
              "holdout": config.HOLDOUT_V13_SHA256, "validation_h12": config.HOLDOUT_V12_SHA256,
              "long_tail_validation": config.HOLDOUT_SHA256}
    for name, digest in pinned.items():
        assert baseline["sets_sha256"][name] == digest, name
    assert "http" not in text and "hxxp" not in text  # totals, slices and curves: never a URL, never a domain name
    assert "not_recognised" not in baseline["platform_coverage"]
    for name in ("validation_h12", "holdout"):
        curve = baseline[name]["tradeoff"]
        assert (curve["legitimate"], curve["phishing"]) == (7_568, 4_432)
        caught = curve["true_positives"]
        assert len(caught) == int(scorecard_v12.CURVE_MAX_FPR * 7_568) + 1 and caught == sorted(caught) and caught[-1] <= 4_432
        # the curve is the best the model can do at each number of false alarms, so it cannot lie below its operating point
        operating = baseline[name]["confusion"]
        assert caught[operating["fp"]] >= operating["tp"] > caught[0]
    # what model 1.2 does on H12 is what v1.2 reported for its hold-out
    h12 = baseline["validation_h12"]
    assert (h12["confusion"]["fp"], h12["confusion"]["tp"], h12["subdomain"]["flagged"], h12["home_pages"]["flagged"]) == (174, 3627, 43, 162)
    assert baseline["long_tail_limit"] == 0.02


def test_the_frozen_baseline_goes_through_the_target_table_as_its_own_successor():
    import json

    from phishguard import config

    baseline = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))
    v10 = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
    lines = scorecard_v13.targets(baseline, baseline, v10)
    verdicts = [line["verdict"] for line in lines]
    assert len(lines) == 16
    # model 1.2 against the targets of v1.3, as measured in Phase A: this is the starting point
    assert verdicts[0] == "FAIL" and verdicts[1] == "FAIL"  # 3.07% and 3.55% on the new hold-out
    assert verdicts[6] == "FAIL"  # validation recall 73.71%
    assert verdicts[11] == "FAIL" and verdicts[12] == "FAIL" and verdicts[13] == "FAIL" and verdicts[14] == "FAIL"
    assert verdicts[15] == "NOT VERIFIED"


# --------------------------------------------------------------------------------------------------
# how sure a difference between two models on the same rows is (the intervals next to targets 3 to 5)
# --------------------------------------------------------------------------------------------------


def _two_models(seed: int = 5, rows: int = 4_000):
    """Labels, a model, a clearly better model, and which rows are hosts with a subdomain."""
    rng = np.random.default_rng(seed)
    labels = (rng.random(rows) < 0.4).astype(int)
    old = np.clip(0.25 + 0.35 * labels + rng.normal(0, 0.22, rows), 0, 1)
    new = np.clip(0.20 + 0.50 * labels + rng.normal(0, 0.15, rows), 0, 1)
    subdomain = rng.random(rows) < 0.1
    return labels, new, old, subdomain


def test_recall_at_a_number_of_false_alarms_is_the_definition_of_the_trade_off_curve():
    from phishguard.scorecard_v12 import recall_at_false_positives, tradeoff_curve

    labels = np.array([1, 1, 1, 1, 0, 0, 0, 0])
    scores = np.array([0.9, 0.8, 0.5, 0.1, 0.8, 0.5, 0.3, 0.2])  # two ties between the classes
    curve = tradeoff_curve(labels, scores, 4)
    for allowed in range(5):
        assert scorecard_v13.recall_at_false_alarms(labels, scores, allowed) == recall_at_false_positives(curve, allowed)
    assert scorecard_v13.recall_at_false_alarms(labels, scores, 0) == 0.25  # only 0.9 lies above every legitimate row
    assert scorecard_v13.recall_at_false_alarms(labels, scores, 1) == 0.5  # 0.8 is caught once its twin may be flagged
    labels, new, old, _ = _two_models()
    curve = tradeoff_curve(labels, old, 60)
    for allowed in (0, 7, 60):
        assert scorecard_v13.recall_at_false_alarms(labels, old, allowed) == pytest.approx(recall_at_false_positives(curve, allowed))


def test_the_three_differences_are_zero_for_one_model_against_itself_and_have_the_sign_of_the_better_model():
    labels, new, old, subdomain = _two_models()
    same = scorecard_v13.holdout_differences(labels, old, old, old >= 0.5, old >= 0.5, subdomain)
    assert same == (0.0, 0.0, 0.0)
    new_high, old_high = new >= 0.45, old >= 0.45
    pr_auc, recall, share = scorecard_v13.holdout_differences(labels, new, old, new_high, old_high, subdomain)
    assert pr_auc > 0.02 and recall > 0.05
    hosts = subdomain & (labels == 0)
    assert share == pytest.approx(old_high[hosts].mean() - new_high[hosts].mean())  # 1.2 minus 1.3: positive is fewer flagged
    # recall is compared at an equal number of false alarms, not at the two thresholds
    allowed = int((new_high & (labels == 0)).sum())
    assert recall == pytest.approx(new_high[labels == 1].mean() - scorecard_v13.recall_at_false_alarms(labels, old, allowed))


def test_paired_intervals_are_repeatable_and_contain_what_they_should():
    labels, new, old, subdomain = _two_models()
    arguments = (labels, new, old, new >= 0.45, old >= 0.45, subdomain)
    first = scorecard_v13.paired_intervals(*arguments, resamples=200, seed=11)
    again = scorecard_v13.paired_intervals(*arguments, resamples=200, seed=11)
    other = scorecard_v13.paired_intervals(*arguments, resamples=200, seed=12)
    assert first == again and first != other
    assert set(first) == {"pr_auc", "recall_at_equal_false_alarms", "flagged_share_of_hosts_with_a_subdomain"}
    for name, entry in first.items():
        assert entry["low"] <= entry["difference"] <= entry["high"], name
        assert 0.0 <= entry["share_of_resamples_above_zero"] <= 1.0
    assert first["pr_auc"]["low"] > 0 and first["recall_at_equal_false_alarms"]["low"] > 0  # the better model is better beyond chance
    assert first["pr_auc"]["share_of_resamples_above_zero"] == 1.0
    # One model against itself: no difference in ranking or in what is flagged, and no interval around
    # it. The recall comparison reads the old model at the best threshold that the number of false
    # alarms allows (the definition of the target table), which can catch a row or two more than the
    # threshold itself: a model against itself is never above zero there, and at most a hair below.
    nothing = scorecard_v13.paired_intervals(labels, old, old, old >= 0.5, old >= 0.5, subdomain, resamples=50, seed=1)
    for name in ("pr_auc", "flagged_share_of_hosts_with_a_subdomain"):
        assert (nothing[name]["difference"], nothing[name]["low"], nothing[name]["high"]) == (0.0, 0.0, 0.0)
    recall = nothing["recall_at_equal_false_alarms"]
    assert recall["high"] == 0.0 and -0.005 < recall["low"] <= 0.0 and recall["share_of_resamples_above_zero"] == 0.0