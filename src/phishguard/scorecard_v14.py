"""The v1.4 scorecard: model 1.4 against model 1.3 on rows that neither has learned from.

Two evaluation sets are scored, once, for the final model (``docs/BRIEF_V1_4.md``, sections 2 and 6):

* the December set (``holdout_december.py``): a later crawl month and phishing on domains that the
  older list does not name. It decides, and the comparison is paired row by row with the scores of
  model 1.3 that were frozen before any v1.4 model existed;
* ``holdout_v14.csv``: other domains, but the crawl month and mostly the phishing list of the training
  additions. A second opinion.

Nothing is tuned here. Thresholds and calibration always come from the saved model.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score

from phishguard import config, scorecard
from phishguard.scorecard_v13 import recall_at_false_alarms

RESAMPLES = 2_000
SEED = 20261222  # fixed before the December set was scored with a v1.4 model
SCORECARD_STEM = "v14_scorecard"
HOLDOUT_USES_FILENAME = "v14_holdout_uses.json"
BASELINE_DECEMBER = "v14_december_baseline.json"
BASELINE_DECEMBER_SCORES = "v14_december_baseline_scores.csv"

# Limits of the brief: section 2 (targets 3 to 6) and section 6.5 (targets 8 to 11)
MAX_FPR_RISE = 0.005
MAX_RECALL_LOSS = 0.01
MAX_DECEMBER_FPR = 0.02
MIN_DECEMBER_GAIN = 0.01
MAX_DECEMBER_RECALL_LOSS = 0.02
_EPSILON = 1e-12  # a number exactly on a limit is inside it


# --------------------------------------------------------------------------------------------------
# Two models on the same rows
# --------------------------------------------------------------------------------------------------


def _measure(phishing, new, old, new_high, old_high, orders, weights) -> tuple[float, ...]:
    """The four pairs of numbers for rows with whole-number weights. ``orders`` sort the legitimate rows
    by the score of the new and of the old model, the highest first."""
    legitimate = ~phishing
    p, q = weights * phishing, weights * legitimate
    alarms = float((q * old_high).sum())
    caught = float(p.sum())

    def recall_at_the_alarms(scores, order) -> float:
        beyond = np.searchsorted(np.cumsum(q[order]), alarms, side="right")  # the first legitimate row that may not be flagged
        cut = scores[order[beyond]] if beyond < len(order) else -np.inf
        return float((p * (scores > cut)).sum()) / caught

    return (
        recall_at_the_alarms(new, orders[0]), recall_at_the_alarms(old, orders[1]),
        float(average_precision_score(phishing, new, sample_weight=weights)), float(average_precision_score(phishing, old, sample_weight=weights)),
        float((q * new_high).sum()) / float(q.sum()), alarms / float(q.sum()),
        float((p * new_high).sum()) / caught, float((p * old_high).sum()) / caught,
    )


def compare(labels, new, old, *, new_threshold: float, old_threshold: float, blocks, resamples: int = RESAMPLES, seed: int = SEED, phishing_blocks=None) -> dict:
    """Four numbers of two models on the same rows, their differences and 95% intervals.

    ``recall_at_those``: recall of each model when the legitimate rows flagged are as many as the old
    model flags at its own threshold; both models are read at the best threshold that allows that
    many, so a model compared with itself shows no difference. The intervals redraw the legitimate rows by the index ``blocks``
    they were read from (neighbours are alike) and the phishing rows one by one, or by ``phishing_blocks``
    (v1.5: the day a domain was listed, because campaigns are listed together)."""
    phishing = np.asarray(labels) == 1
    new, old, blocks = np.asarray(new, dtype=float), np.asarray(old, dtype=float), np.asarray(blocks)
    new_high, old_high = new >= new_threshold, old >= old_threshold
    legitimate_rows = np.flatnonzero(~phishing)
    orders = tuple(legitimate_rows[np.argsort(-scores[legitimate_rows], kind="stable")] for scores in (new, old))
    here = _measure(phishing, new, old, new_high, old_high, orders, np.ones(len(new)))
    _, group = np.unique(blocks[legitimate_rows], return_inverse=True)
    groups, count = int(group.max()) + 1, int(phishing.sum())
    if phishing_blocks is not None:
        _, day = np.unique(np.asarray(phishing_blocks)[phishing], return_inverse=True)
        days = int(day.max()) + 1
    rng = np.random.default_rng(seed)
    drawn = np.empty((resamples, 4))
    for index in range(resamples):
        weights = np.zeros(len(new))
        weights[legitimate_rows] = rng.multinomial(groups, np.full(groups, 1 / groups))[group]
        weights[phishing] = rng.multinomial(count, np.full(count, 1 / count)) if phishing_blocks is None else rng.multinomial(days, np.full(days, 1 / days))[day]
        values = _measure(phishing, new, old, new_high, old_high, orders, weights)
        drawn[index] = [values[2 * k] - values[2 * k + 1] for k in range(4)]
    result: dict = {"rows": int(len(new)), "phishing": count, "blocks": groups, "false_alarms_of_the_old_model": int((old_high & ~phishing).sum()), "resamples": resamples}
    if phishing_blocks is not None:
        result["phishing_blocks"] = days
    for k, name in enumerate(("recall_at_those", "pr_auc", "legitimate_at_high", "recall_at_own_threshold")):
        low, high = np.quantile(drawn[:, k], [0.025, 0.975])
        result[name] = {"new": here[2 * k], "old": here[2 * k + 1], "difference": here[2 * k] - here[2 * k + 1], "low": float(low), "high": float(high)}
    return result


# --------------------------------------------------------------------------------------------------
# The target table
# --------------------------------------------------------------------------------------------------


def _safety(targeted: dict) -> tuple[bool, str]:
    """Target 6: the limits that the seven targeted sets have to keep since v1.3."""
    sets, blogspot = targeted["new"], targeted["blogspot"]
    signin, idn, tenant = sets["legit_signin"], sets["legit_idn"], sets["tenant_names"]
    checks = {
        "sign-in at High": signin["high"] / signin["rows"] <= 0.05 + _EPSILON,
        "sign-in at Medium or High": (signin["high"] + signin["medium"]) / signin["rows"] <= 0.10 + _EPSILON,
        "look-alikes": sets["lookalike_tricks"]["high"] >= 117,
        "hosted phishing": sets["hosted_phishing"]["high"] >= 78,
        "other alphabets": idn["high"] / idn["rows"] <= 0.10 + _EPSILON,
        "Blogspot": blogspot["telltale_or_page"]["high"] >= 29 and blogspot["bare_plain"]["low"] == 0,
        "tenants": tenant["caught"] / tenant["of"] >= 0.95 - _EPSILON and tenant["not_low"] / tenant["plain"] >= 0.95 - _EPSILON,
        "unlisted look-alikes": sets["lookalike_unlisted"]["high"] >= targeted["unlisted_of_1_3"],
    }
    text = (f"sign-in {signin['high']} and {signin['high'] + signin['medium']} of {signin['rows']}; look-alikes {sets['lookalike_tricks']['high']} of "
            f"{sets['lookalike_tricks']['rows']}; hosted {sets['hosted_phishing']['high']} of {sets['hosted_phishing']['rows']}; other alphabets {idn['high']} of {idn['rows']}; "
            f"Blogspot {blogspot['telltale_or_page']['high']} of {blogspot['telltale_or_page']['rows']}, bare at Low {blogspot['bare_plain']['low']}; tenants {tenant['caught']} of "
            f"{tenant['of']} and {tenant['not_low']} of {tenant['plain']}; unlisted {sets['lookalike_unlisted']['high']} of {sets['lookalike_unlisted']['rows']} (1.3: {targeted['unlisted_of_1_3']})")
    broken = [name for name, kept in checks.items() if not kept]
    return not broken, text + (f". Not kept: {', '.join(broken)}" if broken else "")


def targets(summary: dict) -> list[dict]:
    """The eleven targets of the brief, each with what was measured and PASS, FAIL or NOT VERIFIED."""
    from phishguard.calibration_v14 import calibration_decision

    lines: list[dict] = []

    def add(number: int, target: str, measured: str, verdict: bool | str) -> None:
        lines.append({"number": number, "target": target, "measured": measured, "verdict": verdict if isinstance(verdict, str) else "PASS" if verdict else "FAIL"})

    second, december, calibration = summary["holdout_v14"], summary["december"], summary["calibration"]
    add(1, "A new hold-out, disjoint by registered domain, frozen by its hash", f"{second['rows']:,} rows, and {december['rows']:,} of December",
        second["rows"] == 12_000 and december["rows"] > 0)
    add(2, "Model 1.3 scored on both before any v1.4 model", "both baselines on file, made from model 1.3", "old" in december["recall_at_those"] and "old" in second["recall_at_those"])
    rule = calibration_decision(calibration["table"])
    add(3, "Calibration: sigmoid, unless isotonic gains 0.0010 of log loss without losing PR-AUC",
        f"{calibration['method']} (isotonic gains {rule['log_loss_improvement_isotonic']:+.4f})", calibration["method"] == rule["decision"])
    add(4, "The rate of every crawl month with its interval",
        "; ".join(f"{month} {part['rate']:.2%} [{part['low']:.2%}, {part['high']:.2%}]" for month, part in summary["months"].items()), len(summary["months"]) > 1)
    rise = second["legitimate_at_high"]["new"] - second["legitimate_at_high"]["old"]
    gain = second["recall_at_those"]["new"] - second["recall_at_those"]["old"]
    add(5, "Hold-out of v1.4: legitimate URLs at High at most 0.5 points above 1.3, recall at the false alarms of 1.3 at most 1 point below",
        f"{second['legitimate_at_high']['new']:.2%} ({100 * rise:+.2f} points); recall {second['recall_at_those']['new']:.2%} ({100 * gain:+.2f} points)",
        rise <= MAX_FPR_RISE + _EPSILON and gain >= -MAX_RECALL_LOSS - _EPSILON)
    kept, text = _safety(summary["targeted"])
    add(6, "The targeted sets keep the limits of v1.3", text, kept)
    add(7, "All tables, reports and the recipe pinned by hash, the suite passes, a fresh copy gives the same model", "answered by the build and the suite, see the final audit", "NOT VERIFIED")
    add(8, "December: crawled legitimate pages at High at most 2.0%", f"{december['legitimate_at_high']['new']:.2%} (1.3: {december['legitimate_at_high']['old']:.2%})",
        december["legitimate_at_high"]["new"] <= MAX_DECEMBER_FPR + _EPSILON)
    part = december["recall_at_those"]
    add(9, "December: recall at the number of false alarms of 1.3 at least 1.0 point above 1.3", f"{part['new']:.2%} against {part['old']:.2%} ({100 * part['difference']:+.2f} points)",
        part["difference"] >= MIN_DECEMBER_GAIN - _EPSILON)
    add(10, "December: PR-AUC above 1.3", f"{december['pr_auc']['new']:.4f} against {december['pr_auc']['old']:.4f}", december["pr_auc"]["new"] > december["pr_auc"]["old"])
    part = december["recall_at_own_threshold"]
    add(11, "December: recall at each model's own threshold at most 2.0 points below 1.3", f"{part['new']:.2%} against {part['old']:.2%} ({100 * part['difference']:+.2f} points)",
        part["difference"] >= -MAX_DECEMBER_RECALL_LOSS - _EPSILON)
    return lines


# --------------------------------------------------------------------------------------------------
# What the summary is made of
# --------------------------------------------------------------------------------------------------


def holdout_uses(reports_dir: Path = config.REPORTS_DIR) -> list[dict]:
    """Every v1.4 model that has been scored on the evaluation sets of v1.4."""
    return scorecard.holdout_uses(reports_dir, HOLDOUT_USES_FILENAME)


def recipe_fingerprint(model_dir: Path | None = None) -> str:
    """SHA-256 of what model 1.4 was built from (see ``scorecard.recipe_fingerprint``)."""
    from phishguard import data, model

    trained, metadata = model.load_model(model_dir)
    guard = metadata["long_tail_guard"]
    frames = {
        "train": data.load_training_frame(popular=trained.popular, additions=data.TRAINING_ADDITIONS_V14),
        "validation": data.load_feature_frame("validation", popular=trained.popular),
        "long_tail": model.load_long_tail(popular=trained.popular),
    }
    limits = {"release": "1.4", "long_tail_max_rate": guard["high"]["max_rate"], "long_tail_medium_max_rate": guard["medium"]["max_rate"]}
    return scorecard.recipe_fingerprint(model_dir, frames, tables=("train", "validation", "long_tail"), more_settings=limits)


def targeted_summary(model_dir: Path | None = None) -> dict:
    """The seven targeted sets with the counts that target 6 asks for, next to model 1.3's."""
    import pandas as pd

    from phishguard import scorecard_v13

    paths = {**config.TARGETED_SETS, **config.TARGETED_SETS_V12, **config.TARGETED_SETS_V13}
    sets = {name: scorecard.run_targeted(path, model_dir) for name, path in paths.items()}

    def notes(name: str) -> list[str]:
        return pd.read_csv(paths[name], dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["note"].tolist()

    keep = ("rows", "high", "medium", "low", "errors")
    result = {name: {key: part[key] for key in keep} for name, part in sets.items()}
    groups = sets["tenant_names"]["by_category"]
    plain = groups["bare_plain"]
    caught = [part for name, part in groups.items() if name != "bare_plain"]
    result["tenant_names"].update(caught=sum(part["high"] for part in caught), of=sum(part["rows"] for part in caught),
                                  not_low=plain["high"] + plain["medium"], plain=plain["rows"])
    old = json.loads((config.REPORTS_DIR / "archive" / "v1.3" / "v13_scorecard.json").read_text(encoding="utf-8"))["targeted"]
    return {"new": result, "blogspot": scorecard_v13.blogspot_kinds(sets["blogspot_country"]["items"], notes("blogspot_country")),
            "unlisted_of_1_3": old["lookalike_unlisted"]["high"], "old": {name: {key: part[key] for key in keep} for name, part in old.items()}}


def _december(trained, reports_dir: Path) -> dict:
    """Model 1.4 against the frozen scores of model 1.3 on the December set."""
    import pandas as pd

    from phishguard import holdout, holdout_december, months
    from phishguard.features import build_feature_frame
    from phishguard.integrity import sha256_file

    path = config.PROCESSED_DIR / holdout_december.FILENAME
    if sha256_file(path) != config.HOLDOUT_DECEMBER_SHA256:
        raise ValueError(f"{path.name} is not the frozen set")
    table = holdout.load_holdout(filename=holdout_december.FILENAME)
    kept = pd.read_csv(reports_dir / BASELINE_DECEMBER_SCORES)
    baseline = json.loads((reports_dir / BASELINE_DECEMBER).read_text(encoding="utf-8"))
    if kept["label"].tolist() != table["label"].tolist() or baseline["holdout_sha256"] != config.HOLDOUT_DECEMBER_SHA256:
        raise ValueError("the frozen scores of model 1.3 do not belong to the December set")
    labels, old = table["label"].to_numpy(), kept["probability"].to_numpy()
    frame = pd.concat([table, build_feature_frame(table["url"].tolist(), trained.popular)], axis=1)
    new = trained.probabilities(frame)
    legitimate = labels == 0
    blocks = np.full(len(table), -1)
    blocks[legitimate] = months.blocks_of(table.loc[legitimate, "url"], [holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_DECEMBER)])
    old_threshold = baseline["operating"]["threshold"]
    result = compare(labels, new, old, new_threshold=trained.threshold, old_threshold=old_threshold, blocks=blocks)
    alarms = result["false_alarms_of_the_old_model"]
    cuts = [np.sort(scores[legitimate])[::-1][alarms] for scores in (new, old)]
    late = holdout_december.new_since_october(table)
    bare = ((frame["path_length"] == 0) & (frame["query_length"] == 0)).to_numpy()  # nothing after the host
    result["phishing_first_listed_after_october"] = {
        "rows": int(late.sum()), "new_at_high": int((late & (new >= trained.threshold)).sum()), "old_at_high": int((late & (old >= old_threshold)).sum()),
        "new_at_those": int((late & (new > cuts[0])).sum()), "old_at_those": int((late & (old > cuts[1])).sum()),
    }
    phishing = ~legitimate
    result["phishing_listed_by_october"] = {"rows": int((phishing & ~late).sum()), "new_at_those": int((phishing & ~late & (new > cuts[0])).sum()), "old_at_those": int((phishing & ~late & (old > cuts[1])).sum())}
    result["bare_phishing"] = {"rows": int((phishing & bare).sum()), "new_at_those": int((phishing & bare & (new > cuts[0])).sum()), "old_at_those": int((phishing & bare & (old > cuts[1])).sum())}
    changed = {"false_alarms": (legitimate, True), "misses": (phishing, False)}
    for name, (rows, wrong) in changed.items():
        was, now = rows & ((old >= old_threshold) == wrong), rows & ((new >= trained.threshold) == wrong)
        result[name] = {"before": int(was.sum()), "now": int(now.sum()), "repaired": int((was & ~now).sum()), "new": int((now & ~was).sum())}
    result["month"] = _month_rate(new[legitimate] >= trained.threshold, blocks[legitimate])
    return result


def _month_rate(flagged, blocks) -> dict:
    from phishguard import months

    low, high = months.block_interval(flagged, blocks)
    return {"pages": int(len(flagged)), "flagged": int(np.sum(flagged)), "rate": float(np.mean(flagged)), "low": low, "high": high}


def _second_opinion(trained, reports_dir: Path) -> dict:
    """Model 1.4 on ``holdout_v14.csv``. Of model 1.3 only counts and levels were frozen there, so its
    recall is the one at its own threshold."""
    import pandas as pd

    from phishguard import holdout, holdout_v14
    from phishguard.features import build_feature_frame

    table = holdout.load_holdout(filename=holdout_v14.HOLDOUT_V14_FILENAME)
    baseline = json.loads((reports_dir / "v14_baseline.json").read_text(encoding="utf-8"))
    at = baseline["operating"]
    labels = table["label"].to_numpy()
    scores = trained.probabilities(pd.concat([table, build_feature_frame(table["url"].tolist(), trained.popular)], axis=1))
    return {
        "rows": int(len(table)), "false_alarms_of_the_old_model": at["fp"],
        "legitimate_at_high": {"new": float((scores[labels == 0] >= trained.threshold).mean()), "old": at["fpr"]},
        "recall_at_those": {"new": recall_at_false_alarms(labels, scores, at["fp"]), "old": at["recall"]},
        "recall_at_own_threshold": {"new": float((scores[labels == 1] >= trained.threshold).mean()), "old": at["recall"]},
        "pr_auc": {"new": float(average_precision_score(labels, scores)), "old": baseline["ranking"]["pr_auc"]},
    }


def run_release(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> dict:
    """Score the final model 1.4 on both evaluation sets, once, and write the target table. The run is
    put on the record of the evaluation sets: run it for the final model only."""
    from phishguard import data, evaluate, holdout, model, months, reporting

    reports_dir = Path(reports_dir)
    trained, metadata = model.load_model(model_dir)
    if trained.version != "1.4":
        raise ValueError(f"this scorecard judges model 1.4, not {trained.version}")
    december = _december(trained, reports_dir)
    by_month = {"2026-12": december["month"]}
    for name, pool in (("longtail_august", config.BUNDLED_RANDOM_PAGES_AUGUST), ("holdout_v13", config.BUNDLED_RANDOM_PAGES_SEPTEMBER)):
        frame = data.load_feature_frame(name, popular=trained.popular)
        crawled = ((frame["label"] == 0) & (frame["source"] == "commoncrawl")).to_numpy()
        blocks = months.blocks_of(frame.loc[crawled, "url"], [holdout.load_bundled(pool)])
        by_month[model.CRAWL_MONTHS[name]] = {**_month_rate(trained.probabilities(frame)[crawled] >= trained.threshold, blocks), "set_the_threshold": True}
    test = data.load_feature_frame("test", popular=trained.popular)
    probabilities, labels = trained.probabilities(test), test["label"].to_numpy()
    challenge = evaluate.run_challenge(model_dir=model_dir)
    summary = {
        "model_version": trained.version, "model_sha256": metadata["model_sha256"], "threshold": trained.threshold, "threshold_low": trained.threshold_low,
        "calibration": {"method": trained.calibration, "table": metadata["calibration_table"]},
        "months": dict(sorted(by_month.items())), "holdout_v14": _second_opinion(trained, reports_dir), "december": december, "targeted": targeted_summary(model_dir),
        "validation": metadata["validation"],
        "test_split_of_1_0": {**evaluate.ranking_metrics(labels, probabilities), **{key: evaluate.operating_metrics(labels, probabilities, trained.threshold)[key] for key in ("recall", "fpr")}},
        "challenge": {key: challenge[key] for key in ("rows", "correct")},
    }
    summary["targets"] = targets(summary)
    summary["recipe_sha256"] = recipe_fingerprint(model_dir)
    summary["holdout_uses"] = scorecard.record_holdout_use(metadata["model_sha256"], trained.version, reports_dir, summary["recipe_sha256"], HOLDOUT_USES_FILENAME)
    (reports_dir / f"{SCORECARD_STEM}.json").write_text(json.dumps(reporting.to_jsonable(summary), indent=2), encoding="utf-8", newline="\n")
    (reports_dir / f"{SCORECARD_STEM}.md").write_text(render(summary), encoding="utf-8", newline="\n")
    for line in summary["targets"]:
        log(f"[evaluate] {line['number']}. {line['verdict']}: {line['target']}: {line['measured']}")
    log(f"[evaluate] report written to {reports_dir / f'{SCORECARD_STEM}.md'}")
    return summary


def render(summary: dict) -> str:
    """The scorecard as a page."""
    december, second = summary["december"], summary["holdout_v14"]
    lines = [
        "# v1.4 scorecard (generated by `phishguard evaluate`)", "",
        f"Model {summary['model_version']}, SHA-256 `{summary['model_sha256']}`. High from {summary['threshold']:.4f}, Medium from {summary['threshold_low']:.4f}. Evaluation sets scored by "
        f"{len(summary['holdout_uses'])} recipe(s) of v1.4.", "", "## Targets", "", "| # | Target | Measured | Verdict |", "|---:|---|---|---|",
        *(f"| {line['number']} | {line['target']} | {line['measured']} | {line['verdict']} |" for line in summary["targets"]),
        "", "## December, against model 1.3 on the same rows", "",
        f"{december['rows']:,} rows: {december['rows'] - december['phishing']:,} legitimate pages from {december['blocks']:,} index blocks, {december['phishing']:,} phishing links. "
        f"Model 1.3 raises {december['false_alarms_of_the_old_model']} false alarms.", "", "| | 1.4 | 1.3 | Difference | 95% interval |", "|---|---:|---:|---:|---|",
    ]
    names = {"recall_at_those": "Recall at the number of false alarms of 1.3", "recall_at_own_threshold": "Recall, each at its own threshold", "legitimate_at_high": "Legitimate pages at High"}
    for key, name in names.items():
        part = december[key]
        lines.append(f"| {name} | {part['new']:.2%} | {part['old']:.2%} | {100 * part['difference']:+.2f} points | {100 * part['low']:+.2f} to {100 * part['high']:+.2f} |")
    part = december["pr_auc"]
    lines.append(f"| PR-AUC | {part['new']:.4f} | {part['old']:.4f} | {part['difference']:+.4f} | {part['low']:+.4f} to {part['high']:+.4f} |")
    lines += ["", "Phishing caught at the number of false alarms of 1.3:", "", "| Links | Rows | 1.4 | 1.3 |", "|---|---:|---:|---:|"]
    for key, name in (("phishing_listed_by_october", "Listed by October"), ("phishing_first_listed_after_october", "First listed after October"), ("bare_phishing", "Of all of them: nothing after the host")):
        part = december[key]
        lines.append(f"| {name} | {part['rows']:,} | {part['new_at_those']:,} ({part['new_at_those'] / max(part['rows'], 1):.1%}) | {part['old_at_those']:,} ({part['old_at_those'] / max(part['rows'], 1):.1%}) |")
    lines += ["", "Errors at each model's own threshold:", "", "| | 1.3 | 1.4 | Repaired | New |", "|---|---:|---:|---:|---:|",
              *(f"| {name} | {december[key]['before']} | {december[key]['now']} | {december[key]['repaired']} | {december[key]['new']} |" for key, name in (("false_alarms", "False alarms"), ("misses", "Missed phishing"))),
              "", "## The hold-out of v1.4 (November, mostly the older phishing list)", "", "| | 1.4 | 1.3 |", "|---|---:|---:|",
              f"| PR-AUC | {second['pr_auc']['new']:.4f} | {second['pr_auc']['old']:.4f} |",
              f"| Recall at the {second['false_alarms_of_the_old_model']} false alarms of 1.3 | {second['recall_at_those']['new']:.2%} | {second['recall_at_those']['old']:.2%} |",
              f"| Recall, each at its own threshold | {second['recall_at_own_threshold']['new']:.2%} | {second['recall_at_own_threshold']['old']:.2%} |",
              f"| Legitimate URLs at High | {second['legitimate_at_high']['new']:.2%} | {second['legitimate_at_high']['old']:.2%} |",
              "", "## Legitimate crawled pages at High, by month", "", "| Month | Pages | Rate | 95% interval (index blocks) | Limits the threshold |", "|---|---:|---:|---|---|",
              *(f"| {month} | {part['pages']:,} | {part['rate']:.2%} | {part['low']:.2%} to {part['high']:.2%} | {'yes' if part.get('set_the_threshold') else 'no'} |" for month, part in summary["months"].items()),
              "", "## Targeted sets (High / Medium / Low)", "", "| Set | 1.4 | 1.3 |", "|---|---:|---:|",
              *(f"| `{name}` | {part['high']} / {part['medium']} / {part['low']} | {summary['targeted']['old'][name]['high']} / {summary['targeted']['old'][name]['medium']} / {summary['targeted']['old'][name]['low']} |" for name, part in summary["targeted"]["new"].items()),
              "", f"Challenge set: {summary['challenge']['correct']} of {summary['challenge']['rows']}. Test split of 1.0 (fifth use): PR-AUC {summary['test_split_of_1_0']['pr_auc']:.4f}, "
              f"recall {summary['test_split_of_1_0']['recall']:.2%}, false-positive rate {summary['test_split_of_1_0']['fpr']:.2%}.", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------------------------------
# What another long-tail limit would mean (validation data only)
# --------------------------------------------------------------------------------------------------

LIMIT_OPTIONS: tuple[float | None, ...] = (0.01, 0.015, 0.02, 0.025, 0.03, None)


def limit_table(validation, guard, labels, scores, month: dict, targeted: dict, limits=LIMIT_OPTIONS) -> list[dict]:
    """One row for every limit: the thresholds a fitted model would get and what follows from them.

    ``validation`` is ``(labels, probabilities)`` of the validation split, ``labels`` and ``scores`` are those
    of the long-tail tables, ``month`` the crawled pages of each month in them, ``targeted`` the
    probabilities on each targeted set. Nothing is fitted."""
    from phishguard import model
    from phishguard.evaluate import operating_metrics

    labels, scores = np.asarray(labels), np.asarray(scores, dtype=float)
    rows = []
    for limit in limits:
        chosen = model.guarded_thresholds(*validation, guard, labels, scores, limit, config.LONG_TAIL_MEDIUM_FPR)
        threshold = chosen["threshold"]
        at = operating_metrics(*validation, threshold)
        rows.append({
            "limit": limit, "threshold": threshold, "threshold_low": chosen["threshold_low"], "validation_recall": at["recall"], "validation_rate": at["fpr"],
            "long_tail_rate": float((scores[labels == 0] >= threshold).mean()), "long_tail_recall": float((scores[labels == 1] >= threshold).mean()),
            "months": {name: float((scores[np.asarray(mask, dtype=bool)] >= threshold).mean()) for name, mask in month.items()},
            "targeted": {name: int((np.asarray(values) >= threshold).sum()) for name, values in targeted.items()},
        })
    return rows


def write_limit_options(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print, *, filename: str = "v14_long_tail_options.md") -> list[dict]:
    """Write the table ``filename`` for the saved model: what each limit would mean. To take
    another one, set ``config.LONG_TAIL_FPR`` and train again."""
    import pandas as pd

    from phishguard import data, model, reporting
    from phishguard.predict import predict_many

    trained, metadata = model.load_model(model_dir)
    validation, tail = data.load_feature_frame("validation", popular=trained.popular), model.load_long_tail(popular=trained.popular)
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    unranked = ~validation["domain"].isin(data.load_tranco(config.RAW_DIR / tranco.filename)).to_numpy()
    targeted = {}
    for name, path in {**config.TARGETED_SETS, **config.TARGETED_SETS_V12, **config.TARGETED_SETS_V13}.items():
        urls = pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["url"].tolist()
        targeted[name] = np.array([result.probability for result in predict_many(urls, model_dir=model_dir) if not result.error])
    rows = limit_table((validation["label"].to_numpy(), trained.probabilities(validation)), (unranked, config.GUARD_UNRANKED_FLAGGED / config.GUARD_UNRANKED_ROWS),
                       tail["label"].to_numpy(), trained.probabilities(tail), model.month_masks(tail), targeted)
    months, sets = list(rows[0]["months"]), list(targeted)
    lines = [
        "# The long-tail limit: what each option would mean (generated by `phishguard evaluate`)", "",
        f"Model {trained.version} (SHA-256 `{metadata['model_sha256']}`), built with {100 * config.LONG_TAIL_FPR:g}%. The limit is the share of the legitimate URLs of the hold-out of v1.3 "
        "(September) and of the August table that may reach High. Nothing is fitted for this table and no evaluation set is read.", "",
        "| Limit | High from | Validation recall / false-positive rate | Recall on the hold-out of v1.3 | Crawled pages at High: " + " / ".join(months) + " | " + " | ".join(f"`{name}` at High" for name in sets) + " |",
        "|---|---:|---:|---:|---:|" + "---:|" * len(sets),
        *(f"| {'no limit' if row['limit'] is None else reporting.share_text(row['limit'])} | {row['threshold']:.4f} | {row['validation_recall']:.2%} / {row['validation_rate']:.2%} | {row['long_tail_recall']:.2%} | "
          + " / ".join(f"{rate:.2%}" for rate in row["months"].values()) + " | " + " | ".join(f"{count} of {len(targeted[name])}" for name, count in row["targeted"].items()) + " |" for row in rows), "",
    ]
    reports_dir = Path(reports_dir)
    (reports_dir / filename).write_text("\n".join(lines), encoding="utf-8", newline="\n")
    log(f"[evaluate] table of the long-tail limit written to {reports_dir / filename}")
    return rows
