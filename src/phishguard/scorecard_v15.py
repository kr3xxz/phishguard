"""The v1.5 scorecard: model 1.5 against model 1.4 on rows that neither has learned from.

Three evaluation sets are scored, once, for the final model (``docs/BRIEF_V1_5.md``, sections 3 and 5):

* E (``holdout_v15.csv``): domains that CERT Polska first listed in December 2026 and December pages of the
  crawl. It decides. The model has never seen an entry of that list;
* S (``sold_endings_v15.csv``): names under endings that are sold as domain names (``firm.uk.com``). Only the
  frozen half counts, the other half was development data;
* M (``metamask_december_v15.csv``): domains that MetaMask's list gained in December. The model has learned from
  older entries of the same list, so M shows how far that carries and not how the model does elsewhere.

The verdicts of model 1.4 were frozen before any v1.5 model existed. Nothing is tuned here.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from phishguard import config, scorecard, scorecard_v14

RESAMPLES = scorecard_v14.RESAMPLES
SEED = 20261223  # fixed before a v1.5 model was scored on these sets
SCORECARD_STEM = "v15_scorecard"
HOLDOUT_USES_FILENAME = "v15_holdout_uses.json"
LIMIT_OPTIONS_FILENAME = "v15_long_tail_options.md"
BASELINE = "v15_baseline.json"
BASELINE_SCORES = "v15_baseline_scores.csv"

# Limits of the brief, section 5
E_ROWS = 10_723
MIN_E_GAIN = 0.015
MAX_E_FPR = 0.02
MIN_M_GAIN = 0.10
MAX_S_SHARE_OF_OLD_RATE = 0.5
MAX_S_PHISHING_LOSS = 0.05
MAX_VALIDATION_LOSS = 0.02
_EPSILON = 1e-9  # a number exactly on a limit is inside it


# --------------------------------------------------------------------------------------------------
# The target table
# --------------------------------------------------------------------------------------------------


def _losses(targeted: dict, before_that: str = "1.4") -> list[str]:
    """Target 11: every count that target 6 of v1.4 looked at, next to the count of the release before."""
    new, old, blog, blog_old = targeted["new"], targeted["old"], targeted["blogspot"], targeted["blogspot_old"]
    worse_when_higher = {
        "sign-in at High": (new["legit_signin"]["high"], old["legit_signin"]["high"]),
        "sign-in at Medium or High": tuple(part["legit_signin"]["high"] + part["legit_signin"]["medium"] for part in (new, old)),
        "other alphabets at High": (new["legit_idn"]["high"], old["legit_idn"]["high"]),
        "bare Blogspot names at Low": (blog["bare_plain"]["low"], blog_old["bare_plain"]["low"]),
    }
    worse_when_lower = {
        "look-alikes at High": (new["lookalike_tricks"]["high"], old["lookalike_tricks"]["high"]),
        "hosted phishing at High": (new["hosted_phishing"]["high"], old["hosted_phishing"]["high"]),
        "Blogspot at High": (blog["telltale_or_page"]["high"], blog_old["telltale_or_page"]["high"]),
        "tenants caught": (new["tenant_names"]["caught"], old["tenant_names"]["caught"]),
        "bare tenants not Low": (new["tenant_names"]["not_low"], old["tenant_names"]["not_low"]),
        "unlisted look-alikes at High": (new["lookalike_unlisted"]["high"], old["lookalike_unlisted"]["high"]),
    }
    return [f"{name} {now} ({before_that}: {before})" for name, (now, before) in worse_when_higher.items() if now > before] + \
           [f"{name} {now} ({before_that}: {before})" for name, (now, before) in worse_when_lower.items() if now < before]


def targets(summary: dict) -> list[dict]:
    """The thirteen targets of the brief, each with what was measured and PASS, FAIL or NOT VERIFIED."""
    lines: list[dict] = []

    def add(number: int, target: str, measured: str, verdict: bool | str) -> None:
        lines.append({"number": number, "target": target, "measured": measured, "verdict": verdict if isinstance(verdict, str) else "PASS" if verdict else "FAIL"})

    def against(part: dict) -> str:
        return f"{part['new']:.2%} against {part['old']:.2%} ({100 * (part['new'] - part['old']):+.2f} points)"

    e, m, s, targeted = summary["e"], summary["m"], summary["s"]["frozen"], summary["targeted"]
    add(1, "E: 10,723 rows, one label per registered domain, no overlap, frozen by its hash", f"{e['rows']:,} rows, {e['phishing']:,} of them phishing", e["rows"] == E_ROWS)
    add(2, "Model 1.4 scored once on E, S and M before any v1.5 model", "verdicts of 1.4 on file for all three" if summary["baseline_on_file"] else "no baseline", bool(summary["baseline_on_file"]))
    add(3, "E: recall at the number of false alarms of 1.4 at least 1.5 points above 1.4", against(e["recall_at_those"]), e["recall_at_those"]["difference"] >= MIN_E_GAIN - _EPSILON)
    add(4, "E: PR-AUC above 1.4", f"{e['pr_auc']['new']:.4f} against {e['pr_auc']['old']:.4f}", e["pr_auc"]["new"] > e["pr_auc"]["old"])
    add(5, "E: crawled legitimate pages at High at most 2.0%", f"{e['legitimate_at_high']['new']:.2%} (1.4: {e['legitimate_at_high']['old']:.2%})", e["legitimate_at_high"]["new"] <= MAX_E_FPR + _EPSILON)
    add(6, "E: recall at each model's own threshold not below 1.4", against(e["recall_at_own_threshold"]), e["recall_at_own_threshold"]["difference"] >= -_EPSILON)
    add(7, "M: recall at each model's own threshold at least 10 points above 1.4", against(m), m["new"] - m["old"] >= MIN_M_GAIN - _EPSILON)
    add(8, "S, frozen half: legitimate sites at High at most half the rate of 1.4", against(s["legitimate"]), s["legitimate"]["new"] <= MAX_S_SHARE_OF_OLD_RATE * s["legitimate"]["old"] + _EPSILON)
    add(9, "S, frozen half: phishing at High no more than 5 points below 1.4", against(s["phishing"]), s["phishing"]["new"] - s["phishing"]["old"] >= -MAX_S_PHISHING_LOSS - _EPSILON)
    low = {name: targeted["new"][name]["low"] for name in ("lookalike_tricks", "lookalike_unlisted")}
    add(10, "No look-alike at Low in the fixed look-alike sets", f"{low['lookalike_tricks']} of {targeted['new']['lookalike_tricks']['rows']} and {low['lookalike_unlisted']} of "
        f"{targeted['new']['lookalike_unlisted']['rows']} unlisted at Low (1.4: {targeted['old']['lookalike_tricks']['low']} and {targeted['old']['lookalike_unlisted']['low']})", not any(low.values()))
    lost = _losses(targeted)
    add(11, "The fixed sets that 1.4 was held to: no loss against 1.4", "no count is worse" if not lost else "worse: " + "; ".join(lost), not lost)
    recall, before = summary["validation"]["operating"]["recall"], summary["validation_recall_of_1_4"]
    add(12, "Validation recall no more than 2.0 points below 1.4", against({"new": recall, "old": before}), recall >= before - MAX_VALIDATION_LOSS - _EPSILON)
    add(13, "Tables, reports and the recipe pinned by hash, the suite passes, 1.2, 1.3 and 1.4 can be put back", "answered by the build, the suite and the rollback check, see the final audit", "NOT VERIFIED")
    return lines


# --------------------------------------------------------------------------------------------------
# What the summary is made of
# --------------------------------------------------------------------------------------------------


def holdout_uses(reports_dir: Path = config.REPORTS_DIR) -> list[dict]:
    """Every v1.5 model that has been scored on the evaluation sets of v1.5."""
    return scorecard.holdout_uses(reports_dir, HOLDOUT_USES_FILENAME)


def recipe_fingerprint(model_dir: Path | None = None) -> str:
    """SHA-256 of what model 1.5 was built from (see ``scorecard.recipe_fingerprint``)."""
    from phishguard import data, model

    trained, metadata = model.load_model(model_dir)
    guard = metadata["long_tail_guard"]
    frames = {
        "train": data.load_training_frame(popular=trained.popular, additions=data.TRAINING_ADDITIONS_V15),
        "validation": data.load_feature_frame("validation", popular=trained.popular),
        "long_tail": model.load_long_tail(popular=trained.popular),
    }
    limits = {"release": "1.5", "long_tail_max_rate": guard["high"]["max_rate"], "long_tail_medium_max_rate": guard["medium"]["max_rate"], "lookalike_level": "Medium"}
    return scorecard.recipe_fingerprint(model_dir, frames, tables=("train", "validation", "long_tail"), more_settings=limits)


def targeted_summary(model_dir: Path | None = None) -> dict:
    """The seven targeted sets with the counts of model 1.4 from its archived scorecard."""
    kept = json.loads((config.REPORTS_DIR / "archive" / "v1.4" / "v14_scorecard.json").read_text(encoding="utf-8"))["targeted"]
    now = scorecard_v14.targeted_summary(model_dir)
    return {"new": now["new"], "blogspot": now["blogspot"], "old": kept["new"], "blogspot_old": kept["blogspot"]}


def _scored(trained, name: str, filename: str, digest: str, reports_dir: Path):
    """An evaluation set with its features, the new probabilities and the frozen ones of model 1.4."""
    import pandas as pd

    from phishguard import data
    from phishguard.features import build_feature_frame
    from phishguard.integrity import sha256_file

    path = config.PROCESSED_DIR / filename
    baseline = json.loads((reports_dir / BASELINE).read_text(encoding="utf-8"))
    if sha256_file(path) != digest or baseline["sets"][name]["sha256"] != digest:
        raise ValueError(f"{filename} is not the frozen set that model 1.4 was scored on")
    table = data.load_table(path.stem)
    kept = pd.read_csv(reports_dir / BASELINE_SCORES).query("set == @name").reset_index(drop=True)
    if kept["label"].tolist() != table["label"].tolist() or kept["row"].tolist() != list(range(len(table))):
        raise ValueError(f"the frozen scores of model 1.4 do not belong to {filename}")
    frame = pd.concat([table, build_feature_frame(table["url"].tolist(), trained.popular)], axis=1)
    return frame, trained.probabilities(frame), kept["probability"].to_numpy(), baseline["threshold"]


def _set_e(trained, reports_dir: Path) -> dict:
    from phishguard import holdout, holdout_v15, months

    frame, new, old, old_threshold = _scored(trained, "E", holdout_v15.FILENAME, config.HOLDOUT_V15_SHA256, reports_dir)
    labels = frame["label"].to_numpy()
    legitimate, phishing = labels == 0, labels == 1
    blocks, days = np.full(len(frame), -1), np.full(len(frame), -1)
    blocks[legitimate] = months.blocks_of(frame.loc[legitimate, "url"], [holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_V15)])
    first = holdout_v15.load_cert_polska().drop_duplicates("domain").set_index("domain")["first"]
    days[phishing] = first.loc[frame.loc[phishing, "domain"]].str.slice(8, 10).astype(int).to_numpy()  # the day of December
    result = scorecard_v14.compare(labels, new, old, new_threshold=trained.threshold, old_threshold=old_threshold, blocks=blocks, resamples=RESAMPLES, seed=SEED, phishing_blocks=days)
    for name, rows, wrong in (("false_alarms", legitimate, True), ("misses", phishing, False)):
        was, now = rows & ((old >= old_threshold) == wrong), rows & ((new >= trained.threshold) == wrong)
        result[name] = {"before": int(was.sum()), "now": int(now.sum()), "repaired": int((was & ~now).sum()), "new": int((now & ~was).sum())}
    levels = trained.risk_levels(new, frame)
    plain = np.array([trained.risk_level(value) for value in new], dtype=object)
    result["levels"] = {name: {level: int((levels[rows] == level).sum()) for level in ("High", "Medium", "Low")} for name, rows in (("legitimate", legitimate), ("phishing", phishing))}
    result["raised"] = {name: int((levels[rows] != plain[rows]).sum()) for name, rows in (("legitimate", legitimate), ("phishing", phishing))}
    low, high = months.block_interval(new[legitimate] >= trained.threshold, blocks[legitimate])
    result["month"] = {"pages": int(legitimate.sum()), "flagged": int((new[legitimate] >= trained.threshold).sum()), "rate": float((new[legitimate] >= trained.threshold).mean()), "low": low, "high": high}
    return result


def _rates(flagged_new, flagged_old, blocks) -> dict:
    from phishguard import months

    low, high = months.block_interval(flagged_new, blocks)
    return {"rows": int(len(flagged_new)), "new": float(np.mean(flagged_new)), "old": float(np.mean(flagged_old)), "low": low, "high": high}


def sold_blocks(names, pages) -> np.ndarray:
    """The index block of every name of S. The set holds the name that was bought (``firm.uk.com``), the crawl
    any page under it (``www.firm.uk.com/about``); one name is only ever in one block."""
    from phishguard import holdout_v15
    from phishguard.features import parse_url

    where = {holdout_v15.sold_name(parse_url(url).host): int(block) for url, block in zip(pages["url"], pages["block"], strict=True)}
    return np.array([where[name] for name in names])


def _set_s(trained, reports_dir: Path) -> dict:
    from phishguard import holdout, holdout_v15

    frame, new, old, old_threshold = _scored(trained, "S", holdout_v15.SOLD_FILENAME, config.SOLD_ENDINGS_V15_SHA256, reports_dir)
    pool, result = holdout.load_bundled(config.BUNDLED_SOLD_ENDINGS_V15), {}
    for half in ("frozen", "development"):
        in_half = (frame["half"] == half).to_numpy()
        legitimate, phishing = in_half & (frame["label"] == 0).to_numpy(), in_half & (frame["label"] == 1).to_numpy()
        result[half] = {
            "legitimate": _rates(new[legitimate] >= trained.threshold, old[legitimate] >= old_threshold, sold_blocks(frame.loc[legitimate, "name"], pool)),
            "phishing": _rates(new[phishing] >= trained.threshold, old[phishing] >= old_threshold, np.arange(int(phishing.sum()))),
        }
    return result


def _set_m(trained, reports_dir: Path) -> dict:
    from phishguard import holdout_v15

    _, new, old, old_threshold = _scored(trained, "M", holdout_v15.METAMASK_FILENAME, config.METAMASK_DECEMBER_V15_SHA256, reports_dir)
    now, before = new >= trained.threshold, old >= old_threshold
    draws = np.random.default_rng(SEED).multinomial(len(new), np.full(len(new), 1 / len(new)), size=RESAMPLES) @ (now.astype(float) - before) / len(new)
    low, high = np.quantile(draws, [0.025, 0.975])
    return {"rows": int(len(new)), "new": float(now.mean()), "old": float(before.mean()), "difference": float(now.mean() - before.mean()), "low": float(low), "high": float(high)}


def run_release(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> dict:
    """Score the final model 1.5 on the three evaluation sets, once, and write the target table. The run is
    put on the record of the evaluation sets: run it for the final model only."""
    from phishguard import data, evaluate, holdout, model, months, reporting

    reports_dir = Path(reports_dir)
    trained, metadata = model.load_model(model_dir)
    if trained.version != "1.5":
        raise ValueError(f"this scorecard judges model 1.5, not {trained.version}")
    e = _set_e(trained, reports_dir)
    by_month = {"2026-12": e["month"]}
    for name, pool in (("longtail_august", config.BUNDLED_RANDOM_PAGES_AUGUST), ("holdout_v13", config.BUNDLED_RANDOM_PAGES_SEPTEMBER)):
        frame = data.load_feature_frame(name, popular=trained.popular)
        crawled = ((frame["label"] == 0) & (frame["source"] == "commoncrawl")).to_numpy()
        flagged, blocks = trained.probabilities(frame)[crawled] >= trained.threshold, months.blocks_of(frame.loc[crawled, "url"], [holdout.load_bundled(pool)])
        low, high = months.block_interval(flagged, blocks)
        by_month[model.CRAWL_MONTHS[name]] = {"pages": int(len(flagged)), "flagged": int(flagged.sum()), "rate": float(flagged.mean()), "low": low, "high": high, "set_the_threshold": True}
    test = data.load_feature_frame("test", popular=trained.popular)
    probabilities, labels = trained.probabilities(test), test["label"].to_numpy()
    challenge = evaluate.run_challenge(model_dir=model_dir)
    archived = json.loads((config.MODELS_DIR / "archive" / "metadata_1.4.json").read_text(encoding="utf-8")) if (config.MODELS_DIR / "archive" / "metadata_1.4.json").is_file() else None
    summary = {
        "model_version": trained.version, "model_sha256": metadata["model_sha256"], "threshold": trained.threshold, "threshold_low": trained.threshold_low,
        "months": dict(sorted(by_month.items())), "e": e, "s": _set_s(trained, reports_dir), "m": _set_m(trained, reports_dir), "targeted": targeted_summary(model_dir),
        "validation": metadata["validation"], "validation_recall_of_1_4": archived["validation"]["operating"]["recall"] if archived else VALIDATION_RECALL_OF_1_4,
        "baseline_on_file": (reports_dir / BASELINE).is_file() and (reports_dir / BASELINE_SCORES).is_file(),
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


#: For a rebuilt copy of the project, which has no archive (``models/archive/metadata_1.4.json``).
VALIDATION_RECALL_OF_1_4 = 0.706897714247185


def write_limit_options(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> list[dict]:
    """The table of the long-tail limit for the saved model (``scorecard_v14.write_limit_options``)."""
    return scorecard_v14.write_limit_options(model_dir, reports_dir, log, filename=LIMIT_OPTIONS_FILENAME)


def render(summary: dict) -> str:
    """The scorecard as a page."""
    e, m, targeted = summary["e"], summary["m"], summary["targeted"]
    test, challenge = summary["test_split_of_1_0"], summary["challenge"]
    lines = [
        "# v1.5 scorecard (generated by `phishguard evaluate`)", "",
        f"Model {summary['model_version']}, SHA-256 `{summary['model_sha256']}`. High from {summary['threshold']:.4f}, Medium from {summary['threshold_low']:.4f}. Evaluation sets scored by "
        f"{len(summary['holdout_uses'])} recipe(s) of v1.5.", "", "## Targets", "", "| # | Target | Measured | Verdict |", "|---:|---|---|---|",
        *(f"| {line['number']} | {line['target']} | {line['measured']} | {line['verdict']} |" for line in summary["targets"]),
        "", "## E: first listed by CERT Polska in December, against model 1.4 on the same rows", "",
        f"{e['rows']:,} rows: {e['rows'] - e['phishing']:,} legitimate pages from {e['blocks']:,} index blocks, {e['phishing']:,} phishing domains listed on {e['phishing_blocks']} days. "
        f"Model 1.4 raises {e['false_alarms_of_the_old_model']} false alarms. The intervals redraw whole index blocks and whole days.", "",
        "| | 1.5 | 1.4 | Difference | 95% interval |", "|---|---:|---:|---:|---|",
    ]
    names = {"recall_at_those": "Recall at the number of false alarms of 1.4", "recall_at_own_threshold": "Recall, each at its own threshold", "legitimate_at_high": "Legitimate pages at High"}
    for key, name in names.items():
        part = e[key]
        lines.append(f"| {name} | {part['new']:.2%} | {part['old']:.2%} | {100 * part['difference']:+.2f} points | {100 * part['low']:+.2f} to {100 * part['high']:+.2f} |")
    part = e["pr_auc"]
    lines.append(f"| PR-AUC | {part['new']:.4f} | {part['old']:.4f} | {part['difference']:+.4f} | {part['low']:+.4f} to {part['high']:+.4f} |")
    lines += ["", "Errors at each model's own threshold:", "", "| | 1.4 | 1.5 | Repaired | New |", "|---|---:|---:|---:|---:|",
              *(f"| {name} | {e[key]['before']} | {e[key]['now']} | {e[key]['repaired']} | {e[key]['new']} |" for key, name in (("false_alarms", "False alarms"), ("misses", "Missed phishing"))),
              "", f"Raised to Medium because of a look-alike spelling: {e['raised']['legitimate']} legitimate, {e['raised']['phishing']} phishing.",
              "", "## S: names under endings that are sold as domain names, at High", "", "| Half | Rows | 1.5 | 95% interval | 1.4 |", "|---|---:|---:|---|---:|"]
    for half in ("frozen", "development"):
        for kind in ("legitimate", "phishing"):
            part = summary["s"][half][kind]
            lines.append(f"| {half}, {kind} | {part['rows']:,} | {part['new']:.2%} | {part['low']:.2%} to {part['high']:.2%} | {part['old']:.2%} |")
    lines += ["", "## M: domains that MetaMask's list gained in December", "",
              f"{m['rows']:,} domains: {m['new']:.2%} at High against {m['old']:.2%} ({100 * m['difference']:+.2f} points, 95% interval {100 * m['low']:+.2f} to {100 * m['high']:+.2f}). "
              "Model 1.5 has learned from older entries of the same list.",
              "", "## Legitimate crawled pages at High, by month", "", "| Month | Pages | Rate | 95% interval (index blocks) | Limits the threshold |", "|---|---:|---:|---|---|",
              *(f"| {month} | {part['pages']:,} | {part['rate']:.2%} | {part['low']:.2%} to {part['high']:.2%} | {'yes' if part.get('set_the_threshold') else 'no'} |" for month, part in summary["months"].items()),
              "", "## Targeted sets (High / Medium / Low)", "", "| Set | 1.5 | 1.4 |", "|---|---:|---:|",
              *(f"| `{name}` | {part['high']} / {part['medium']} / {part['low']} | {targeted['old'][name]['high']} / {targeted['old'][name]['medium']} / {targeted['old'][name]['low']} |" for name, part in targeted["new"].items()),
              "", f"Challenge set: {challenge['correct']} of {challenge['rows']}. Test split of 1.0 (sixth use): PR-AUC {test['pr_auc']:.4f}, recall {test['recall']:.2%}, false-positive rate {test['fpr']:.2%}.", ""]
    return "\n".join(lines)
