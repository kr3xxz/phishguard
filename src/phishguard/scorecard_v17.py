"""Release scorecard of v1.7: the targets of ``docs/BRIEF_V1_7.md`` (section 5) for the final model.

Set G is compared with the scores that release 1.6 gave it from its archive before any 1.7 model existed
(``reports/v17_baseline.json``). On spent data 1.6 is the same model without the list of names that the July crawl
fetched: the weights and thresholds of the two releases are the same, and the rule of D-146 is the only difference.
Each run of :func:`run_release` is put on the record of set G (``reports/v17_holdout_uses.json``).
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config, holdout_v16, holdout_v17, scorecard, scorecard_v14, scorecard_v16

SCORECARD_STEM = "v17_scorecard"
HOLDOUT_USES_FILENAME = "v17_holdout_uses.json"
LIMIT_OPTIONS_FILENAME = "v17_long_tail_options.md"
BASELINE, BASELINE_SCORES = "v17_baseline.json", "v17_baseline_scores.csv"
#: Spent phishing of other lists than CERT Polska's: target 7.
OLDER = ("holdout", "holdout_v12", "holdout_v13", "holdout_v14", "holdout_v14_december", "metamask_december_v15", "sold_endings_v15")
SCORECARD_1_6 = config.REPORTS_DIR / "archive" / "v1.6" / "v16_scorecard.json"
EPSILON = 1e-12


def shares(levels) -> dict:
    """Rows, and the shares at High and at Medium or High."""
    levels = np.asarray(levels)
    if not len(levels):
        return {"rows": 0, "high": float("nan"), "medium_or_high": float("nan")}
    return {"rows": int(len(levels)), "high": float((levels == "High").mean()), "medium_or_high": float(np.isin(levels, ("High", "Medium")).mean())}


def _points(value: float) -> str:
    return f"{100 * value:+.2f} points"


def targets(summary: dict) -> list[dict]:
    """The twelve targets of the brief, each with what was measured and PASS, FAIL or NOT VERIFIED."""
    g, rows = summary["g"], []

    def add(target: str, measured: str, passed: bool | None) -> None:
        verdict = "NOT VERIFIED" if passed is None else "PASS" if passed else "FAIL"
        rows.append({"number": len(rows) + 1, "target": target, "measured": measured, "verdict": verdict})

    def pair(part: str, key: str) -> tuple[float, float]:
        return g[part]["1.6"][key], g[part]["1.7"][key]

    old, new = pair("endings", "high")
    add("G, ordinary sites under the 143 endings: at High at least 10 points below 1.6", f"{new:.2%} against {old:.2%} ({_points(new - old)})", old - new >= 0.10 - EPSILON)
    old, new = pair("endings", "medium_or_high")
    add("G, ordinary sites under the 143 endings: at Medium or High not above 1.6", f"{new:.2%} against {old:.2%}", new <= old + EPSILON)
    old, new = pair("pages", "high")
    add("G, ordinary root pages: at High not above 1.6", f"{new:.2%} against {old:.2%}", new <= old + EPSILON)
    (old_high, new_high), (old_any, new_any) = pair("phishing", "high"), pair("phishing", "medium_or_high")
    add("G, phishing: at High at most 1.0 point below 1.6, at Medium or High at most 1.0 point below",
        f"High {new_high:.2%} against {old_high:.2%}; Medium or High {new_any:.2%} against {old_any:.2%}",
        old_high - new_high <= 0.010 + EPSILON and old_any - new_any <= 0.010 + EPSILON)
    old, new = pair("phishing_under", "high")
    add("G, phishing under the 143 endings: at High at most 1.0 point below 1.6", f"{new:.2%} against {old:.2%}", old - new <= 0.010 + EPSILON)
    test = summary["test"]
    add("Test split of 1.0 (eighth use): recall at most 0.5 points below 1.6", f"{test['1.7']['recall']:.2%} against {test['1.6']['recall']:.2%}",
        test["1.6"]["recall"] - test["1.7"]["recall"] <= 0.005 + EPSILON)
    older = summary["older"]
    add("Older phishing (hold-outs, MetaMask's December names, sold endings): at High at most 0.5 points below 1.6", f"{older['1.7']:.2%} against {older['1.6']:.2%} of {older['rows']:,}",
        older["1.6"] - older["1.7"] <= 0.005 + EPSILON)
    validation = summary["validation"]
    add("Validation recall at most 1.0 point below 1.6", f"{validation['1.7']:.2%} against {validation['1.6']:.2%}", validation["1.6"] - validation["1.7"] <= 0.010 + EPSILON)
    worse = summary["fixed"]["worse"]
    add("Look-alikes and lure names: L and the fixed sets of 1.5 and 1.6, no count worse than 1.6", "no count worse" if not worse else "worse: " + ", ".join(worse), not worse)
    add("Speed: under 50 ms per address, over 1,000 per second in batch", "answered by the benchmark (`scripts/benchmark.py`)", None)
    add("Everything pinned, the suite passes, a fresh copy gives the same model and scorecard, 1.2 to 1.6 can be put back",
        "answered by the build, the suite and the rollback check", None)
    note = summary["note"]
    add("The result says when the rule applied, and then no reason blames the ending",
        f"{note['with_note']:,} of {note['rows']:,} addresses of G that the rule changed carry the note; {note['blaming']} reasons blame the ending or quote text",
        note["rows"] > 0 and note["with_note"] == note["rows"] and note["blaming"] == 0)
    return rows


def holdout_uses(reports_dir: Path = config.REPORTS_DIR) -> list[dict]:
    """Every model of 1.7 that has been scored on set G."""
    return scorecard.holdout_uses(reports_dir, HOLDOUT_USES_FILENAME)


def recipe_fingerprint(model_dir: Path | None = None) -> str:
    """SHA-256 of what model 1.7 was built from, the list of names of the rule included."""
    from phishguard import data, model

    trained, metadata = model.load_model(model_dir)
    guard = metadata["long_tail_guard"]
    frames = {
        "train": data.load_training_frame(popular=trained.popular),
        "validation": data.load_feature_frame("validation", popular=trained.popular),
        "long_tail": model.load_long_tail(popular=trained.popular),
    }
    settings = {"release": "1.7", "long_tail_max_rate": guard["high"]["max_rate"], "long_tail_medium_max_rate": guard["medium"]["max_rate"], "lookalike_level": "Medium",
                "lure_names": "the bare host when its probability is higher", "known_names": metadata.get("known_names", {}).get("sha256")}
    return scorecard.recipe_fingerprint(model_dir, frames, tables=("train", "validation", "long_tail"), more_settings=settings)


def with_and_without(trained, frame: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Probabilities of the model with its list of known names (1.7) and without it (1.6)."""
    with_list = trained.probabilities(frame)
    known, trained.known = trained.known, None
    try:
        without = trained.probabilities(frame)
    finally:
        trained.known = known
    return with_list, without


def _g(trained, reports_dir: Path) -> tuple[dict, pd.DataFrame, np.ndarray]:
    from phishguard import data
    from phishguard.features import read_host
    from phishguard.integrity import sha256_file

    path = config.PROCESSED_DIR / holdout_v17.FILENAME
    baseline = json.loads((reports_dir / BASELINE).read_text(encoding="utf-8"))
    if sha256_file(path) != holdout_v17.SHA256 or baseline["sets"]["G"]["sha256"] != holdout_v17.SHA256:
        raise ValueError(f"{path.name} is not the frozen set G that release 1.6 was scored on")
    frame = data.load_feature_frame("holdout_v17", popular=trained.popular).reset_index(drop=True)
    kept = pd.read_csv(reports_dir / BASELINE_SCORES).query("set == 'G'").reset_index(drop=True)
    if kept["label"].tolist() != frame["label"].tolist() or kept["row"].tolist() != list(range(len(frame))):
        raise ValueError("the frozen scores of release 1.6 do not belong to set G")
    judged = trained.judge(frame)
    levels, old = np.asarray(trained.risk_levels(judged.probabilities, frame)), kept["risk_level"].to_numpy()
    part = frame["part"].to_numpy()
    under = frame["domain"].map(lambda domain: read_host(domain)[2] in config.DISTRUSTED_ENDINGS).to_numpy()
    masks = {"endings": part == "endings", "pages": part == "pages", "phishing": part == "phishing", "phishing_under": (part == "phishing") & under}
    result = {name: {"1.6": shares(old[mask]), "1.7": shares(levels[mask]), "rule_applied": int(judged.by_age[mask].sum())} for name, mask in masks.items()}
    return result, frame, judged.by_age


def _note(frame: pd.DataFrame, by_age: np.ndarray, model_dir: Path | None) -> dict:
    from phishguard import explain, predict

    urls = frame.loc[by_age, "url"].tolist()
    results = predict.predict_many(urls, model_dir=model_dir) if urls else []
    blaming = sum(1 for result in results for reason in result.reasons if "ending" in reason["text"].lower() or reason["text"].startswith("The text '"))
    return {"rows": len(urls), "with_note": sum(result.note == explain.AGE_NOTE for result in results), "blaming": blaming}


def _fixed(trained, model_dir: Path | None) -> dict:
    """The fixed sets and L, counted with 1.7, next to the counts that the scorecard of 1.6 recorded."""
    from phishguard import data
    from phishguard.features import build_feature_frame

    then = json.loads(SCORECARD_1_6.read_text(encoding="utf-8"))
    now = scorecard_v14.targeted_summary(model_dir)
    worse = []
    for group in ("new", "blogspot"):
        for name, counts in now[group].items():
            old = then["targeted"][group][name]
            legitimate = name.startswith("legit_")
            if (counts["high"] > old["high"] or counts["high"] + counts["medium"] > old["high"] + old["medium"]) if legitimate else (counts["high"] < old["high"] or counts["low"] > old["low"]):
                worse.append(name)
    table = pd.read_csv(config.PROCESSED_DIR / holdout_v16.LURES_FILENAME, dtype={"url": str, "host": str}, keep_default_na=False, na_filter=False, encoding="utf-8")
    frame = pd.concat([table, scorecard_v16.data_columns(build_feature_frame(table["url"].tolist(), trained.popular), table)], axis=1)
    levels = np.asarray(trained.risk_levels(trained.probabilities(frame), frame))
    lures = scorecard_v16.lures(table, levels, levels)
    for kind, entry in lures.items():
        old = then["lures"][kind]
        if entry["milder"] > old["milder"] or any(entry[side]["High"] < old[side]["High"] or entry[side]["Low"] > old[side]["Low"] for side in ("alone", "behind")):
            worse.append(f"L, {kind}")
    return {"targeted": now, "lures": {kind: {key: value for key, value in entry.items() if not key.endswith("_in_1_5")} for kind, entry in lures.items()}, "worse": worse}


def run_release(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> dict:
    """Score the final model 1.7 on set G and on spent data, once, and write the target table. The run is put on the
    record of set G: run it for the final model only."""
    from phishguard import data, evaluate, model, reporting

    reports_dir = Path(reports_dir)
    trained, metadata = model.load_model(model_dir)
    if trained.version != "1.7":
        raise ValueError(f"this scorecard judges model 1.7, not {trained.version}")
    if trained.known is None:
        raise ValueError("model 1.7 has to carry the list of names that the July crawl fetched (metadata.json: known_names)")
    g, frame, by_age = _g(trained, reports_dir)
    test = data.load_feature_frame("test", popular=trained.popular)
    labels = test["label"].to_numpy()
    now, before = with_and_without(trained, test)
    older = pd.concat([table[table["label"] == 1] for table in (data.load_feature_frame(name, popular=trained.popular) for name in OLDER)], ignore_index=True)
    older_now, older_before = with_and_without(trained, older)
    validation = data.load_feature_frame("validation", popular=trained.popular)
    validation_now, validation_before = with_and_without(trained, validation)
    phishing = (validation["label"] == 1).to_numpy()
    summary = {
        "model_version": trained.version, "model_sha256": metadata["model_sha256"], "threshold": trained.threshold, "threshold_low": trained.threshold_low,
        "known_names": metadata["known_names"], "g": g,
        "g_ranking": {"1.7": evaluate.ranking_metrics(frame["label"].to_numpy(), trained.probabilities(frame))},
        "test": {version: {key: evaluate.operating_metrics(labels, values, trained.threshold)[key] for key in ("recall", "fpr")} for version, values in (("1.6", before), ("1.7", now))},
        "older": {"rows": int(len(older)), "1.6": float((older_before >= trained.threshold).mean()), "1.7": float((older_now >= trained.threshold).mean())},
        "validation": {"1.6": float((validation_before[phishing] >= trained.threshold).mean()), "1.7": float((validation_now[phishing] >= trained.threshold).mean())},
        "fixed": _fixed(trained, model_dir), "note": _note(frame, by_age, model_dir),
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


def write_limit_options(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> list[dict]:
    """The table of the long-tail limit for the saved model (``scorecard_v14.write_limit_options``)."""
    return scorecard_v14.write_limit_options(model_dir, reports_dir, log, filename=LIMIT_OPTIONS_FILENAME)


def render(summary: dict) -> str:
    """The scorecard as Markdown."""
    g = summary["g"]
    lines = [
        "# Release scorecard, v1.7", "",
        f"Model {summary['model_version']} (`{summary['model_sha256'][:16]}...`), High from {summary['threshold']:.4f}, Medium from {summary['threshold_low']:.4f}; "
        f"names that the crawl of July 2026 fetched: {summary['known_names']['names']:,} (`{summary['known_names']['file']}`).",
        f"Set G was scored by release 1.6 from its archive before any 1.7 model existed; this is use {len(summary['holdout_uses'])} of G by a model of 1.7.", "",
        "## Targets", "", "| # | Target | Measured | Verdict |", "|---:|---|---|---|",
        *(f"| {row['number']} | {row['target']} | {row['measured']} | {row['verdict']} |" for row in summary["targets"]), "",
        "## Set G", "", "| Part | Rows | 1.6 High | 1.7 High | 1.6 Medium or High | 1.7 Medium or High | Rule applied |", "|---|---:|---:|---:|---:|---:|---:|",
        *(f"| {name} | {part['1.7']['rows']:,} | {part['1.6']['high']:.2%} | {part['1.7']['high']:.2%} | {part['1.6']['medium_or_high']:.2%} | {part['1.7']['medium_or_high']:.2%} | "
          f"{part['rule_applied']:,} |" for name, part in g.items()), "",
        f"Test split of 1.0: recall {summary['test']['1.7']['recall']:.2%} (1.6: {summary['test']['1.6']['recall']:.2%}), false-positive rate {summary['test']['1.7']['fpr']:.2%} "
        f"(1.6: {summary['test']['1.6']['fpr']:.2%}). Validation recall {summary['validation']['1.7']:.2%} (1.6: {summary['validation']['1.6']:.2%}).", "",
    ]
    return "\n".join(lines)
