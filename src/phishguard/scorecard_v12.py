"""The v1.2 scorecard: one model scored on every set that the release is judged on.

v1.2 is judged like v1.1 (``scorecard.py``, whose scoring functions are reused here) on more sets:

* the two targeted sets added in v1.2 (legitimate internationalised names, invented phishing on
  Blogspot country domains);
* the long-tail validation set: the hold-out that v1.1 was scored on, validation data since;
* the fresh hold-out of v1.2 (``data/processed/holdout_v12.csv``), scored once per release.

New in this module is the trade-off curve of a model on the fresh hold-out. One target of the brief
compares the two releases at an equal false-alarm rate, and model 1.1 cannot be run under the v1.2
code, so its curve is frozen with the baseline (``tests/fixtures/v11_baseline.json``).

Nothing is tuned here. Thresholds and calibration always come from the saved model.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

from phishguard import config, scorecard

# Limits of the v1.2 brief (docs/BRIEF_V1_2.md, section 2), fixed on 2026-12-03 before model 1.1 was
# scored on the new hold-out and before any v1.2 model existed (decision D-070).
MAX_HOLDOUT_FPR = 0.025  # legitimate URLs of the new hold-out at High
MAX_HOME_PAGES_FLAGGED = 0.025  # crawled legitimate home pages of the new hold-out at High
MAX_HOLDOUT_GAP = 0.02  # PR-AUC, how far the new hold-out may lie below the validation split (D-072)
MIN_HOLDOUT_GAIN = 0.015  # PR-AUC on the new hold-out, v1.2 above v1.1
MIN_RECALL_GAIN = 0.05  # recall on the new hold-out, v1.2 above v1.1 at an equal number of false alarms
MAX_IDN_HIGH = 0.10  # legitimate internationalised names at High
MIN_BLOGSPOT_CAUGHT = 0.95  # invented phishing on Blogspot country domains
_EPSILON = 1e-12  # a number exactly on a limit is inside it

#: How far the frozen trade-off curve reaches: false alarms up to this share of the legitimate rows.
CURVE_MAX_FPR = 0.08
LABELLED_SETS = ("validation", "long_tail_validation", "test", "holdout")
HOME_PAGES_SLICE = "legitimate_bare:commoncrawl"


# --------------------------------------------------------------------------------------------------
# The trade-off curve
# --------------------------------------------------------------------------------------------------


def tradeoff_curve(labels, scores, max_false_positives: int) -> dict:
    """How many phishing URLs a model catches when it may flag at most k legitimate ones, for
    k = 0 .. ``max_false_positives``.

    "Flagged" means ``score >= threshold`` as everywhere else, so a phishing URL that shares its
    score with a legitimate one cannot be caught without flagging that one too.
    """
    labels = np.asarray(labels)
    scores = np.asarray(scores, dtype=float)
    legitimate = np.sort(scores[labels == 0])[::-1]  # highest first
    phishing = np.sort(scores[labels == 1])
    caught = []
    for allowed in range(max_false_positives + 1):
        if allowed >= len(legitimate):
            caught.append(len(phishing))
        else:  # the threshold has to lie above the (allowed + 1)-th highest legitimate score
            caught.append(int(len(phishing) - np.searchsorted(phishing, legitimate[allowed], side="right")))
    return {"legitimate": int(len(legitimate)), "phishing": int(len(phishing)), "true_positives": caught}


def recall_at_false_positives(curve: dict, false_positives: int) -> float | None:
    """Recall read off a trade-off curve at a number of false alarms; None beyond the end of the curve."""
    caught = curve["true_positives"]
    if not 0 <= false_positives < len(caught) or not curve["phishing"]:
        return None
    return caught[false_positives] / curve["phishing"]


# --------------------------------------------------------------------------------------------------
# Row by row against the frozen verdicts of v1.1
# --------------------------------------------------------------------------------------------------


def baseline_levels() -> np.ndarray:
    """The risk level that model 1.1 gave every row of the fresh hold-out of v1.2, in row order.

    Frozen in Phase C, before v1.2 changed a feature value that model 1.1 reads
    (``scripts/freeze_baseline_scores_v12.py``); the file holds no URL. A file with another hash is
    refused.
    """
    import pandas as pd

    from phishguard.integrity import sha256_file

    path = config.BASELINE_V11_SCORES_PATH
    if sha256_file(path) != config.BASELINE_V11_SCORES_SHA256:
        raise ValueError(f"{path.name} is not the frozen file (SHA-256 differs from the one pinned in config.py)")
    return pd.read_csv(path)["risk_level"].to_numpy()


def against_baseline(labels, flagged, old_levels) -> dict:
    """What became of the errors of the previous release, and which errors are new.

    ``flagged`` says for every row whether this release puts it at High; ``old_levels`` are the risk
    levels of the previous release for the same rows. Per kind of error: how many each release
    makes, how many of the old ones are repaired or kept, how many are new.
    """
    labels, flagged, old = np.asarray(labels), np.asarray(flagged, dtype=bool), np.asarray(old_levels) == "High"
    if not len(labels) == len(flagged) == len(old):
        raise ValueError(f"the set has {len(labels)} rows and the frozen verdicts {len(old)}: they do not belong together")
    result = {}
    for name, rows, wrong_old, wrong_new in (
        ("false_alarms", labels == 0, old, flagged),
        ("misses", labels == 1, ~old, ~flagged),
    ):
        result[name] = {
            "v1.1": int((rows & wrong_old).sum()),
            "v1.2": int((rows & wrong_new).sum()),
            "repaired": int((rows & wrong_old & ~wrong_new).sum()),
            "kept": int((rows & wrong_old & wrong_new).sum()),
            "new": int((rows & ~wrong_old & wrong_new).sum()),
        }
    return result


# --------------------------------------------------------------------------------------------------
# The new hold-out is a first look only once
# --------------------------------------------------------------------------------------------------

HOLDOUT_USES_FILENAME = "v12_holdout_uses.json"
SCORECARD_STEM = "v12_scorecard"


def holdout_uses(reports_dir: Path = config.REPORTS_DIR) -> list[dict]:
    """Every v1.2 model that has been scored on the fresh hold-out of v1.2 (model 1.1 was scored on
    it once, for the baseline frozen before any v1.2 model existed; that is not in this record)."""
    return scorecard.holdout_uses(reports_dir, HOLDOUT_USES_FILENAME)


def record_holdout_use(model_sha256: str, model_version: str, reports_dir: Path = config.REPORTS_DIR, recipe: str | None = None) -> list[dict]:
    """Put a model on the record of the new hold-out (rules as in ``scorecard.record_holdout_use``)."""
    return scorecard.record_holdout_use(model_sha256, model_version, reports_dir, recipe, HOLDOUT_USES_FILENAME)


def recipe_fingerprint(model_dir: Path | None = None, frames=None) -> str:
    """SHA-256 of what the saved model 1.2 was built from: the training data with all additions,
    the validation split and the long-tail validation set as the model sees them, the reference
    list, the settings and both limits of the long-tail guard. ``frames`` (``train``,
    ``validation``, ``long_tail``) are the project's own unless given."""
    from phishguard import data, model

    trained, metadata = model.load_model(model_dir)
    if frames is None:
        frames = {
            "train": data.load_training_frame(popular=trained.popular, additions=data.TRAINING_ADDITIONS_V13),
            "validation": data.load_feature_frame("validation", popular=trained.popular),
            "long_tail": data.load_feature_frame("holdout", popular=trained.popular),
        }
    guard = metadata.get("long_tail_guard") or {}
    limits = {
        "release": "1.2",
        "long_tail_max_rate": (guard.get("high") or {}).get("max_rate"),
        "long_tail_medium_max_rate": (guard.get("medium") or {}).get("max_rate"),
    }
    return scorecard.recipe_fingerprint(model_dir, frames, tables=("train", "validation", "long_tail"), more_settings=limits)


def run_release(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> dict:
    """Score the saved model on everything v1.2 is judged on, the fresh hold-out of v1.2 included,
    and write ``reports/v12_scorecard.json`` and ``.md`` with the target table. Nothing is tuned
    here. The run is put on the hold-out record: run it for the final model only."""
    import json

    from phishguard import reporting

    baseline = json.loads(config.BASELINE_V11_PATH.read_text(encoding="utf-8"))
    v10 = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
    card = collect(model_dir, with_holdout=True, with_test=True, holdout_errors=True)
    card["targets"] = targets(summary(card), baseline, v10)
    card["recipe_sha256"] = recipe_fingerprint(model_dir)
    card["holdout_uses"] = record_holdout_use(card["model_sha256"], card["model_version"], reports_dir, card["recipe_sha256"])
    scorecard.write(card, SCORECARD_STEM, reports_dir)
    path = Path(reports_dir) / f"{SCORECARD_STEM}.md"
    path.write_text(reporting.render_scorecard_v12_markdown(card, baseline), encoding="utf-8", newline="\n")
    for line in card["targets"]:
        log(f"[evaluate] {line['verdict']}: {line['target']} (v1.1 {line['v1.1']}; v1.2 {line['v1.2']})")
    log(f"[evaluate] report written to {path}")
    return card


# --------------------------------------------------------------------------------------------------
# Scoring one saved model on everything
# --------------------------------------------------------------------------------------------------


def collect(model_dir: Path | None = None, *, with_holdout: bool, with_test: bool, holdout_errors: bool = False) -> dict:
    """Every score of one saved model: the five targeted sets, the challenge set, the validation
    split, the long-tail validation set and, on request, the v1.0 test split and the fresh hold-out
    of v1.2 with the model's trade-off curve on it.

    The fresh hold-out may be scored once per release: pass ``with_holdout=True`` only for the
    frozen baseline of the previous release and for the final model. ``holdout_errors`` adds every
    wrong URL of the hold-out to the report; the baseline is frozen without them, so that no row of
    the new hold-out is read before the release is final.
    """
    from phishguard import data, evaluate, model

    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    ranks = data.load_tranco(config.RAW_DIR / tranco.filename)
    trained, _ = model.load_model(model_dir)
    popular = trained.popular  # every table is featurised with the model's own list

    def labelled(table: str, **options) -> dict:
        return scorecard.score_frame(data.load_feature_frame(table, popular=popular), model_dir, ranks, popular=popular, **options)

    sets = {**config.TARGETED_SETS, **config.TARGETED_SETS_V12}
    card: dict = {
        "targeted": {name: scorecard.run_targeted(path, model_dir) for name, path in sets.items()},
        "validation": labelled("validation"),
        "long_tail_validation": labelled("holdout"),
    }
    challenge = evaluate.run_challenge(model_dir=model_dir)
    card["challenge"] = {key: challenge[key] for key in ("rows", "correct", "by_label", "by_category", "misses")}
    if with_test:
        card["test"] = labelled("test")
    if with_holdout:
        frame = data.load_feature_frame("holdout_v12", popular=popular)
        card["holdout"] = scorecard.score_frame(frame, model_dir, ranks, popular=popular, errors=holdout_errors)
        labels, probabilities = frame["label"].to_numpy(), trained.probabilities(frame)
        legitimate = int((labels == 0).sum())
        card["holdout"]["tradeoff"] = tradeoff_curve(labels, probabilities, max_false_positives=int(CURVE_MAX_FPR * legitimate))
        if trained.version != "1.1" and config.BASELINE_V11_SCORES_PATH.is_file():
            card["holdout"]["against_v11"] = against_baseline(labels, probabilities >= trained.threshold, baseline_levels())
    card["model_version"], card["model_sha256"] = card["validation"]["model_version"], card["validation"]["model_sha256"]
    return card


def _labelled_summary(report: dict) -> dict:
    operating = report["operating"]
    return {
        "rows": report["rows"],
        "pr_auc": report["ranking"]["pr_auc"],
        "roc_auc": report["ranking"]["roc_auc"],
        "recall": operating["recall"],
        "precision": operating["precision"],
        "fpr": operating["fpr"],
        "fpr_medium_or_high": report["medium_or_high"]["fpr"],
        "recall_medium_or_high": report["medium_or_high"]["recall"],
        "confusion": {key: operating[key] for key in ("tp", "fp", "fn", "tn")},
        "popularity": report.get("popularity"),
        "slices": report["slices"],
    }


def summary(card: dict) -> dict:
    """The numbers of a scorecard that the targets and the comparison tables need, small enough to
    freeze in a file. Row-level content (items, errors) is left out."""
    result: dict = {
        "model_version": card["model_version"],
        "model_sha256": card["model_sha256"],
        "targeted": {
            name: {key: report[key] for key in ("rows", "high", "medium", "low", "errors", "share_high", "share_medium_or_high")}
            for name, report in card["targeted"].items()
        },
        "challenge": {"rows": card["challenge"]["rows"], "correct": card["challenge"]["correct"]},
    }
    for name in LABELLED_SETS:
        if name in card:
            result[name] = _labelled_summary(card[name])
    if "holdout" in card:
        home = card["holdout"]["slices"].get(HOME_PAGES_SLICE)
        if home and home["legitimate"]:
            flagged = int(round(home["fpr"] * home["legitimate"]))
            result["holdout"]["home_pages"] = {"rows": home["legitimate"], "flagged": flagged, "rate": flagged / home["legitimate"]}
        result["holdout"]["tradeoff"] = card["holdout"]["tradeoff"]
    return result


# --------------------------------------------------------------------------------------------------
# The target table of the v1.2 brief
# --------------------------------------------------------------------------------------------------


def targets(now: dict, baseline: dict, v10: dict) -> list[dict]:
    """The measurable targets of the v1.2 brief, one line each: both releases and PASS, FAIL or
    NOT VERIFIED.

    ``now`` and ``baseline`` are summaries (:func:`summary`) of v1.2 and of the frozen v1.1
    scorecard; ``v10`` is the frozen v1.0 baseline, which two standing limits refer to. The twelfth
    target, "all existing tests pass", is the test suite's to answer, not this table's.
    """

    def count(part: dict, *keys: str) -> int:
        return sum(part[key] for key in keys)

    def share(part: dict, *keys: str) -> str:
        return f"{count(part, *keys) / max(part['rows'], 1):.2%} ({count(part, *keys)} of {part['rows']})"

    lines: list[dict] = []

    def add(target: str, old: str, new: str, verdict: bool | str) -> None:
        if isinstance(verdict, bool):
            verdict = "PASS" if verdict else "FAIL"
        lines.append({"target": target, "v1.1": old, "v1.2": new, "verdict": verdict})

    # 1 to 4: the new fresh hold-out
    old_holdout, new_holdout = baseline.get("holdout"), now.get("holdout")
    validation = now["validation"]
    names = (
        "New hold-out, legitimate URLs flagged High: at most 2.5%",
        "New hold-out, crawled legitimate home pages flagged High: at most 2.5%",
        "New hold-out PR-AUC: no more than 0.02 below the validation split and at least 0.015 above v1.1",
        "New hold-out recall: at least 5 points above v1.1 at the same number of false alarms",
    )
    if old_holdout is None or new_holdout is None:
        for name in names:
            add(name, "-" if old_holdout is None else "measured", "not scored", "NOT VERIFIED")
    else:
        def flagged(part: dict) -> str:
            false_alarms, legitimate = part["confusion"]["fp"], old_holdout["tradeoff"]["legitimate"]
            return f"{part['fpr']:.2%} ({false_alarms} of {legitimate})"

        def home(part: dict) -> str:
            pages = part["home_pages"]
            return f"{pages['rate']:.2%} ({pages['flagged']} of {pages['rows']})"

        add(names[0], flagged(old_holdout), flagged(new_holdout), new_holdout["fpr"] <= MAX_HOLDOUT_FPR + _EPSILON)
        add(names[1], home(old_holdout), home(new_holdout), new_holdout["home_pages"]["rate"] <= MAX_HOME_PAGES_FLAGGED + _EPSILON)
        gap = new_holdout["pr_auc"] - validation["pr_auc"]
        gain = new_holdout["pr_auc"] - old_holdout["pr_auc"]
        add(
            names[2],
            f"{old_holdout['pr_auc']:.4f} (validation {baseline['validation']['pr_auc']:.4f}, "
            f"difference {old_holdout['pr_auc'] - baseline['validation']['pr_auc']:+.4f})",
            f"{new_holdout['pr_auc']:.4f} (validation {validation['pr_auc']:.4f}, difference {gap:+.4f}; "
            f"{gain:+.4f} against v1.1)",
            # one-sided (decision D-072): a hold-out above validation is not the failure this limit is about
            gap >= -MAX_HOLDOUT_GAP - _EPSILON and gain >= MIN_HOLDOUT_GAIN - _EPSILON,
        )
        false_alarms = new_holdout["confusion"]["fp"]
        matched = recall_at_false_positives(old_holdout["tradeoff"], false_alarms)
        if matched is None:
            add(names[3], f"unknown: {false_alarms} false alarms are beyond the frozen curve of v1.1",
                f"{new_holdout['recall']:.2%} at {false_alarms} false alarms", False)
        else:
            add(
                names[3],
                f"{matched:.2%} at {false_alarms} false alarms (at its own threshold: {old_holdout['recall']:.2%} "
                f"at {old_holdout['confusion']['fp']})",
                f"{new_holdout['recall']:.2%} at {false_alarms} false alarms ({100 * (new_holdout['recall'] - matched):+.2f} points)",
                new_holdout["recall"] - matched >= MIN_RECALL_GAIN - _EPSILON,
            )

    # 5 and 6: the validation split, standing limits of v1.0 and v1.1
    old = baseline["validation"]
    add("Validation false-positive rate at the operating threshold: at most 1%", f"{old['fpr']:.2%}", f"{validation['fpr']:.2%}",
        validation["fpr"] <= config.TARGET_FPR + _EPSILON)
    floor = v10["validation"]["recall"] - scorecard.MAX_RECALL_DROP
    add("Validation recall: no more than 2 points below v1.0", f"{old['recall']:.2%}",
        f"{validation['recall']:.2%} (limit {floor:.2%})", validation["recall"] >= floor - _EPSILON)

    # 7 to 11: the targeted sets
    old_sets, new_sets = baseline["targeted"], now["targeted"]
    old, new = old_sets["legit_idn"], new_sets["legit_idn"]
    add("Legitimate internationalised names flagged High: at most 10%", share(old, "high"), share(new, "high"),
        count(new, "high") / max(new["rows"], 1) <= MAX_IDN_HIGH + _EPSILON)
    old, new = old_sets["lookalike_tricks"], new_sets["lookalike_tricks"]
    standing = v10["targeted"]["lookalike_tricks"]["high"]
    add(f"Look-alike and brand-trick URLs caught (High): at least 95% and at least {standing}", share(old, "high"), share(new, "high"),
        new["high"] / max(new["rows"], 1) >= scorecard.MIN_LOOKALIKES_CAUGHT - _EPSILON and new["high"] >= standing)
    old, new = old_sets["hosted_phishing"], new_sets["hosted_phishing"]
    add("Phishing on hosting platforms caught (High): no drop", share(old, "high"), share(new, "high"), new["high"] >= old["high"])
    old, new = old_sets["blogspot_country"], new_sets["blogspot_country"]
    add("Phishing on Blogspot country domains caught (High): at least 95%", share(old, "high"), share(new, "high"),
        new["high"] / max(new["rows"], 1) >= MIN_BLOGSPOT_CAUGHT - _EPSILON)
    old, new = old_sets["legit_signin"], new_sets["legit_signin"]
    add(
        "Legitimate sign-in pages flagged High: at most 5%; Medium or High: at most 10%",
        f"{share(old, 'high')}; {share(old, 'high', 'medium')}",
        f"{share(new, 'high')}; {share(new, 'high', 'medium')}",
        count(new, "high") / max(new["rows"], 1) <= scorecard.MAX_SIGNIN_HIGH + _EPSILON
        and count(new, "high", "medium") / max(new["rows"], 1) <= scorecard.MAX_SIGNIN_FLAGGED + _EPSILON,
    )
    return lines
