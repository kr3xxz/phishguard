"""The v1.1 scorecard: one model scored on every set that the release is judged on.

* Targeted sets (``tests/fixtures/legit_signin.csv``, ``lookalike_tricks.csv``,
  ``hosted_phishing.csv``): hand-made URLs of one kind each, counted by risk level. For a legitimate
  set "flagged High" is the share at High (the label ``phishing``) and "flagged at all" is the share
  at Medium or High; for a phishing set "caught" is the share at High.
* Labelled sets (validation, the v1.0 test split, the fresh hold-out): ranking metrics, the
  operating point at the thresholds stored in the model, and slices by popularity of the registered
  domain, which show whether a reputation signal turned "unranked" into "phishing".

Nothing is tuned here. Thresholds and calibration always come from the saved model.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config
from phishguard.evaluate import defang, evaluate_scores, operating_metrics

LEVELS = ("Low", "Medium", "High")


def _tally() -> dict:
    return {"rows": 0, "high": 0, "medium": 0, "low": 0, "errors": 0}


def _count(entry: dict, risk_level: str | None) -> None:
    entry["rows"] += 1
    entry[risk_level.lower() if risk_level else "errors"] += 1


def run_targeted(path: Path, model_dir: Path | None = None) -> dict:
    """Score one targeted set (CSV with ``url``, ``label``, ``category``, ``note``) with the saved model."""
    from phishguard.predict import predict_many

    rows = pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")
    results = predict_many(rows["url"].tolist(), model_dir=model_dir)
    total = _tally()
    by_category: dict[str, dict] = {}
    items = []
    for row, result in zip(rows.itertuples(), results, strict=True):
        level = None if result.error else result.risk_level
        _count(total, level)
        _count(by_category.setdefault(row.category, _tally()), level)
        items.append(
            {
                "url": defang(row.url),
                "expected": row.label,
                "category": row.category,
                "label": None if result.error else result.label,
                "probability": None if result.error else result.probability,
                "risk_level": level,
                "error": result.error,
            }
        )
    n = max(total["rows"], 1)
    return {
        "set": Path(path).stem,
        **total,
        "share_high": total["high"] / n,
        "share_medium_or_high": (total["high"] + total["medium"]) / n,
        "by_category": by_category,
        "items": items,
    }


def _rate(flagged: np.ndarray, mask: np.ndarray) -> dict:
    rows = int(mask.sum())
    return {"rows": rows, "flagged": int(flagged[mask].sum()), "rate": float(flagged[mask].mean()) if rows else None}


#: Where a URL stands with the popularity list, in the order the vouching rule decides it.
REPUTATION_GROUPS: tuple[tuple[str, str], ...] = (
    ("credited", "Main or sign-in host of a popular domain (credit given)"),
    ("other_subdomain", "Another subdomain of a popular domain (no credit)"),
    ("user_content", "User-content platform or link shortener (popularity not counted)"),
    ("trick", "IP address, look-alike, impostor or redirect (never vouched for)"),
    ("not_popular", "Domain outside the top 100,000"),
)


def reputation_groups(frame: pd.DataFrame, popular) -> list[str]:
    """The reputation group (first column of ``REPUTATION_GROUPS``) of every row of a feature table."""
    from phishguard import features, reputation

    impostor = (frame[["brand_in_subdomain", "brand_in_domain", "brand_typo"]].sum(axis=1) > 0).tolist()
    groups = []
    for url, mismatch in zip(frame["url"].tolist(), impostor, strict=True):
        vouched = reputation.vouch(features.parse_url(features.refang(url.strip())), popular, brand_mismatch=mismatch)
        if vouched.credit is not None:
            groups.append("credited")
        elif vouched.tier is not None:
            groups.append("other_subdomain")
        elif vouched.reason == "user content":
            groups.append("user_content")
        else:
            groups.append("not_popular" if vouched.reason == "not popular" else "trick")
    return groups


def score_frame(
    frame: pd.DataFrame,
    model_dir: Path | None = None,
    ranks: Mapping[str, int] | None = None,
    *,
    popular=None,
    errors: bool = False,
) -> dict:
    """Score a labelled feature table at the thresholds stored in the saved model.

    With ``ranks`` (registered domain -> popularity rank) the report also has the false-positive
    rate of legitimate rows and the recall of phishing rows on ranked and on unranked domains. With
    ``popular`` (the model's list) it has the same two rates per reputation group, which shows where
    the popularity credit goes and what it costs. With ``errors`` it carries the most confidently
    wrong URLs and every error grouped into a pattern.
    """
    from phishguard import model
    from phishguard.evaluate import error_analysis

    trained, metadata = model.load_model(model_dir)
    labels = frame["label"].to_numpy()
    probabilities = trained.probabilities(frame)
    report = {
        "model_version": trained.version,
        "model_sha256": metadata["model_sha256"],
        "threshold_low": trained.threshold_low,
        **evaluate_scores(frame, probabilities, threshold=trained.threshold),
    }
    medium = operating_metrics(labels, probabilities, trained.threshold_low)
    report["medium_or_high"] = {"fpr": medium["fpr"], "recall": medium["recall"]}
    levels = trained.risk_levels(probabilities, frame)
    report["levels"] = {
        name: {level: float((levels[labels == value] == level).mean()) for level in LEVELS}
        for name, value in (("legitimate", 0), ("phishing", 1))
    }
    if ranks is not None:
        flagged = probabilities >= trained.threshold
        ranked = frame["domain"].isin(ranks).to_numpy()
        report["popularity"] = {
            "legitimate_ranked": _rate(flagged, (labels == 0) & ranked),
            "legitimate_unranked": _rate(flagged, (labels == 0) & ~ranked),
            "phishing_ranked": _rate(flagged, (labels == 1) & ranked),
            "phishing_unranked": _rate(flagged, (labels == 1) & ~ranked),
        }
    if popular is not None:
        flagged = probabilities >= trained.threshold
        group = np.array(reputation_groups(frame, popular), dtype=object)
        report["reputation"] = {
            name: {"legitimate": _rate(flagged, (labels == 0) & (group == name)), "phishing": _rate(flagged, (labels == 1) & (group == name))}
            for name, _ in REPUTATION_GROUPS
        }
    if errors:
        report["errors"] = error_analysis(frame, probabilities, trained.threshold, everything=True)
    return report


def feature_frame_for(table: pd.DataFrame, model_dir: Path | None = None) -> pd.DataFrame:
    """A table of URLs joined with its features, computed with the popularity list of the saved model.

    The list is part of the model: a table scored with another list (or with none) would not show
    what the model does for a user.
    """
    from phishguard import model
    from phishguard.features import build_feature_frame

    trained, _ = model.load_model(model_dir)
    return pd.concat([table.reset_index(drop=True), build_feature_frame(table["url"].tolist(), trained.popular)], axis=1)


def collect(model_dir: Path | None = None, *, with_holdout: bool, with_test: bool) -> dict:
    """Every score of one saved model: targeted sets, challenge set, validation and, on request, the
    v1.0 test split and the fresh hold-out. The hold-out is evaluation data that may be used once per
    release: pass ``with_holdout=True`` only for the frozen baseline and for the final model."""
    from phishguard import data, evaluate, holdout, model

    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    ranks = data.load_tranco(config.RAW_DIR / tranco.filename)
    popular = model.load_model(model_dir)[0].popular  # every table is featurised with the model's own list
    card: dict = {
        "targeted": {name: run_targeted(path, model_dir) for name, path in config.TARGETED_SETS.items()},
        "validation": score_frame(data.load_feature_frame("validation", popular=popular), model_dir, ranks, popular=popular),
    }
    challenge = evaluate.run_challenge(model_dir=model_dir)
    card["challenge"] = {key: challenge[key] for key in ("rows", "correct", "by_label", "by_category", "misses")}
    if with_test:
        card["test"] = score_frame(data.load_feature_frame("test", popular=popular), model_dir, ranks, popular=popular)
    if with_holdout:
        card["holdout"] = score_frame(
            feature_frame_for(holdout.load_holdout(), model_dir), model_dir, ranks, popular=popular, errors=True
        )
    first = card["validation"]
    card["model_version"], card["model_sha256"] = first["model_version"], first["model_sha256"]
    return card


# --------------------------------------------------------------------------------------------------
# The target table of the v1.1 brief
# --------------------------------------------------------------------------------------------------

MAX_SIGNIN_HIGH = 0.05  # legitimate sign-in pages at High
MAX_SIGNIN_FLAGGED = 0.10  # ... at Medium or High
MIN_LOOKALIKES_CAUGHT = 0.95
MAX_RECALL_DROP = 0.02  # validation recall against v1.0
MAX_HOLDOUT_GAP = 0.02  # PR-AUC, fresh hold-out against validation
_EPSILON = 1e-12  # a number exactly on a limit is inside it


def targets(now: dict, baseline: dict) -> list[dict]:
    """The measurable targets of the brief, one line each: both releases and PASS, FAIL or NOT VERIFIED.

    ``now`` and ``baseline`` are summaries (:func:`summary`) of v1.1 and of the frozen v1.0 scorecard.
    The eighth target, "all existing tests pass", is the test suite's to answer, not this table's.
    """

    def count(part: dict, *keys: str) -> int:
        return sum(part[key] for key in keys)

    def share(part: dict, *keys: str) -> str:
        return f"{count(part, *keys) / max(part['rows'], 1):.2%} ({count(part, *keys)} of {part['rows']})"

    def gap(summary_: dict) -> str:
        difference = summary_["holdout"]["pr_auc"] - summary_["validation"]["pr_auc"]
        return f"{summary_['holdout']['pr_auc']:.4f} (validation {summary_['validation']['pr_auc']:.4f}, difference {difference:+.4f})"

    lines: list[dict] = []

    def add(target: str, old: str, new: str, verdict: bool | str) -> None:
        if isinstance(verdict, bool):
            verdict = "PASS" if verdict else "FAIL"
        lines.append({"target": target, "v1.0": old, "v1.1": new, "verdict": verdict})

    old_sets, new_sets = baseline["targeted"], now["targeted"]
    old, new = old_sets["legit_signin"], new_sets["legit_signin"]
    add("Legitimate sign-in pages flagged High: at most 5%", share(old, "high"), share(new, "high"),
        count(new, "high") / max(new["rows"], 1) <= MAX_SIGNIN_HIGH + _EPSILON)
    add("Legitimate sign-in pages flagged Medium or High: at most 10%", share(old, "high", "medium"), share(new, "high", "medium"),
        count(new, "high", "medium") / max(new["rows"], 1) <= MAX_SIGNIN_FLAGGED + _EPSILON)
    for name, target, floor in (
        ("lookalike_tricks", "Look-alike and brand-trick URLs caught (High): at least 95% and no drop from v1.0", MIN_LOOKALIKES_CAUGHT),
        ("hosted_phishing", "Phishing on hosting platforms caught (High): no drop from v1.0", 0.0),
    ):
        old, new = old_sets[name], new_sets[name]
        caught, before = new["high"] / max(new["rows"], 1), old["high"] / max(old["rows"], 1)
        add(target, share(old, "high"), share(new, "high"), caught >= floor - _EPSILON and caught >= before - _EPSILON)
    old, new = baseline["validation"], now["validation"]
    add("Validation false-positive rate at the operating threshold: at most 1%", f"{old['fpr']:.2%}", f"{new['fpr']:.2%}",
        new["fpr"] <= config.TARGET_FPR + _EPSILON)
    add("Validation recall: no more than 2 points below v1.0", f"{old['recall']:.2%}",
        f"{new['recall']:.2%} ({100 * (new['recall'] - old['recall']):+.2f} points)", new["recall"] >= old["recall"] - MAX_RECALL_DROP - _EPSILON)
    target = "Fresh hold-out PR-AUC: reported, and within 0.02 of validation"
    before = gap(baseline) if "holdout" in baseline else "-"
    if "holdout" in now:
        add(target, before, gap(now), abs(now["holdout"]["pr_auc"] - new["pr_auc"]) <= MAX_HOLDOUT_GAP + _EPSILON)
    else:
        add(target, before, "not scored", "NOT VERIFIED")
    return lines


# --------------------------------------------------------------------------------------------------
# The hold-out is a first look only once
# --------------------------------------------------------------------------------------------------

HOLDOUT_USES_FILENAME = "v11_holdout_uses.json"
SCORECARD_STEM = "v11_scorecard"


def holdout_uses(reports_dir: Path = config.REPORTS_DIR, filename: str = HOLDOUT_USES_FILENAME) -> list[dict]:
    """Every model that has been scored on the fresh hold-out, in the order it happened.

    ``filename`` is the record of one hold-out: v1.1 and v1.2 each have a hold-out and a record."""
    path = Path(reports_dir) / filename
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []


def recipe_fingerprint(
    model_dir: Path | None = None,
    frames: Mapping[str, pd.DataFrame] | None = None,
    *,
    tables: tuple[str, ...] = ("train", "validation"),
    more_settings: Mapping[str, object] | None = None,
) -> str:
    """SHA-256 of what the saved model was built from: the training and validation tables as the
    model sees them (its features, the two text columns, the labels), the reference list and the
    settings.

    The hold-out record is kept by recipe, not by the bytes of the model file. The same recipe built
    on other hardware can give a file with another hash and is still the same look at the hold-out;
    a changed feature value, training row, list or setting is a new recipe. ``frames`` (``train`` and
    ``validation`` feature tables) are the project's own unless given. ``tables`` and
    ``more_settings`` let a later release add what it is built from (v1.2: the long-tail validation
    set and its two limits); ``frames`` must then hold every table.
    """
    from phishguard import data, model

    trained, metadata = model.load_model(model_dir)
    if frames is None:
        frames = {
            "train": data.load_training_frame(popular=trained.popular),
            "validation": data.load_feature_frame("validation", popular=trained.popular),
        }
    digest = hashlib.sha256()
    for name in tables:
        frame = frames[name]
        digest.update(f"{name}:{len(frame)}\n".encode())
        digest.update(np.ascontiguousarray(frame[list(metadata["features"])].to_numpy(dtype=np.float32)).tobytes())
        for column in ("url_norm", "tld"):
            digest.update("\n".join(frame[column].tolist()).encode("utf-8"))
        digest.update(np.ascontiguousarray(frame["label"].to_numpy(dtype=np.int8)).tobytes())
    settings = {key: metadata.get(key) for key in ("params", "calibration", "target_fpr", "medium_fpr", "ngrams")}
    settings["guard_max_rate"] = (metadata.get("guard") or {}).get("max_rate")
    settings["reputation_sha256"] = (metadata.get("reputation") or {}).get("sha256")
    if more_settings:
        settings.update(more_settings)
    digest.update(json.dumps(settings, sort_keys=True, default=str).encode("utf-8"))
    return digest.hexdigest()


def record_holdout_use(
    model_sha256: str,
    model_version: str,
    reports_dir: Path = config.REPORTS_DIR,
    recipe: str | None = None,
    filename: str = HOLDOUT_USES_FILENAME,
) -> list[dict]:
    """Put a model on record as scored on the fresh hold-out and return the whole record.

    Scoring the same model again only reproduces a number, and so does a rebuild of the same recipe
    (:func:`recipe_fingerprint`) that came out with other bytes: it is noted under ``rebuilt_as``.
    A second entry means that something which feeds the model was changed after the hold-out had
    been seen, and the report says so in plain words.
    """
    uses = holdout_uses(reports_dir, filename)
    before = json.dumps(uses)
    for use in uses:  # an entry written before recipes were recorded
        if recipe and "recipe_sha256" not in use and use["model_sha256"] == model_sha256:
            use["recipe_sha256"] = recipe
    same = next((use for use in uses if recipe and use.get("recipe_sha256") == recipe), None)
    same = same or next((use for use in uses if use["model_sha256"] == model_sha256), None)
    if same is None:
        uses.append({"model_version": model_version, "model_sha256": model_sha256, **({"recipe_sha256": recipe} if recipe else {})})
    elif model_sha256 != same["model_sha256"] and model_sha256 not in same.get("rebuilt_as", []):
        same.setdefault("rebuilt_as", []).append(model_sha256)
    if json.dumps(uses) != before:
        Path(reports_dir).mkdir(parents=True, exist_ok=True)
        (Path(reports_dir) / filename).write_text(json.dumps(uses, indent=2) + "\n", encoding="utf-8", newline="\n")
    return uses


def run_release(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> dict:
    """Score the saved model on everything v1.1 is judged on, the fresh hold-out included, and write
    ``reports/v11_scorecard.json`` and ``.md`` with the target table. Nothing is tuned here."""
    from phishguard import reporting

    baseline = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
    card = collect(model_dir, with_holdout=True, with_test=True)
    card["targets"] = targets(summary(card), baseline)
    card["recipe_sha256"] = recipe_fingerprint(model_dir)
    card["holdout_uses"] = record_holdout_use(card["model_sha256"], card["model_version"], reports_dir, card["recipe_sha256"])
    write(card, SCORECARD_STEM, reports_dir)
    slices = json.loads(config.BASELINE_V10_SLICES_PATH.read_text(encoding="utf-8")) if config.BASELINE_V10_SLICES_PATH.is_file() else None
    path = Path(reports_dir) / f"{SCORECARD_STEM}.md"
    path.write_text(reporting.render_scorecard_markdown(card, baseline, slices), encoding="utf-8", newline="\n")
    for line in card["targets"]:
        log(f"[evaluate] {line['verdict']}: {line['target']} (v1.0 {line['v1.0']}; v1.1 {line['v1.1']})")
    log(f"[evaluate] report written to {path}")
    return card


def summary(card: dict) -> dict:
    """The headline numbers of a scorecard, small enough to freeze in a file and compare later."""

    def labelled(report: dict) -> dict:
        operating = report["operating"]
        return {
            "rows": report["rows"],
            "pr_auc": report["ranking"]["pr_auc"],
            "roc_auc": report["ranking"]["roc_auc"],
            "recall": operating["recall"],
            "precision": operating["precision"],
            "fpr": operating["fpr"],
            "fpr_medium_or_high": report["medium_or_high"]["fpr"],
            "confusion": {key: operating[key] for key in ("tp", "fp", "fn", "tn")},
            "popularity": report.get("popularity"),
        }

    result: dict = {
        "model_version": card["model_version"],
        "model_sha256": card["model_sha256"],
        "targeted": {
            name: {key: report[key] for key in ("rows", "high", "medium", "low", "errors", "share_high", "share_medium_or_high")}
            for name, report in card["targeted"].items()
        },
        "challenge": {"rows": card["challenge"]["rows"], "correct": card["challenge"]["correct"]},
    }
    for name in ("validation", "test", "holdout"):
        if name in card:
            result[name] = labelled(card[name])
    return result


def write(card: dict, stem: str, reports_dir: Path = config.REPORTS_DIR) -> Path:
    """Save the full scorecard as JSON under ``reports/`` and return the path."""
    from phishguard.reporting import to_jsonable

    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"{stem}.json"
    path.write_text(json.dumps(to_jsonable(card), indent=2), encoding="utf-8", newline="\n")
    return path
