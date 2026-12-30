"""Evaluation protocol of ``docs/EVALUATION.md``: threshold, metrics, slices, baselines, plots."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from phishguard import config

# --------------------------------------------------------------------------------------------------
# Threshold and metrics
# --------------------------------------------------------------------------------------------------


def threshold_at_fpr(y_true, scores, max_fpr: float = config.TARGET_FPR) -> float:
    """Lowest score ``t`` such that at most ``max_fpr`` of the legitimate URLs score ``t`` or more.

    The result is one of the observed scores, so "phishing when score >= t" is exact. When no value
    qualifies (for example every URL has the same score) the result is infinity: predict nothing.
    """
    y_true = np.asarray(y_true)
    scores = np.asarray(scores, dtype=float)
    legitimate = np.sort(scores[y_true == 0])
    allowed = int(np.floor(max_fpr * len(legitimate) + 1e-9))
    candidates = np.unique(scores)
    false_positives = len(legitimate) - np.searchsorted(legitimate, candidates, side="left")
    qualifying = candidates[false_positives <= allowed]
    return float(qualifying[0]) if len(qualifying) else float("inf")


def threshold_with_guard(y_true, scores, max_fpr: float, guard, guard_max_rate: float) -> float:
    """:func:`threshold_at_fpr` with a second limit for one group of legitimate URLs.

    Among the legitimate URLs selected by the boolean array ``guard``, at most ``guard_max_rate``
    may score ``t`` or more. v1.1 uses it for legitimate URLs on unranked domains: a signal that
    removes false alarms on well-known sites lowers the overall rate, and without the guard the
    threshold would drop until the 1% is spent again, on the sites the signal cannot help.
    The result is never below the plain threshold; infinity when no value satisfies both limits.
    """
    y_true = np.asarray(y_true)
    scores = np.asarray(scores, dtype=float)
    plain = threshold_at_fpr(y_true, scores, max_fpr)
    guarded = np.sort(scores[np.asarray(guard, dtype=bool) & (y_true == 0)])
    if not np.isfinite(plain) or len(guarded) == 0:
        return plain
    candidates = np.unique(scores[scores >= plain])
    flagged = len(guarded) - np.searchsorted(guarded, candidates, side="left")
    qualifying = candidates[flagged <= guard_max_rate * len(guarded) + 1e-9]
    return float(qualifying[0]) if len(qualifying) else float("inf")


def _ratio(numerator: int, denominator: int) -> float:
    return float(numerator / denominator) if denominator else 0.0


def operating_metrics(y_true, scores, threshold: float) -> dict:
    """Confusion matrix, precision, recall, F1 and FPR when "phishing" means ``score >= threshold``."""
    y_true = np.asarray(y_true)
    predicted = np.asarray(scores, dtype=float) >= threshold
    phishing = y_true == 1
    tp = int((predicted & phishing).sum())
    fp = int((predicted & ~phishing).sum())
    fn = int((~predicted & phishing).sum())
    tn = int((~predicted & ~phishing).sum())
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    return {
        "threshold": float(threshold),
        "precision": precision,
        "recall": recall,
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "fpr": _ratio(fp, fp + tn),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


def ranking_metrics(y_true, scores) -> dict:
    """Threshold-free metrics: PR-AUC (average precision, the primary metric) and ROC-AUC."""
    y_true = np.asarray(y_true)
    if y_true.min() == y_true.max():
        return {"pr_auc": None, "roc_auc": None}
    return {
        "pr_auc": float(average_precision_score(y_true, scores)),
        "roc_auc": float(roc_auc_score(y_true, scores)),
    }


def _slice(y_true: np.ndarray, predicted: np.ndarray, mask: np.ndarray) -> dict:
    phishing, legitimate = mask & (y_true == 1), mask & (y_true == 0)
    n_phishing, n_legitimate = int(phishing.sum()), int(legitimate.sum())
    return {
        "rows": int(mask.sum()),
        "phishing": n_phishing,
        "legitimate": n_legitimate,
        "recall": float(predicted[phishing].mean()) if n_phishing else None,
        "fpr": float(predicted[legitimate].mean()) if n_legitimate else None,
    }


def slice_metrics(frame: pd.DataFrame, scores, threshold: float) -> dict:
    """Recall and FPR at ``threshold`` on the slices fixed in the protocol.

    ``frame`` is a feature table with ``label``, ``source`` and ``domain`` columns.
    """
    y_true = frame["label"].to_numpy()
    predicted = np.asarray(scores, dtype=float) >= threshold
    source = frame["source"].to_numpy()
    deep = ((frame["path_length"] > 0) | (frame["query_length"] > 0)).to_numpy()
    legitimate, phishing = y_true == 0, y_true == 1
    on_platform = (frame["is_hosting_platform"] > 0).to_numpy()

    masks = {
        "bare": ~deep,
        "deep": deep,
        "legitimate_bare": legitimate & ~deep,
        "legitimate_deep": legitimate & deep,
        "legitimate_with_query": legitimate & (frame["query_length"] > 0).to_numpy(),
        "legitimate_with_subdomain": legitimate & (frame["n_subdomains"] > 0).to_numpy(),
        "phishing_on_hosting_platform": phishing & on_platform,
        "phishing_elsewhere": phishing & ~on_platform,
    }
    for name in sorted(set(source.tolist())):
        of_source = source == name
        masks[f"source:{name}"] = of_source
        masks[f"legitimate_bare:{name}"] = of_source & legitimate & ~deep
        masks[f"legitimate_deep:{name}"] = of_source & legitimate & deep
        masks[f"phishing:{name}"] = of_source & phishing
    slices = {name: _slice(y_true, predicted, mask) for name, mask in masks.items()}

    phishing_domains = frame.loc[phishing, "domain"]
    largest = phishing_domains.value_counts().index[0] if len(phishing_domains) else ""
    without_largest = _slice(y_true, predicted, phishing & (frame["domain"] != largest).to_numpy())
    without_largest["excluded_domain"] = str(largest)
    slices["phishing_without_largest_domain"] = without_largest
    return {name: value for name, value in slices.items() if value["rows"] or ":" not in name}


def evaluate_scores(
    frame: pd.DataFrame, scores, threshold: float | None = None, max_fpr: float = config.TARGET_FPR
) -> dict:
    """Full protocol for one model on one split. The threshold is chosen here unless one is given."""
    y_true = frame["label"].to_numpy()
    scores = np.asarray(scores, dtype=float)
    if threshold is None:
        threshold = threshold_at_fpr(y_true, scores, max_fpr)
    return {
        "rows": int(len(frame)),
        "phishing_share": float((y_true == 1).mean()),
        "ranking": ranking_metrics(y_true, scores),
        "operating": operating_metrics(y_true, scores, threshold),
        "slices": slice_metrics(frame, scores, threshold),
    }


# --------------------------------------------------------------------------------------------------
# Baselines and shortcut ablations (validation only; the test split is never loaded here)
# --------------------------------------------------------------------------------------------------

BASELINES: tuple[tuple[str, str, str], ...] = (
    ("B0", "Dummy (majority class)", "dummy"),
    ("B1", "Rule score (15 trick flags, no learning)", "rules"),
    ("B2", "Logistic regression, hand-crafted features", "lr_handcrafted"),
    ("B3", "Logistic regression, char n-grams", "lr_ngrams"),
    ("B4", "Gradient boosting, hand-crafted features", "hgb_handcrafted"),
)
CURVE_LABELS: dict[str, str] = {
    "B1": "B1 rule score",
    "B2": "B2 logistic regression, hand-crafted",
    "B3": "B3 logistic regression, n-grams",
    "B4": "B4 gradient boosting, hand-crafted",
    "final": "Final model",
}


def _fit(kind: str, train: pd.DataFrame, **params):
    """Fit one pipeline on ``train``; returns the pipeline and the fit time in seconds."""
    from phishguard import model

    started = time.perf_counter()
    pipeline = model.build_pipeline(kind, **params).fit(train, train["label"])
    return pipeline, time.perf_counter() - started


def _host_text(frame: pd.DataFrame) -> pd.Series:
    """The host part of the normalised URL (everything before the first ``/`` or ``?``)."""
    return frame["url_norm"].str.split(r"[/?]", n=1, regex=True).str[0]


def run_baselines(
    reports_dir: Path = config.REPORTS_DIR,
    figures_dir: Path = config.FIGURES_DIR,
    log: Callable[[str], None] = print,
) -> dict:
    """Fit B0-B4 on train, score them on validation with the fixed protocol, run the ablations.

    Writes ``reports/baselines.json``, ``reports/baselines.md`` and the ROC/PR figures.
    """
    from phishguard import data, model, plots, reporting

    train = data.load_feature_frame("train")
    validation = data.load_feature_frame("validation")
    for frame in (train, validation):
        frame["host_text"] = _host_text(frame)
    y_validation = validation["label"].to_numpy()

    results: dict = {}
    curves: dict = {}
    for key, title, kind in BASELINES:
        pipeline, seconds = _fit(kind, train)
        scores = model.phishing_scores(pipeline, validation)
        results[key] = {"title": title, "kind": kind, "fit_seconds": round(seconds, 1), **evaluate_scores(validation, scores)}
        operating, ranking = results[key]["operating"], results[key]["ranking"]
        log(
            f"[baselines] {key} {title}: PR-AUC {ranking['pr_auc']:.4f}, ROC-AUC {ranking['roc_auc']:.4f}, "
            f"recall {operating['recall']:.4f} at FPR {operating['fpr']:.4f} ({seconds:.1f} s)"
        )
        if key != "B0":
            curves[key] = {
                "label": f"{CURVE_LABELS[key]} (recall {operating['recall']:.2f})",
                "y_true": y_validation,
                "scores": scores,
                "threshold": operating["threshold"],
            }

    # Shortcut ablations, all with the n-gram model (B3) and its default settings.
    primary_train = train[train["source"] == "phiusiil"]
    primary_validation = validation[validation["source"] == "phiusiil"]
    ablations: dict = {}

    def run(name: str, description: str, fit_on: pd.DataFrame, score_on: pd.DataFrame, text_column: str):
        pipeline, seconds = _fit("lr_ngrams", fit_on, text_column=text_column)
        scores = model.phishing_scores(pipeline, score_on)
        ablations[name] = {"description": description, "fit_seconds": round(seconds, 1), **evaluate_scores(score_on, scores)}
        ranking, operating = ablations[name]["ranking"], ablations[name]["operating"]
        log(f"[baselines] ablation {name}: PR-AUC {ranking['pr_auc']:.4f}, ROC-AUC {ranking['roc_auc']:.4f}, recall {operating['recall']:.4f}")
        return pipeline

    run("primary_raw", "PhiUSIIL only, raw text (scheme and www. kept)", primary_train, primary_validation, "url")
    primary_model = run("primary_canonical", "PhiUSIIL only, normalised text", primary_train, primary_validation, "url_norm")
    run("all_raw", "All sources, raw text (scheme and www. kept)", train, validation, "url")
    run("all_host_only", "All sources, host part only", train, validation, "host_text")

    # No supplement: the PhiUSIIL-only model and its own threshold, applied to every validation URL.
    primary_threshold = ablations["primary_canonical"]["operating"]["threshold"]
    scores_all = model.phishing_scores(primary_model, validation)
    ablations["no_supplement"] = {
        "description": "Trained on PhiUSIIL only (normalised text), threshold chosen on PhiUSIIL validation rows, scored on all validation rows",
        "operating": operating_metrics(y_validation, scores_all, primary_threshold),
        "slices": slice_metrics(validation, scores_all, primary_threshold),
    }
    deep_fpr = ablations["no_supplement"]["slices"]["legitimate_deep"]["fpr"]
    log(f"[baselines] ablation no_supplement: FPR on legitimate deep URLs {deep_fpr:.4f} (B3 with supplement: {results['B3']['slices']['legitimate_deep']['fpr']:.4f})")

    report = {
        "split": "validation",
        "rows": int(len(validation)),
        "train_rows": int(len(train)),
        "max_fpr": config.TARGET_FPR,
        "seed": config.SEED,
        "baselines": results,
        "ablations": ablations,
    }
    plots.plot_roc(curves, figures_dir / "baselines_roc.png", "Baselines on validation: ROC", config.TARGET_FPR)
    plots.plot_pr(curves, figures_dir / "baselines_pr.png", "Baselines on validation: precision and recall")
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "baselines.json").write_text(
        json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n"
    )
    (reports_dir / "baselines.md").write_text(reporting.render_baselines_markdown(report), encoding="utf-8", newline="\n")
    log(f"[baselines] report written to {reports_dir / 'baselines.md'}")
    return report


# --------------------------------------------------------------------------------------------------
# Error analysis, challenge set and the evaluation of the saved model
# --------------------------------------------------------------------------------------------------


_CARRIED_SCHEME = re.compile(r"(?i)http(s?)(?=://)")


def defang(url: str) -> str:
    """Write a URL so that it cannot be clicked or auto-linked (``hxxp://evil[.]com``).

    An address carried inside the URL (``?next=https://...``) is rewritten the same way.
    """
    text = url.replace(".", "[.]")
    if text[:4].lower() == "http":
        text = "hxxp" + text[4:]
    return _CARRIED_SCHEME.sub(lambda match: "hxxp" + match.group(1).lower(), text)


def _patterns(frame: pd.DataFrame, kind: str) -> pd.Series:
    """Assign every row to one error pattern (the first rule that matches, in this order)."""
    deep = (frame["path_length"] > 0) | (frame["query_length"] > 0)
    subdomain = frame["n_subdomains"] > 0
    platform = frame["is_hosting_platform"] > 0
    if kind == "false_positives":
        words = (frame["n_suspicious_words_host"] > 0) | (frame["n_suspicious_words_path"] > 0)
        rules = [
            ("legitimate page with sign-in or account words", words),
            ("legitimate site on a hosting platform", platform),
            ("legitimate URL with a query string", frame["query_length"] > 0),
            ("legitimate deep page on a subdomain", deep & subdomain),
            ("legitimate deep page", deep),
            ("legitimate home page on a subdomain", subdomain),
        ]
        default = "legitimate bare domain whose name or ending the model distrusts"
    else:
        rules = [
            ("phishing on a link shortener", frame["is_shortener"] > 0),
            ("phishing on a hosting platform", platform),
            ("deep URL on an ordinary-looking domain", deep),
            ("bare host with a subdomain", subdomain),
        ]
        default = "bare ordinary-looking domain (nothing after the host, no subdomain)"
    pattern = pd.Series(default, index=frame.index, dtype=object)
    assigned = pd.Series(False, index=frame.index)
    for name, mask in rules:
        pattern[mask & ~assigned] = name
        assigned |= mask
    return pattern


def _error_group(errors: pd.DataFrame, kind: str, worst: int, everything: bool = False) -> dict:
    errors = errors.assign(pattern=_patterns(errors, kind))
    patterns = []
    for name, count in errors["pattern"].value_counts().items():
        example = errors.loc[errors["pattern"] == name].iloc[0]
        patterns.append(
            {"pattern": name, "count": int(count), "share": float(count / len(errors)), "example": defang(example["url"])}
        )
    rows = [
        {"url": defang(row.url), "probability": float(row.probability), "source": row.source, "pattern": row.pattern}
        for row in (errors if everything else errors.head(worst)).itertuples()
    ]
    group = {"count": int(len(errors)), "worst": rows[:worst], "patterns": patterns}
    if everything:
        group["all"] = rows
    return group


def error_analysis(frame: pd.DataFrame, probabilities, threshold: float, worst: int = 25, everything: bool = False) -> dict:
    """The worst false positives and false negatives, and every error grouped into a pattern.

    "Worst" means most confidently wrong: legitimate URLs with the highest probability, phishing
    URLs with the lowest. URLs are defanged so that a report never contains a working link. With
    ``everything`` each group also carries all of its errors (``all``), most confidently wrong first.
    """
    scored = frame.assign(probability=np.asarray(probabilities, dtype=float))
    flagged = scored["probability"] >= threshold
    false_positives = scored[(scored["label"] == 0) & flagged].sort_values("probability", ascending=False, kind="stable")
    false_negatives = scored[(scored["label"] == 1) & ~flagged].sort_values("probability", ascending=True, kind="stable")
    return {
        "threshold": float(threshold),
        "false_positives": _error_group(false_positives, "false_positives", worst, everything),
        "false_negatives": _error_group(false_negatives, "false_negatives", worst, everything),
    }


def run_challenge(path: Path | None = None, model_dir: Path | None = None) -> dict:
    """Score the hand-made challenge set (``tests/fixtures/challenge_urls.csv``) with the saved model."""
    from phishguard.predict import predict_many

    rows = pd.read_csv(path or config.CHALLENGE_PATH, dtype=str, keep_default_na=False, encoding="utf-8")
    results = predict_many(rows["url"].tolist(), model_dir=model_dir)
    items = []
    for row, result in zip(rows.itertuples(), results, strict=True):
        items.append(
            {
                "url": defang(row.url),
                "expected": row.label,
                "predicted": result.label,
                "probability": result.probability,
                "risk_level": result.risk_level,
                "category": row.category,
                "note": row.note,
                "correct": result.label == row.label,
            }
        )

    def tally(key: str) -> dict:
        table: dict[str, dict] = {}
        for item in items:
            entry = table.setdefault(item[key], {"rows": 0, "correct": 0})
            entry["rows"] += 1
            entry["correct"] += int(item["correct"])
        return table

    correct = sum(item["correct"] for item in items)
    return {
        "rows": len(items),
        "correct": correct,
        "accuracy": correct / max(len(items), 1),
        "by_label": tally("expected"),
        "by_category": tally("category"),
        "misses": [item for item in items if not item["correct"]],
        "items": items,
    }


def evaluate_model(
    split: str = "test",
    *,
    frame: pd.DataFrame | None = None,
    model_dir: Path | None = None,
    reports_dir: Path = config.REPORTS_DIR,
    figures_dir: Path = config.FIGURES_DIR,
    challenge_path: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Evaluate the saved model on one split with the thresholds stored in the model.

    ``split="test"`` is the single final evaluation (report ``final_evaluation``); ``"validation"``
    produces the analysis used during development (report ``validation_analysis``). Nothing is
    tuned here: threshold and calibration come from the saved model.
    """
    from phishguard import data, explain, model, plots, reporting

    trained, metadata = model.load_model(model_dir)
    real_run = frame is None
    if frame is None:
        frame = data.load_feature_frame(split)
    labels = frame["label"].to_numpy()
    probabilities = trained.probabilities(frame)
    report = {
        "split": split,
        "model_version": trained.version,
        "model_sha256": metadata["model_sha256"],
        "threshold": trained.threshold,
        "threshold_low": trained.threshold_low,
        "calibration": trained.calibration,
        "max_fpr": config.TARGET_FPR,
        **evaluate_scores(frame, probabilities, threshold=trained.threshold),
    }
    medium = operating_metrics(labels, probabilities, trained.threshold_low)
    levels = trained.risk_levels(probabilities, frame)
    report["medium_band"] = {
        "fpr": medium["fpr"],
        "recall": medium["recall"],
        "levels": {
            name: {level: float((levels[labels == value] == level).mean()) for level in ("Low", "Medium", "High")}
            for name, value in (("legitimate", 0), ("phishing", 1))
        },
    }
    report["errors"] = error_analysis(frame, probabilities, trained.threshold)
    report["challenge"] = run_challenge(challenge_path, model_dir)
    report["importance"] = explain.block_importance(trained, frame)
    report["top_tlds"] = explain.top_coefficients(trained, "tld")
    report["top_ngrams"] = explain.top_coefficients(trained, "ngrams", count=20)
    operating, ranking = report["operating"], report["ranking"]
    log(
        f"[evaluate] {split}: PR-AUC {ranking['pr_auc']:.4f}, ROC-AUC {ranking['roc_auc']:.4f}, precision {operating['precision']:.4f}, "
        f"recall {operating['recall']:.4f}, F1 {operating['f1']:.4f}, FPR {operating['fpr']:.4f} at threshold {trained.threshold:.4f}"
    )
    log(f"[evaluate] challenge set: {report['challenge']['correct']}/{report['challenge']['rows']} correct")

    curve = {"final": {"label": f"Final model (recall {operating['recall']:.2f})", "y_true": labels, "scores": probabilities, "threshold": trained.threshold}}
    plots.plot_roc(curve, figures_dir / f"{split}_roc.png", f"Final model on {split}: ROC", config.TARGET_FPR)
    plots.plot_pr(curve, figures_dir / f"{split}_pr.png", f"Final model on {split}: precision and recall")
    plots.plot_confusion(operating, figures_dir / f"{split}_confusion_matrix.png", f"Final model on {split}: confusion matrix")
    uncalibrated = trained.pipeline.predict_proba(frame)[:, 1]
    plots.plot_reliability(
        {"Before calibration": (labels, uncalibrated), f"After {trained.calibration} calibration": (labels, probabilities)},
        figures_dir / f"{split}_reliability.png",
        f"Reliability on {split}",
    )
    plots.plot_importance(report["importance"], figures_dir / f"{split}_feature_importance.png", f"What drives the score ({split})")

    name = "final_evaluation" if split == "test" else f"{split}_analysis"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / f"{name}.json").write_text(json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n")
    (reports_dir / f"{name}.md").write_text(reporting.render_evaluation_markdown(report), encoding="utf-8", newline="\n")
    log(f"[evaluate] report written to {reports_dir / (name + '.md')}")

    if real_run and split == "test":
        directory = Path(model_dir) if model_dir else model.default_model_dir()
        metadata["test"] = {
            "ranking": ranking,
            "operating": operating,
            "medium_band": {"fpr": medium["fpr"], "recall": medium["recall"]},
            "challenge": {"rows": report["challenge"]["rows"], "correct": report["challenge"]["correct"]},
        }
        (directory / config.METADATA_FILENAME).write_text(json.dumps(metadata, indent=2), encoding="utf-8", newline="\n")
    return report
