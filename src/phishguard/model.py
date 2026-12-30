"""Model pipelines: build, train, calibrate, save and (hash-verified) load.

Every pipeline takes the feature table produced by ``features.build_feature_frame`` (text columns
``url_norm`` and ``tld`` plus the numeric features) and picks the columns it needs itself, so the
same table feeds every model, in training and in prediction.
"""

from __future__ import annotations

import hmac
import json
import math
import os
import platform
import time
from dataclasses import dataclass, field, replace
from typing import Any
from datetime import date
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from scipy import sparse
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, log_loss
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, OrdinalEncoder, StandardScaler

from phishguard import config
from phishguard.features import FEATURE_NAMES
from phishguard.integrity import sha256_file

NUMERIC_FEATURES: list[str] = list(FEATURE_NAMES)

# The "trick" flags counted by the rule baseline (B1). Counts are used as fired / not fired.
RULE_FEATURES: tuple[str, ...] = (
    "host_is_ip",
    "has_userinfo",
    "n_at",
    "double_slash_in_path",
    "http_token",
    "brand_in_subdomain",
    "brand_in_domain",
    "brand_in_path",
    "is_shortener",
    "has_punycode",
    "has_non_ascii",
    "has_port",
    "email_in_url",
    "n_suspicious_words_host",
    "n_suspicious_words_path",
)

PIPELINE_KINDS: tuple[str, ...] = ("dummy", "rules", "lr_handcrafted", "lr_ngrams", "hgb_handcrafted", "final")

# In the final model the numeric block is scaled so that its expected squared row norm is 1, like
# the n-gram block. Measured (reports/experiments.md): same validation scores (PR-AUC 0.9445 against
# 0.9443 unscaled) with about a third of the optimiser iterations (186 against 512).
NUMERIC_BLOCK_WEIGHT: float = 1.0 / math.sqrt(len(NUMERIC_FEATURES))


class RuleScoreClassifier(ClassifierMixin, BaseEstimator):
    """Baseline without learning: the score is the number of trick flags that fire."""

    def fit(self, X, y=None):  # noqa: N803 (scikit-learn naming)
        """Nothing is learned; only the number of rules is remembered."""
        self.classes_ = np.array([0, 1])
        self.n_rules_ = int(X.shape[1])
        return self

    def decision_function(self, X) -> np.ndarray:  # noqa: N803
        """Number of non-zero flags in each row."""
        values = X.toarray() if sparse.issparse(X) else np.asarray(X)
        return (values != 0).sum(axis=1).astype(float)

    def predict_proba(self, X) -> np.ndarray:  # noqa: N803
        """Share of rules that fire, as a pseudo-probability of phishing."""
        share = self.decision_function(X) / max(self.n_rules_, 1)
        return np.column_stack([1.0 - share, share])

    def predict(self, X) -> np.ndarray:  # noqa: N803
        """Phishing as soon as one rule fires."""
        return (self.decision_function(X) >= 1).astype(int)


def scale_block(values, weight: float):
    """Multiply a block of features by a constant (module-level so that the pipeline can be pickled)."""
    return values * weight


def _numeric_block(weight: float = 1.0) -> Pipeline:
    """log(1 + x), standardisation, then an optional constant weight for the whole block.

    Every numeric feature is non-negative and many are heavy-tailed, hence the logarithm. The weight
    matters only when the block is joined with the n-grams: 45 standardised columns have 45 times
    the squared row norm of an L2-normalised TF-IDF row, which makes the optimisation badly
    conditioned (see ``NUMERIC_BLOCK_WEIGHT``).
    """
    steps = [
        ("log", FunctionTransformer(np.log1p, feature_names_out="one-to-one")),
        ("scale", StandardScaler()),
    ]
    if weight != 1.0:
        steps.append(
            ("weight", FunctionTransformer(scale_block, kw_args={"weight": weight}, feature_names_out="one-to-one"))
        )
    return Pipeline(steps)


def _tld_one_hot(min_frequency: int) -> OneHotEncoder:
    return OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=min_frequency, dtype=np.float32)


def _ngrams(min_df: int) -> TfidfVectorizer:
    return TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=config.NGRAM_RANGE,
        min_df=min_df,
        lowercase=True,
        sublinear_tf=True,
        dtype=np.float32,
    )


def _logistic(C: float) -> LogisticRegression:  # noqa: N803
    return LogisticRegression(C=C, solver="lbfgs", max_iter=2000, random_state=config.SEED)


def build_pipeline(
    kind: str,
    *,
    C: float = 1.0,  # noqa: N803
    min_df: int = config.NGRAM_MIN_DF,
    tld_min_frequency: int = config.TLD_MIN_FREQUENCY,
    text_column: str = "url_norm",
    numeric_features: list[str] | None = None,
) -> Pipeline:
    """Build an unfitted pipeline.

    ``kind`` is one of ``PIPELINE_KINDS``: the baselines B0-B4 of ``docs/EVALUATION.md`` or
    ``final`` (hand-crafted features + top-level domain + char n-grams into logistic regression).
    ``text_column`` lets the shortcut ablations feed the n-grams from another column;
    ``numeric_features`` restricts the ``final`` pipeline to some of the hand-crafted features
    (used to compare designs; the product uses them all).
    """
    if kind == "dummy":
        columns = ColumnTransformer([("any", "passthrough", ["url_length"])])
        estimator = DummyClassifier(strategy="most_frequent")
    elif kind == "rules":
        columns = ColumnTransformer([("flags", "passthrough", list(RULE_FEATURES))])
        estimator = RuleScoreClassifier()
    elif kind == "lr_handcrafted":
        columns = ColumnTransformer(
            [("num", _numeric_block(), NUMERIC_FEATURES), ("tld", _tld_one_hot(tld_min_frequency), ["tld"])]
        )
        estimator = _logistic(C)
    elif kind == "lr_ngrams":
        columns = ColumnTransformer([("ngrams", _ngrams(min_df), text_column)])
        estimator = _logistic(C)
    elif kind == "hgb_handcrafted":
        ordinal = OrdinalEncoder(
            handle_unknown="use_encoded_value",
            unknown_value=np.nan,
            min_frequency=tld_min_frequency,
            max_categories=254,
        )
        columns = ColumnTransformer(
            [("num", "passthrough", NUMERIC_FEATURES), ("tld", ordinal, ["tld"])], sparse_threshold=0.0
        )
        estimator = HistGradientBoostingClassifier(
            categorical_features=[len(NUMERIC_FEATURES)], random_state=config.SEED
        )
    elif kind == "final":
        chosen = list(numeric_features) if numeric_features is not None else NUMERIC_FEATURES
        columns = ColumnTransformer(
            [
                ("num", _numeric_block(1.0 / math.sqrt(len(chosen))), chosen),
                ("tld", _tld_one_hot(tld_min_frequency), ["tld"]),
                ("ngrams", _ngrams(min_df), text_column),
            ]
        )
        estimator = _logistic(C)
    else:
        raise ValueError(f"unknown pipeline kind {kind!r}; expected one of {PIPELINE_KINDS}")
    return Pipeline([("columns", columns), ("model", estimator)])


def phishing_scores(pipeline: Pipeline, frame: pd.DataFrame) -> np.ndarray:
    """Score of the phishing class (column 1 of ``predict_proba``) for every row of a feature table."""
    return pipeline.predict_proba(frame)[:, 1]


# --------------------------------------------------------------------------------------------------
# Final model: tuning, calibration, thresholds
# --------------------------------------------------------------------------------------------------


class ModelNotFoundError(FileNotFoundError):
    """The model file or its metadata is missing (run ``phishguard train``)."""


class ModelIntegrityError(RuntimeError):
    """The model file does not match the SHA-256 recorded in ``metadata.json`` and was not loaded."""


@dataclass(frozen=True)
class Judged:
    """A feature table as it was judged: see :meth:`TrainedModel.judge`."""

    frame: pd.DataFrame  # the rows that were scored; a row judged by its name holds the bare host
    probabilities: np.ndarray
    by_name: np.ndarray  # True where the bare host stands for the address
    as_written: np.ndarray  # the probabilities of the addresses as they were written
    by_age: np.ndarray | None = None  # True where the July crawl fetched the name and the ending was not held against it (v1.7)


def is_lure_name(frame: pd.DataFrame) -> np.ndarray:
    """True for every row whose host alone is a lure (v1.6, decision D-127): a look-alike spelling of a well-known
    name, or a sign-in or security word in a name on a hosting platform, which costs its owner nothing."""
    return ((frame["brand_typo"] > 0) | ((frame["is_hosting_platform"] > 0) & (frame["n_suspicious_words_host"] > 0))).to_numpy()


@dataclass
class TrainedModel:
    """The fitted pipeline, its probability calibrator and the two decision thresholds."""

    pipeline: Pipeline | None  # feature table -> logistic regression (uncalibrated)
    calibrator: CalibratedClassifierCV | None  # wraps the frozen pipeline; gives calibrated probabilities
    threshold: float  # probability at or above which a URL is called phishing (High risk)
    threshold_low: float  # probability at or above which the risk is at least Medium
    calibration: str  # "sigmoid" or "isotonic"
    version: str
    details: dict = field(default_factory=dict)  # calibration comparison etc., for the reports
    # The list of widely used domains the features were computed with (reputation.PopularDomains).
    # It is not stored in the model file: metadata.json records its SHA-256 and load_model attaches
    # the verified list again. None for a model that was trained without one.
    popular: Any = field(default=None, repr=False, compare=False)
    # v1.7: the names that the crawl of July 2026 fetched (known_names.KnownNames), attached like ``popular``.
    # None: the rule of D-146 is off.
    known: Any = field(default=None, repr=False, compare=False)
    # v1.8, candidate 1: names that the phishing lists of the build name; such a name is never spared. None: no such list.
    listed: Any = field(default=None, repr=False, compare=False)

    def probabilities(self, frame: pd.DataFrame) -> np.ndarray:
        """Calibrated probability of phishing for every row of a feature table (see :meth:`judge`)."""
        return self.judge(frame).probabilities

    def judge(self, frame: pd.DataFrame) -> Judged:
        """Calibrated probabilities, and what they were computed from.

        Whoever makes a phishing page chooses freely what follows the host, so an ordinary-looking page or a port
        does not vouch for a name that is itself a lure (:func:`is_lure_name`): such an address gets the probability
        of its bare host when that is higher. The bare hosts are read from the column ``url``; a table without it is
        scored as it is. ``frame`` is not changed.

        v1.7 (D-146): a name that the crawl of July 2026 fetched (``known``) is judged without its ending held
        against it: under a distrusted ending, on the registered domain or its ``www.``, no lure, no brand, no
        hosting platform, it gets the probability of the same address with ``.com`` in place of its ending when
        that is lower. Only the text and the category of the ending change; every number stays.
        """
        from phishguard import known_names
        from phishguard.features import build_feature_frame, parse_url

        as_written = self.calibrator.predict_proba(frame)[:, 1]
        by_name = np.zeros(len(frame), dtype=bool)
        by_age = np.zeros(len(frame), dtype=bool)
        if "url" not in frame.columns:
            return Judged(frame, as_written, by_name, as_written, by_age)
        values, judged = as_written.copy(), frame
        rows, hosts = [], []
        for row in np.flatnonzero(is_lure_name(frame)):
            parsed = parse_url(frame["url"].iloc[row])
            if parsed.path.strip("/") or parsed.query or parsed.fragment or parsed.port:
                rows.append(row)
                hosts.append(f"{parsed.scheme or 'https'}://{parsed.host}/")
        if rows:
            alone = build_feature_frame(hosts, self.popular)
            alone.insert(0, "url", hosts)
            alone_values = self.calibrator.predict_proba(alone)[:, 1]
            worse = alone_values > as_written[rows]
            chosen = np.asarray(rows)[worse]
            values[chosen], by_name[chosen] = alone_values[worse], True
            judged = frame.copy()
            for name in alone.columns:
                if name in judged.columns:
                    column = judged[name].to_numpy(copy=True)
                    column[chosen] = alone[name].to_numpy()[worse]
                    judged[name] = pd.Series(column, index=judged.index, dtype=frame[name].dtype)
        if self.known is not None:
            clean = ((frame["brand_in_domain"] == 0) & (frame["brand_in_subdomain"] == 0) & (frame["is_hosting_platform"] == 0)).to_numpy() & ~is_lure_name(frame) & ~by_name
            clean &= frame["tld"].isin(config.DISTRUSTED_ENDINGS).to_numpy()  # v1.8: no other row can be spared, so no other row is looked up
            rows, urls = [], []
            for row in np.flatnonzero(clean):
                swapped = known_names.as_com(frame["url"].iloc[row], self.known, self.listed)
                if swapped:
                    rows.append(row)
                    urls.append(swapped)
            if rows:
                read = build_feature_frame(urls, self.popular)
                trial = frame.iloc[rows].copy()
                for name in known_names.ENDING_COLUMNS:
                    trial[name] = read[name].to_numpy()
                lower = self.calibrator.predict_proba(trial)[:, 1]
                better = lower < values[rows]
                chosen = np.asarray(rows)[better]
                values[chosen], by_age[chosen] = lower[better], True
        return Judged(judged, values, by_name, as_written, by_age)

    def label(self, probability: float) -> str:
        """``phishing`` when the probability reaches the threshold, otherwise ``legitimate``."""
        return "phishing" if probability >= self.threshold else "legitimate"

    def risk_level(self, probability: float, *, lookalike: bool = False) -> str:
        """Low below ``threshold_low``, Medium up to ``threshold``, High from ``threshold`` on.

        ``lookalike`` (v1.5, decision D-119): the host is a look-alike spelling of a well-known name, the
        fact of the feature ``brand_typo``. Such an address is at least Medium. The probability and the
        verdict stay what the model says."""
        if probability >= self.threshold:
            return "High"
        return "Medium" if lookalike or probability >= self.threshold_low else "Low"

    def risk_levels(self, probabilities, frame: pd.DataFrame) -> np.ndarray:
        """:meth:`risk_level` for every row of a feature table."""
        found = frame["brand_typo"].to_numpy() > 0
        return np.array([self.risk_level(value, lookalike=bool(flag)) for value, flag in zip(probabilities, found, strict=True)], dtype=object)


def tune(
    train: pd.DataFrame, grid: list[dict], *, n_splits: int = config.CV_FOLDS, **fixed
) -> tuple[dict, list[dict]]:
    """Score every grid point with domain-grouped cross-validation on the training split (PR-AUC).

    The column transformer (scaler, top-level-domain encoder, n-gram vocabulary) is fitted on the
    training part of each fold only. It is shared between grid points that differ only in ``C``.
    Returns the best parameters and one row per grid point.
    """
    from phishguard.evaluate import operating_metrics, threshold_at_fpr

    labels = train["label"].to_numpy()
    folds = list(GroupKFold(n_splits=n_splits).split(train, labels, train["domain"]))
    rows = [{"params": params, "fold_pr_auc": [], "fold_recall": [], "seconds": 0.0} for params in grid]
    for fit_index, held_index in folds:
        fit_frame, held_frame = train.iloc[fit_index], train.iloc[held_index]
        matrices: dict[tuple, tuple] = {}
        for row in rows:
            started = time.perf_counter()
            merged = {**fixed, **row["params"]}
            pipeline = build_pipeline("final", **merged)
            key = (merged.get("min_df", config.NGRAM_MIN_DF), merged.get("tld_min_frequency", config.TLD_MIN_FREQUENCY))
            if key not in matrices:
                columns = pipeline.named_steps["columns"]
                matrices[key] = (columns.fit_transform(fit_frame, labels[fit_index]), columns.transform(held_frame))
            fit_matrix, held_matrix = matrices[key]
            classifier = pipeline.named_steps["model"].fit(fit_matrix, labels[fit_index])
            scores = classifier.predict_proba(held_matrix)[:, 1]
            row["fold_pr_auc"].append(float(average_precision_score(labels[held_index], scores)))
            threshold = threshold_at_fpr(labels[held_index], scores, config.TARGET_FPR)
            row["fold_recall"].append(operating_metrics(labels[held_index], scores, threshold)["recall"])
            row["seconds"] = round(row["seconds"] + time.perf_counter() - started, 1)
    for row in rows:
        row["mean_pr_auc"] = float(np.mean(row["fold_pr_auc"]))
        row["mean_recall"] = float(np.mean(row["fold_recall"]))
    best = max(rows, key=lambda row: row["mean_pr_auc"])
    return dict(best["params"]), rows


def _calibrate(pipeline: Pipeline, frame: pd.DataFrame, method: str) -> CalibratedClassifierCV:
    """Fit one calibrator on ``frame`` for an already fitted pipeline (the pipeline is not refitted)."""
    return CalibratedClassifierCV(FrozenEstimator(pipeline), method=method).fit(frame, frame["label"])


def choose_calibration(
    pipeline: Pipeline, validation: pd.DataFrame, n_splits: int = 5
) -> tuple[str, dict[str, dict]]:
    """Pick sigmoid or isotonic calibration by cross-validation inside the validation split.

    Each method is fitted on the validation rows of all folds but one (folds are grouped by
    registered domain) and scored on the held-out fold. Sigmoid is strictly increasing and keeps the
    ranking intact, so it stays unless isotonic is clearly better: its log loss lower by at least
    ``calibration_v14.CALIBRATION_MARGIN`` and its PR-AUC not lower (v1.4). Until v1.3 any lower log
    loss won, and 70 other training rows were enough to change the method (decision D-096).
    The out-of-fold probabilities are returned for the reliability plot.
    """
    from phishguard.calibration_v14 import calibration_decision

    labels = validation["label"].to_numpy()
    folds = list(GroupKFold(n_splits=n_splits).split(validation, labels, validation["domain"]))
    table: dict[str, dict] = {}
    for method in ("sigmoid", "isotonic"):
        out_of_fold = np.zeros(len(validation))
        for fit_index, held_index in folds:
            calibrator = _calibrate(pipeline, validation.iloc[fit_index], method)
            out_of_fold[held_index] = calibrator.predict_proba(validation.iloc[held_index])[:, 1]
        table[method] = {
            "log_loss": float(log_loss(labels, np.clip(out_of_fold, 1e-7, 1 - 1e-7))),
            "brier": float(brier_score_loss(labels, out_of_fold)),
            "pr_auc": float(average_precision_score(labels, out_of_fold)),
            "out_of_fold": out_of_fold,
        }
    return calibration_decision(table)["decision"], table


def guarded_thresholds(
    labels,
    probabilities,
    guard: tuple[Any, float] | None,
    tail_labels,
    tail_probabilities,
    high_limit: float | None,
    medium_limit: float | None,
    *,
    tail_groups: dict[str, Any] | None = None,
) -> dict:
    """Both thresholds of a fitted model from its calibrated probabilities and the limits.

    ``labels`` and ``probabilities`` are those of the validation split: High starts at the lowest
    probability with at most ``config.TARGET_FPR`` of its legitimate URLs flagged (and the guard of
    v1.1 kept, when ``guard`` = ``(mask, max_rate)`` is given), Medium likewise for
    ``config.MEDIUM_FPR``. ``tail_labels`` and ``tail_probabilities`` are those of the long-tail
    validation data: each threshold is raised until at most ``high_limit`` (``medium_limit``) of its
    legitimate URLs reach it. A limit of None leaves that threshold to the validation split.
    ``tail_groups`` (v1.4) maps a name to a boolean array over the long-tail rows, the crawled pages of
    each month: the share of each that reaches a threshold is recorded. It limits nothing, because the
    months cannot be told apart (amendment 2 of docs/BRIEF_V1_4.md).

    Returns ``threshold``, ``threshold_low`` and the two records that the model's metadata keeps
    (``guard``, ``long_tail_guard``; None when not used). Nothing is fitted here, so the thresholds
    that another limit would give can be computed for a model that exists (v1.3, item 5).
    """
    from phishguard.evaluate import threshold_at_fpr, threshold_with_guard

    labels = np.asarray(labels)
    probabilities = np.asarray(probabilities, dtype=float)
    threshold = threshold_at_fpr(labels, probabilities, config.TARGET_FPR)
    threshold_low = threshold_at_fpr(labels, probabilities, config.MEDIUM_FPR)
    result: dict = {"guard": None, "long_tail_guard": None}
    if guard is not None:
        mask, max_rate = np.asarray(guard[0], dtype=bool), float(guard[1])
        plain, threshold = threshold, threshold_with_guard(labels, probabilities, config.TARGET_FPR, mask, max_rate)
        guarded = probabilities[mask & (labels == 0)]
        result["guard"] = {
            "rows": int(len(guarded)),
            "max_rate": max_rate,
            "rate": float((guarded >= threshold).mean()) if len(guarded) else 0.0,
            "plain_threshold": float(plain),
        }
    if tail_labels is not None and (high_limit is not None or medium_limit is not None):
        tail_labels = np.asarray(tail_labels)
        tail = np.asarray(tail_probabilities, dtype=float)
        tail_legitimate = tail[tail_labels == 0]
        record: dict = {"rows": int(len(tail_legitimate))}
        raised = {"high": threshold, "medium": threshold_low}
        for level, limit, without in (("high", high_limit, threshold), ("medium", medium_limit, threshold_low)):
            if limit is None:
                continue
            alone = threshold_at_fpr(tail_labels, tail, limit)
            raised[level] = max(without, alone)
            record[level] = {
                "max_rate": limit,
                "rate": float((tail_legitimate >= raised[level]).mean()),
                "threshold_alone": float(alone),
                "threshold_without": float(without),
                "binds": bool(alone > without),
            }
            if tail_groups:
                parts = {name: tail[np.asarray(mask, dtype=bool) & (tail_labels == 0)] for name, mask in tail_groups.items()}
                record[level]["months"] = {name: {"rows": int(len(part)), "rate": float((part >= raised[level]).mean())} for name, part in parts.items()}
        threshold, threshold_low = raised["high"], raised["medium"]
        result["long_tail_guard"] = record
    result["threshold"], result["threshold_low"] = float(threshold), float(threshold_low)
    return result


def fit_final(
    train: pd.DataFrame,
    validation: pd.DataFrame,
    *,
    C: float,  # noqa: N803
    min_df: int = config.NGRAM_MIN_DF,
    tld_min_frequency: int = config.TLD_MIN_FREQUENCY,
    calibration: str | None = None,
    popular: Any = None,
    guard: tuple[Any, float] | None = None,
    long_tail: pd.DataFrame | None = None,
    long_tail_limits: tuple[float | None, float | None] | None = None,
) -> TrainedModel:
    """Fit the final pipeline on train, calibrate it on validation and choose both thresholds there.

    ``threshold`` is the lowest calibrated probability with a validation false-positive rate of at
    most ``config.TARGET_FPR``; ``threshold_low`` the same for ``config.MEDIUM_FPR``. ``popular`` is
    the list of widely used domains that the feature tables were computed with; the model keeps it
    so that prediction uses the same list. ``guard`` is ``(mask, max_rate)``: among the legitimate
    validation rows selected by the boolean ``mask``, at most ``max_rate`` may reach ``threshold``
    (see :func:`phishguard.evaluate.threshold_with_guard`).

    ``long_tail`` is the feature table of the long-tail validation data (v1.2: the hold-out of v1.1;
    v1.3: that and the hold-out of v1.2 together; v1.4: the hold-out of v1.3 and the August table, with
    a column ``month`` for the record). When given, both thresholds are raised as far as
    its legitimate URLs demand: at most ``config.LONG_TAIL_FPR`` of them may reach ``threshold`` and
    at most ``config.LONG_TAIL_MEDIUM_FPR`` may reach ``threshold_low`` (``long_tail_limits`` gives
    other limits). The set takes no part in fitting or calibration.
    """

    pipeline = build_pipeline("final", C=C, min_df=min_df, tld_min_frequency=tld_min_frequency)
    pipeline.fit(train, train["label"])
    details: dict = {"params": {"C": C, "min_df": min_df, "tld_min_frequency": tld_min_frequency}}
    if calibration is None:
        calibration, table = choose_calibration(pipeline, validation)
        details["calibration_table"] = {
            name: {"log_loss": row["log_loss"], "brier": row["brier"], "pr_auc": row["pr_auc"]} for name, row in table.items()
        }
        details["out_of_fold_probabilities"] = table[calibration]["out_of_fold"]
    calibrator = _calibrate(pipeline, validation, calibration)
    # the thresholds are chosen on the probabilities that the product shows, the rule of `judge` included
    scored = TrainedModel(pipeline, calibrator, threshold=1.0, threshold_low=1.0, calibration=calibration, version=config.MODEL_VERSION, popular=popular)

    labels = validation["label"].to_numpy()
    probabilities = scored.probabilities(validation)
    tail_labels = tail_probabilities = None
    if long_tail is not None:
        tail_labels = long_tail["label"].to_numpy()
        if not (tail_labels == 0).any():
            raise ValueError("the long-tail validation set holds no legitimate URL, so it cannot limit a threshold")
        tail_probabilities = scored.probabilities(long_tail)
    high_limit, medium_limit = long_tail_limits or (config.LONG_TAIL_FPR, config.LONG_TAIL_MEDIUM_FPR)
    groups = month_masks(long_tail) if long_tail is not None and "month" in long_tail.columns else None
    chosen = guarded_thresholds(labels, probabilities, guard, tail_labels, tail_probabilities, high_limit, medium_limit, tail_groups=groups)
    threshold, threshold_low = chosen["threshold"], chosen["threshold_low"]
    for name in ("guard", "long_tail_guard"):
        if chosen[name] is not None:
            details[name] = chosen[name]
    if not np.isfinite(threshold) or not np.isfinite(threshold_low):
        raise ValueError("no probability threshold keeps the validation false-positive rate within the limit")
    return TrainedModel(
        pipeline=pipeline,
        calibrator=calibrator,
        threshold=float(threshold),
        threshold_low=float(threshold_low),
        calibration=calibration,
        version=config.MODEL_VERSION,
        details=details,
        popular=popular,
    )


# --------------------------------------------------------------------------------------------------
# Saving and hash-verified loading
# --------------------------------------------------------------------------------------------------


def default_model_dir() -> Path:
    """Folder of the saved model: ``PHISHGUARD_MODEL_DIR`` when set, otherwise ``models/``."""
    override = os.environ.get("PHISHGUARD_MODEL_DIR")
    return Path(override) if override else config.MODELS_DIR


def save_model(trained: TrainedModel, metadata: dict, model_dir: Path | None = None) -> dict:
    """Write the model (joblib) and ``metadata.json``, which records the SHA-256 of the model file."""
    model_dir = Path(model_dir) if model_dir else default_model_dir()
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / config.MODEL_FILENAME
    popular = trained.popular
    if popular is not None and not getattr(popular, "name", None):
        raise ValueError("the list of widely used domains must come from a file, so that the model can find it again")
    known = trained.known
    if known is not None and not getattr(known, "name", None):
        raise ValueError("the list of known names must come from a file, so that the model can find it again")
    listed = trained.listed
    if listed is not None and not getattr(listed, "name", None):
        raise ValueError("the list of listed names must come from a file, so that the model can find it again")
    stored = replace(trained, details={}, popular=None, known=None, listed=None)  # neither report details nor the lists are in the file
    joblib.dump(stored, model_path, compress=3)
    if popular is not None:
        metadata = {**metadata, "reputation": {"file": popular.name, "sha256": popular.fingerprint, "domains": len(popular)}}
    if known is not None:
        metadata = {**metadata, "known_names": {"file": known.name, "sha256": known.fingerprint, "names": len(known)}}
    if listed is not None:
        metadata = {**metadata, "listed_names": {"file": listed.name, "sha256": listed.fingerprint, "names": len(listed)}}
    full = {
        **metadata,
        "model_version": trained.version,
        "model_file": config.MODEL_FILENAME,
        "model_sha256": sha256_file(model_path),
        "model_bytes": model_path.stat().st_size,
        "threshold": trained.threshold,
        "threshold_low": trained.threshold_low,
        "calibration": trained.calibration,
        "features": list(FEATURE_NAMES),
        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,
        "python_version": platform.python_version(),
    }
    (model_dir / config.METADATA_FILENAME).write_text(json.dumps(full, indent=2), encoding="utf-8", newline="\n")
    return full


def load_model(model_dir: Path | None = None) -> tuple[TrainedModel, dict]:
    """Load the saved model after checking its SHA-256 against ``metadata.json``.

    A joblib file is a pickle and unpickling can run code, so a file whose hash does not match the
    recorded one is refused *before* it is opened. Only load models this project created.
    """
    model_dir = Path(model_dir) if model_dir else default_model_dir()
    metadata_path = model_dir / config.METADATA_FILENAME
    model_path = model_dir / config.MODEL_FILENAME
    if not metadata_path.is_file() or not model_path.is_file():
        raise ModelNotFoundError(
            f"no trained model in {model_dir} (expected {config.MODEL_FILENAME} and {config.METADATA_FILENAME}); "
            "run `phishguard train` first"
        )
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ModelIntegrityError(f"{metadata_path.name} is not valid JSON: {error}") from error
    expected = metadata.get("model_sha256") if isinstance(metadata, dict) else None
    if not isinstance(expected, str) or not expected:
        raise ModelIntegrityError(f"{metadata_path.name} does not record the SHA-256 of the model file")
    actual = sha256_file(model_path)
    if not hmac.compare_digest(actual, expected):
        raise ModelIntegrityError(
            f"{model_path.name} has SHA-256 {actual} but {metadata_path.name} records {expected}; "
            "the file was changed or replaced and has not been loaded. Run `phishguard train` to rebuild it."
        )
    popular = _load_popular(metadata.get("reputation"), model_dir)
    trained = joblib.load(model_path)
    if not isinstance(trained, TrainedModel):
        raise ModelIntegrityError(f"{model_path.name} does not contain a PhishGuard model")
    trained.popular = popular
    trained.known = _load_known(metadata.get("known_names"), model_dir)
    trained.listed = _load_names(metadata.get("listed_names"), model_dir, config.PROCESSED_DIR, "listed names")
    return trained, metadata


def _load_known(record: object, model_dir: Path):
    """The list of names that the July crawl fetched, named in the metadata and verified (v1.7); None when the model
    has none. The file is looked for next to the model first, then in ``bundled/``."""
    return _load_names(record, model_dir, config.BUNDLED_DIR, "known names")


def _load_names(record: object, model_dir: Path, folder: Path, what: str):
    """A list of names that the metadata names, verified; None when the model has none. Looked for next to the model
    first, then in ``folder``."""
    from phishguard import known_names

    if record is None:
        return None
    if not isinstance(record, dict) or not isinstance(record.get("file"), str) or not isinstance(record.get("sha256"), str):
        raise ModelIntegrityError(f"{config.METADATA_FILENAME} does not describe the list of {what} properly")
    name = Path(record["file"]).name
    path = next((place / name for place in (model_dir, folder) if (place / name).is_file()), None)
    if path is None:
        raise ModelNotFoundError(f"the list of {what} ({name}) that this model needs was not found in {model_dir} or {folder}")
    try:
        return known_names.KnownNames.from_file(path, record["sha256"])
    except known_names.KnownNamesIntegrityError as error:
        raise ModelIntegrityError(f"the list of {what} does not match the model: {error}") from error


def _load_popular(record: object, model_dir: Path):
    """The list of widely used domains named in the metadata, verified; None when the model has none.

    The file is looked for next to the model first, then in ``data/reference/``. Its SHA-256 must be
    the one recorded when the model was trained: features computed with another list would not be
    the features the model learned from.
    """
    from phishguard import reputation

    if record is None:
        return None
    if not isinstance(record, dict) or not isinstance(record.get("file"), str) or not isinstance(record.get("sha256"), str):
        raise ModelIntegrityError(f"{config.METADATA_FILENAME} does not describe the list of widely used domains properly")
    name = Path(record["file"]).name
    path = next((folder / name for folder in (model_dir, config.REFERENCE_DIR) if (folder / name).is_file()), None)
    if path is None:
        raise ModelNotFoundError(
            f"the list of widely used domains ({name}) that this model needs was not found in {model_dir} or "
            f"{config.REFERENCE_DIR}; run `phishguard data` to rebuild it"
        )
    try:
        return reputation.PopularDomains.from_file(path, record["sha256"])
    except reputation.ReputationIntegrityError as error:
        raise ModelIntegrityError(f"the list of widely used domains does not match the model: {error}") from error


# --------------------------------------------------------------------------------------------------
# End-to-end training (the `phishguard train` command)
# --------------------------------------------------------------------------------------------------


#: The long-tail validation data, whose legitimate rows limit the two thresholds. Since v1.4: the
#: hold-out of v1.3 (September) and the August table, two months that no training row comes from.
LONG_TAIL_TABLES: tuple[str, ...] = ("holdout_v13", "longtail_august")
#: Until v1.3: the hold-outs of v1.1 (since v1.2) and v1.2, read together (D-082); training data now.
LONG_TAIL_TABLES_V13: tuple[str, ...] = ("holdout", "holdout_v12")
#: The crawl month of the legitimate pages of each long-tail table.
CRAWL_MONTHS: dict[str, str] = {"holdout": "2026-11", "holdout_v12": "2026-10", "holdout_v13": "2026-09", "longtail_august": "2026-08"}
#: What the final model is built from. The evaluation sets of v1.4 to v1.6 are not among them.
TRAINING_TABLES: tuple[str, ...] = (
    "train.csv", "validation.csv", "train_additions.csv", "train_additions_v12.csv", "holdout.csv", "holdout_v12.csv", "train_additions_v15.csv",
    *(f"{name}.csv" for name in LONG_TAIL_TABLES),
)


def load_long_tail(processed_dir: Path | None = None, popular: Any = "project", tables: tuple[str, ...] = LONG_TAIL_TABLES) -> pd.DataFrame:
    """The long-tail validation data with its features: ``tables`` one after the other, with the crawl
    month of each in the column ``month``. ``popular`` is passed on to ``data.load_feature_frame``."""
    from phishguard import data

    folder = processed_dir if processed_dir is not None else config.PROCESSED_DIR
    return pd.concat([data.load_feature_frame(name, folder, popular=popular).assign(month=CRAWL_MONTHS[name]) for name in tables], ignore_index=True)


def month_masks(long_tail: pd.DataFrame) -> dict[str, np.ndarray]:
    """The legitimate crawled pages of each month of the long-tail data (news is left out: it is
    hardly ever flagged and would hide a month that is)."""
    crawled = ((long_tail["label"] == 0) & (long_tail["source"] == "commoncrawl")).to_numpy()
    return {str(month): crawled & (long_tail["month"] == month).to_numpy() for month in sorted(long_tail["month"].unique())}


def missing_training_tables() -> list[str]:
    """The tables of :data:`TRAINING_TABLES` that ``phishguard data`` has not written yet."""
    return [name for name in TRAINING_TABLES if not (config.PROCESSED_DIR / name).is_file()]


def train_and_save(
    model_dir: Path | None = None,
    reports_dir: Path = config.REPORTS_DIR,
    figures_dir: Path = config.FIGURES_DIR,
    log=print,
) -> dict:
    """Tune, fit, calibrate and save the final model; write the training report. Returns the metadata.

    Uses the training split with every set of additions (fit, grouped cross-validation), the
    validation split (calibration, thresholds) and both long-tail validation tables (the long-tail
    guard of the thresholds). Neither the test split nor an evaluation set of v1.4 to v1.6 is read.
    """
    missing = missing_training_tables()
    if missing:
        raise FileNotFoundError(f"{', '.join(missing)} missing in {config.PROCESSED_DIR}: run `phishguard data` first")
    from phishguard import additions, additions_v15, data, evaluate, known_names, longtail, plots, reporting

    started = time.perf_counter()
    popular = data.project_popular()
    train = data.load_training_frame()
    validation = data.load_feature_frame("validation")
    long_tail = load_long_tail()
    n_additions = int((train["source"].str.startswith("signin")).sum())
    n_long_tail = int((train["source"].str.startswith("longtail")).sum())
    n_spent = sum(len(data.load_table(name)) for name in ("holdout", "holdout_v12"))
    n_metamask = int((train["source"] == "metamask").sum())
    log(
        f"[train] {len(train):,} training URLs ({n_additions:,} of them sign-in additions of v1.1, {n_long_tail:,} long-tail "
        f"additions of v1.2, {n_spent:,} rows of the hold-outs of v1.1 and v1.2, {n_metamask:,} domains of MetaMask's list), "
        f"{len(validation):,} validation URLs and "
        f"{len(long_tail):,} long-tail validation URLs loaded "
        f"({time.perf_counter() - started:.0f} s)"
    )

    best, table = tune(train, [dict(params) for params in config.FINAL_GRID])
    for row in table:
        log(f"[train] cross-validation {row['params']}: PR-AUC {row['mean_pr_auc']:.4f}, recall at 1% FPR {row['mean_recall']:.4f} ({row['seconds']:.0f} s)")
    log(f"[train] best parameters: {best}")

    # Guard: legitimate validation URLs on domains outside the Tranco top 1M, at most the v1.0 rate.
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    top_million = data.load_tranco(config.RAW_DIR / tranco.filename)
    unranked = ~validation["domain"].isin(top_million).to_numpy()
    max_rate = config.GUARD_UNRANKED_FLAGGED / config.GUARD_UNRANKED_ROWS
    trained = fit_final(train, validation, **best, popular=popular, guard=(unranked, max_rate), long_tail=long_tail)
    seconds = time.perf_counter() - started
    guard, tail = trained.details["guard"], trained.details["long_tail_guard"]
    log(f"[train] calibration: {trained.calibration}; thresholds: phishing >= {trained.threshold:.4f}, medium >= {trained.threshold_low:.4f}")
    log(
        f"[train] guard: {guard['rate']:.4%} of {guard['rows']:,} legitimate URLs on unranked domains flagged "
        f"(limit {guard['max_rate']:.4%}; threshold without the guard {guard['plain_threshold']:.4f})"
    )
    for level, name in (("high", "High"), ("medium", "Medium or High")):
        entry = tail[level]
        log(
            f"[train] long-tail guard, {name}: {entry['rate']:.2%} of {tail['rows']:,} legitimate long-tail validation URLs "
            f"(limit {100 * entry['max_rate']:g}%; {'it decides the threshold' if entry['binds'] else 'the validation split decides'}; "
            f"threshold without it {entry['threshold_without']:.4f}); by month: "
            + ", ".join(f"{month} {row['rate']:.2%} of {row['rows']:,}" for month, row in entry["months"].items())
        )
    log(f"[train] total training time {seconds:.0f} s")

    labels = validation["label"].to_numpy()
    probabilities = trained.probabilities(validation)
    validation_report = evaluate.evaluate_scores(validation, probabilities, threshold=trained.threshold)
    medium = evaluate.operating_metrics(labels, probabilities, trained.threshold_low)
    vectoriser = trained.pipeline.named_steps["columns"].named_transformers_["ngrams"]
    metadata = {
        "trained_at": date.today().isoformat(),
        "seed": config.SEED,
        "training_seconds": round(seconds, 1),
        "train_rows": int(len(train)),
        "validation_rows": int(len(validation)),
        "params": trained.details["params"],
        "cross_validation": {
            "folds": config.CV_FOLDS,
            "grouped_by": "registered domain",
            "metric": "PR-AUC",
            "grid": [{key: row[key] for key in ("params", "mean_pr_auc", "fold_pr_auc", "mean_recall", "seconds")} for row in table],
        },
        "calibration_table": trained.details.get("calibration_table", {}),
        "ngrams": {
            "analyzer": "char_wb",
            "range": list(config.NGRAM_RANGE),
            "min_df": trained.details["params"]["min_df"],
            "vocabulary_size": len(vectoriser.vocabulary_),
        },
        "model_inputs": int(trained.pipeline.named_steps["model"].coef_.shape[1]),
        "target_fpr": config.TARGET_FPR,
        "medium_fpr": config.MEDIUM_FPR,
        "datasets": {
            "raw_sha256": {entry["key"]: entry["sha256"] for entry in config.DATA_SOURCES},
            "split_sha256": {name: sha256_file(config.PROCESSED_DIR / f"{name}.csv") for name in config.SPLIT_NAMES},
            "additions": {"rows": n_additions, "sha256": sha256_file(config.PROCESSED_DIR / additions.ADDITIONS_FILENAME)},
            "additions_v12": {"rows": n_long_tail, "sha256": sha256_file(config.PROCESSED_DIR / longtail.ADDITIONS_V12_FILENAME)},
            "spent_holdouts": {
                "rows": n_spent, "sha256": {f"{name}.csv": sha256_file(config.PROCESSED_DIR / f"{name}.csv") for name in ("holdout", "holdout_v12")},
            },
            "additions_v15": {"rows": n_metamask, "sha256": sha256_file(config.PROCESSED_DIR / f"{additions_v15.STEM}.csv")},
            "long_tail_validation": {
                "rows": int(len(long_tail)),
                "sha256": {f"{name}.csv": sha256_file(config.PROCESSED_DIR / f"{name}.csv") for name in LONG_TAIL_TABLES},
            },
            "bundled_sha256": {**config.BUNDLED_FILES, **config.BUNDLED_FILES_V12, **config.BUNDLED_FILES_V13, **config.BUNDLED_FILES_V14, **config.BUNDLED_FILES_V15, **config.BUNDLED_FILES_V16},
        },
        "guard": {"group": "legitimate validation URLs on domains outside the Tranco top 1M", **guard},
        "long_tail_guard": {
            "group": "legitimate URLs of both long-tail validation tables together (data/processed/holdout_v13.csv and longtail_august.csv)",
            **tail,
        },
        "validation": {
            "ranking": validation_report["ranking"],
            "operating": validation_report["operating"],
            "medium_band": {"fpr": medium["fpr"], "recall": medium["recall"]},
        },
    }
    # v1.7 (D-146): the names that the crawl of July 2026 fetched travel with the model. Both thresholds were chosen
    # above without them, by the rules of 1.6; the rule only ever lowers a probability.
    trained.known = known_names.load_fetched()
    metadata = save_model(trained, metadata, model_dir)
    log(f"[train] model saved: {metadata['model_file']} ({metadata['model_bytes']:,} bytes, SHA-256 {metadata['model_sha256'][:16]}...)")

    uncalibrated = trained.pipeline.predict_proba(validation)[:, 1]
    curves = {"Before calibration": (labels, uncalibrated)}
    if "out_of_fold_probabilities" in trained.details:
        curves[f"After {trained.calibration} calibration (out-of-fold)"] = (labels, trained.details["out_of_fold_probabilities"])
    plots.plot_reliability(curves, figures_dir / "reliability_validation.png", "Reliability on validation")
    report = {"metadata": metadata, "validation": validation_report}
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "training.json").write_text(json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n")
    (reports_dir / "training.md").write_text(reporting.render_training_markdown(report), encoding="utf-8", newline="\n")
    log(f"[train] report written to {reports_dir / 'training.md'}")
    return metadata
