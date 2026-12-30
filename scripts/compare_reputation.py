"""Compare the two reputation designs of the v1.1 brief on validation (Phase C).

Every variant is fitted on the training split plus the Phase B additions and judged on validation;
the targeted sets are only scored. Nothing here touches the fresh hold-out or the test split.

  none   hosting list, typosquat feature and the additions, but no popularity at all
  C-a    popularity as model features: credit tiers and "sign-in words where nothing vouches"
  C-b    popularity after the model: the `none` model, then a second stage fitted on validation that
         lowers the log-odds of a vouched URL by one learned amount per tier (never raises anything)
  C-b+   as C-b, with the "sign-in words where nothing vouches" feature inside the model

Operating point: the lowest threshold with a validation false-positive rate of at most 1% at which
legitimate URLs on unranked domains (outside the Tranco top 1M) are flagged no more often than by
v1.0. Writes reports/reputation.json and reports/reputation.md.

Usage:  .venv\\Scripts\\python.exe -W ignore -I scripts\\compare_reputation.py
"""

from __future__ import annotations

import json
import sys
import time

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score

from phishguard import config, data, evaluate, features, model
from phishguard.evaluate import defang

C = 3.0
TIERS = list(features.POPULARITY_FEATURES)
WORDS = "sign_in_words_unvouched"
BASE = [name for name in features.FEATURE_NAMES if name not in TIERS and name != WORDS]


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    started = time.time()
    popular = data.project_popular()
    baseline = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
    unranked_v10 = baseline["validation"]["popularity"]["legitimate_unranked"]
    guard_rate = unranked_v10["flagged"] / unranked_v10["rows"]

    train = data.load_training_frame()
    validation = data.load_feature_frame("validation")
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    top_million = data.load_tranco(config.RAW_DIR / tranco.filename)
    y = validation["label"].to_numpy()
    legitimate = y == 0
    unranked = ~validation["domain"].isin(top_million).to_numpy()
    vouched = (validation[TIERS].sum(axis=1) > 0).to_numpy()
    sets = {}
    for name, path in {**config.TARGETED_SETS, "challenge": config.CHALLENGE_PATH}.items():
        rows = pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")
        if name == "challenge":
            rows = rows[rows["label"] == "legitimate"].reset_index(drop=True)
        sets[name] = pd.concat([rows[["url"]], features.build_feature_frame(rows["url"].tolist(), popular)], axis=1)

    def measure(name: str, description: str, scores: np.ndarray, scorer, seconds: float, extra: dict | None = None) -> dict:
        plain = evaluate.threshold_at_fpr(y, scores, config.TARGET_FPR)
        guarded = evaluate.threshold_with_guard(y, scores, config.TARGET_FPR, unranked, guard_rate)
        medium = evaluate.threshold_at_fpr(y, scores, config.MEDIUM_FPR)
        flagged = scores >= guarded
        row = {
            "variant": name, "description": description,
            "pr_auc": float(average_precision_score(y, scores)), "roc_auc": float(roc_auc_score(y, scores)),
            "plain": {"recall": float((scores >= plain)[~legitimate].mean()), "fpr": float((scores >= plain)[legitimate].mean()),
                      "unranked_fpr": float((scores >= plain)[legitimate & unranked].mean())},
            "recall": float(flagged[~legitimate].mean()), "fpr": float(flagged[legitimate].mean()),
            "unranked_fpr": float(flagged[legitimate & unranked].mean()),
            "ranked_fpr": float(flagged[legitimate & ~unranked].mean()),
            "unranked_recall": float(flagged[~legitimate & unranked].mean()),
            "ranked_recall": float(flagged[~legitimate & ~unranked].mean()),
            "vouched_phishing": {"rows": int((~legitimate & vouched).sum()), "caught": int(flagged[~legitimate & vouched].sum())},
            "vouched_legitimate": {"rows": int((legitimate & vouched).sum()), "flagged": int(flagged[legitimate & vouched].sum())},
            "fit_seconds": round(seconds, 1), "sets": {}, **(extra or {}),
        }
        for set_name, frame in sets.items():
            set_scores = scorer(frame)
            high = set_scores >= guarded
            row["sets"][set_name] = {
                "rows": int(len(frame)), "high": int(high.sum()), "medium_or_high": int((set_scores >= medium).sum()),
                "not_high" if set_name in ("lookalike_tricks", "hosted_phishing") else "high_examples":
                    [defang(url) for url in frame.loc[~high if set_name in ("lookalike_tricks", "hosted_phishing") else high, "url"].tolist()[:12]],
            }
        signin, look, hosted = (row["sets"][key] for key in ("legit_signin", "lookalike_tricks", "hosted_phishing"))
        print(f"{name}: PR-AUC {row['pr_auc']:.4f} | recall {row['recall']:.2%} FPR {row['fpr']:.2%} unranked FPR {row['unranked_fpr']:.2%} "
              f"| sign-in set {signin['high']}/{signin['medium_or_high']} of {signin['rows']} | look-alikes {look['high']}/{look['rows']} "
              f"| hosted {hosted['high']}/{hosted['rows']} | vouched phishing caught {row['vouched_phishing']['caught']}/{row['vouched_phishing']['rows']} "
              f"({seconds:.0f} s)", flush=True)
        return row

    def fit(numeric: list[str]):
        t0 = time.time()
        pipeline = model.build_pipeline("final", C=C, numeric_features=numeric).fit(train, train["label"])
        return pipeline, time.time() - t0

    def second_stage(pipeline) -> tuple[float, np.ndarray]:
        """Platt scaling with one extra, non-positive term per tier, fitted on validation."""
        decision = pipeline.decision_function(validation)
        stage = LogisticRegression(C=10.0, max_iter=1000).fit(np.column_stack([decision, validation[TIERS].to_numpy()]), y)
        return float(stage.coef_[0][0]), np.minimum(stage.coef_[0][1:], 0.0)

    rows = []
    none, seconds = fit(BASE)
    rows.append(measure("none", "hosting list, typosquats and additions; no popularity", none.decision_function(validation),
                        none.decision_function, seconds))

    full, seconds = fit(list(features.FEATURE_NAMES))
    names = list(next(columns for name, _, columns in full.named_steps["columns"].transformers_ if name == "num"))
    scale = full.named_steps["columns"].named_transformers_["num"].named_steps["scale"].scale_
    coefficients = full.named_steps["model"].coef_[0][: len(names)] / np.sqrt(len(names))
    effects = {name: float(coefficients[names.index(name)] * np.log(2) / scale[names.index(name)])
               for name in [*TIERS, WORDS, "is_hosting_platform", "brand_typo", "brand_in_domain", "n_suspicious_words_path"]}
    rows.append(measure("C-a", "popularity as model features", full.decision_function(validation), full.decision_function,
                        seconds, {"effect_of_firing_once_in_log_odds": effects}))

    for name, description, pipeline in (
        ("C-b", "popularity after the model (second stage on validation)", none),
        ("C-b+", "as C-b, with the unvouched-words feature in the model", None),
    ):
        seconds = 0.0
        if pipeline is None:
            pipeline, seconds = fit([*BASE, WORDS])
        slope, credits = second_stage(pipeline)

        def scorer(frame, pipeline=pipeline, slope=slope, credits=credits):
            return slope * pipeline.decision_function(frame) + frame[TIERS].to_numpy() @ credits

        rows.append(measure(name, description, scorer(validation), scorer, seconds,
                            {"credits_in_log_odds": dict(zip(TIERS, [float(value) for value in credits])), "slope": slope}))

    report = {
        "seed": config.SEED, "C": C, "train_rows": int(len(train)), "validation_rows": int(len(validation)),
        "guard": {"group": "legitimate validation URLs on domains outside the Tranco top 1M", "rows": int((legitimate & unranked).sum()),
                  "max_rate": guard_rate, "source": "v1.0 baseline"},
        "v1.0": {key: baseline["validation"][key] for key in ("pr_auc", "roc_auc", "recall", "fpr")}
        | {"sets": {name: baseline["targeted"][name] for name in config.TARGETED_SETS}},
        "variants": rows, "seconds": round(time.time() - started, 1),
    }
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (config.REPORTS_DIR / "reputation.json").write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")

    lines = [
        "# Reputation designs compared on validation (v1.1, Phase C)", "",
        "Generated by `scripts/compare_reputation.py`. Fitted on train + additions "
        f"({report['train_rows']:,} rows), judged on validation ({report['validation_rows']:,} rows). Threshold: lowest value with "
        f"FPR <= 1% at which legitimate URLs on unranked domains are flagged at most {guard_rate:.4%} of the time (the v1.0 rate).", "",
        "| Variant | PR-AUC | ROC-AUC | Recall | FPR | FPR unranked legit | FPR ranked legit | Recall unranked phishing | Recall ranked phishing | Vouched phishing caught |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    v10 = report["v1.0"]
    lines.append(f"| v1.0 (frozen baseline) | {v10['pr_auc']:.4f} | {v10['roc_auc']:.4f} | {v10['recall']:.2%} | {v10['fpr']:.2%} | {guard_rate:.2%} | | | | |")
    for row in rows:
        lines.append(
            f"| {row['variant']}: {row['description']} | {row['pr_auc']:.4f} | {row['roc_auc']:.4f} | {row['recall']:.2%} | {row['fpr']:.2%} | "
            f"{row['unranked_fpr']:.2%} | {row['ranked_fpr']:.2%} | {row['unranked_recall']:.2%} | {row['ranked_recall']:.2%} | "
            f"{row['vouched_phishing']['caught']} of {row['vouched_phishing']['rows']} |"
        )
    lines += ["", "| Variant | Sign-in set High | Sign-in set Medium or High | Look-alikes caught | Hosted caught | Challenge: legitimate flagged |",
              "|---|---:|---:|---:|---:|---:|"]
    sets_v10 = v10["sets"]
    lines.append(f"| v1.0 (frozen baseline) | {sets_v10['legit_signin']['high']} of 440 | "
                 f"{sets_v10['legit_signin']['high'] + sets_v10['legit_signin']['medium']} of 440 | {sets_v10['lookalike_tricks']['high']} of 118 | "
                 f"{sets_v10['hosted_phishing']['high']} of 78 | 16 of 44 |")
    for row in rows:
        s = row["sets"]
        lines.append(f"| {row['variant']} | {s['legit_signin']['high']} of {s['legit_signin']['rows']} | {s['legit_signin']['medium_or_high']} of "
                     f"{s['legit_signin']['rows']} | {s['lookalike_tricks']['high']} of {s['lookalike_tricks']['rows']} | "
                     f"{s['hosted_phishing']['high']} of {s['hosted_phishing']['rows']} | {s['challenge']['high']} of {s['challenge']['rows']} |")
    lines += ["", "Effect of one popularity tier firing, in log-odds:", ""]
    for row in rows:
        effect = row.get("effect_of_firing_once_in_log_odds") or row.get("credits_in_log_odds")
        if effect:
            lines.append(f"- {row['variant']}: " + ", ".join(f"`{name}` {value:+.2f}" for name, value in effect.items()))
    for row in rows:
        misses = row["sets"]["lookalike_tricks"]["not_high"] + row["sets"]["hosted_phishing"]["not_high"]
        lines.append(f"- {row['variant']}, look-alike and hosted URLs not caught: " + (", ".join(f"`{url}`" for url in misses) or "none"))
    (config.REPORTS_DIR / "reputation.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"reports written; total {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
