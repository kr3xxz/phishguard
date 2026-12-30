"""Measure v1.4 calibration margin and threshold drift without changing the model.

The script refits only the grouped cross-validation calibrators on the validation split. It reads
the frozen v1.4 baseline report for hold-out counts and never scores that hold-out again. No model,
threshold or training artifact is written.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sklearn.metrics import average_precision_score  # noqa: E402

from phishguard import config, data, model  # noqa: E402
from phishguard.calibration_v14 import CALIBRATION_MARGIN, calibration_decision, wilson_interval  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402


BASELINE_REPORT = config.REPORTS_DIR / "v14_baseline.json"
OUTPUT_REPORT = config.REPORTS_DIR / "v14_phase_b.json"
OUTPUT_MARKDOWN = config.REPORTS_DIR / "v14_phase_b.md"


def _rate_record(fp: int, legitimate: int) -> dict:
    low, high = wilson_interval(fp, legitimate)
    return {
        "false_positives": int(fp),
        "legitimate_rows": int(legitimate),
        "rate": fp / legitimate if legitimate else None,
        "wilson_95_low": low,
        "wilson_95_high": high,
    }


def _markdown(report: dict) -> str:
    calibration = report["calibration"]
    drift = report["threshold_drift"]
    lines = [
        "# v1.4 Phase B analysis",
        "",
        "This report measures calibration and threshold drift without changing the frozen v1.3 model.",
        "The v1.4 hold-out was not rescored. Its counts come from `reports/v14_baseline.json`.",
        "",
        "## Calibration",
        "",
        "| Method | Grouped-CV log-loss | Grouped-CV PR-AUC |",
        "|---|---:|---:|",
    ]
    for method in ("sigmoid", "isotonic"):
        row = calibration[method]
        lines.append(f"| {method} | {row['log_loss']:.6f} | {row['pr_auc']:.6f} |")
    decision = calibration["decision"]
    lines.extend(
        [
            "",
            f"Precommitted margin: `{decision['margin']:.4f}` log-loss improvement, with no PR-AUC decline.",
            f"Decision: keep **{decision['decision']}**. Isotonic log-loss improvement is "
            f"`{decision['log_loss_improvement_isotonic']:.6f}` and its PR-AUC change is "
            f"`{decision['pr_auc_change_isotonic']:+.6f}`.",
            "",
            "## High-risk false-positive rates",
            "",
            "| Slice | Rate | Wilson 95% interval |",
            "|---|---:|---:|",
        ]
    )
    for name, row in drift["slices"].items():
        interval = f"{row['wilson_95_low']:.2%} to {row['wilson_95_high']:.2%}"
        lines.append(f"| {name} | {row['rate']:.2%} | {interval} |")
    lines.extend(
        [
            "",
            "Month-to-month drift is **NOT VERIFIED** because the project has no later pinned crawl",
            "month. The Common Crawl slice is November 2026, the same month used by the v1.3 pools.",
            "Source slices are descriptive and must not be read as a later-month comparison.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    if not BASELINE_REPORT.is_file():
        raise SystemExit(f"missing {BASELINE_REPORT}; run scripts/score_baseline_v14.py first")
    baseline = json.loads(BASELINE_REPORT.read_text(encoding="utf-8"))
    holdout_path = config.PROCESSED_DIR / "holdout_v14.csv"
    recorded_sha = baseline.get("holdout_sha256")
    actual_sha = sha256_file(holdout_path)
    if recorded_sha != actual_sha:
        raise SystemExit("the v1.4 baseline does not belong to the current frozen hold-out")

    trained, metadata = model.load_model(config.MODELS_DIR)
    validation = data.load_feature_frame("validation", popular=trained.popular)
    labels = validation["label"].to_numpy()
    _, grouped = model.choose_calibration(trained.pipeline, validation)
    calibration = {}
    for method, row in grouped.items():
        probabilities = row["out_of_fold"]
        calibration[method] = {
            "log_loss": float(row["log_loss"]),
            "brier": float(row["brier"]),
            "pr_auc": float(average_precision_score(labels, probabilities)),
        }
    calibration["decision"] = calibration_decision(calibration)

    validation_operating = metadata["validation"]["operating"]
    validation_legitimate = int(validation_operating["fp"] + validation_operating["tn"])
    slices = {
        "validation": _rate_record(validation_operating["fp"], validation_legitimate),
        "v1.4 holdout": _rate_record(
            baseline["operating"]["fp"], baseline["operating"]["fp"] + baseline["operating"]["tn"]
        ),
    }
    for name in ("source:commoncrawl", "source:gdelt_2026"):
        row = baseline["slices"][name]
        legitimate = int(row["legitimate"])
        slices[name] = _rate_record(round(float(row["fpr"]) * legitimate), legitimate)
    report = {
        "model_version": metadata["model_version"],
        "model_sha256": metadata["model_sha256"],
        "holdout_sha256": actual_sha,
        "calibration": calibration,
        "threshold_drift": {
            "slices": slices,
            "month_status": "NOT VERIFIED",
            "month_reason": "No later pinned crawl month is present. The v1.4 Common Crawl pool is November 2026.",
        },
        "source_limitation": baseline["source_limitation"],
    }
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    OUTPUT_MARKDOWN.write_text(_markdown(report), encoding="utf-8", newline="\n")
    print(
        f"[v1.4] calibration decision {calibration['decision']['decision']}; "
        f"isotonic log-loss improvement {calibration['decision']['log_loss_improvement_isotonic']:.6f}; "
        f"holdout High FPR {slices['v1.4 holdout']['rate']:.2%}"
    )
    print(f"written to {OUTPUT_REPORT} and {OUTPUT_MARKDOWN}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
