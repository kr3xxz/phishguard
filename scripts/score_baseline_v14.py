"""Score the released v1.3 model on the frozen v1.4 hold-out.

This is the baseline step of Phase A. It does not call the v1.3 scorecard and it does not append to
the v1.3 hold-out-use record. The row-level file deliberately contains no URL text.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phishguard import config, holdout, holdout_v14, model, reporting, scorecard, scorecard_v13  # noqa: E402


def main() -> int:
    table_path = config.PROCESSED_DIR / holdout_v14.HOLDOUT_V14_FILENAME
    if not table_path.is_file():
        raise SystemExit(f"missing {table_path}; run scripts/build_holdout_v14.py first")
    report_path = config.REPORTS_DIR / holdout_v14.HOLDOUT_V14_REPORT
    if not report_path.is_file():
        raise SystemExit(f"missing {report_path}; the hold-out is not frozen")
    frozen = holdout_v14._frozen_report(table_path, report_path, None)
    if frozen is None:
        raise SystemExit("the v1.4 hold-out could not be verified")

    trained, metadata = model.load_model(config.MODELS_DIR)
    baseline_path = config.REPORTS_DIR / "v14_baseline.json"
    levels_path = config.REPORTS_DIR / "v14_baseline_levels.csv"
    if baseline_path.exists() or levels_path.exists():
        if not baseline_path.is_file() or not levels_path.is_file():
            raise SystemExit("the v1.4 baseline is partially present and will not be rebuilt")
        existing = json.loads(baseline_path.read_text(encoding="utf-8"))
        recipe = scorecard_v13.recipe_fingerprint(config.MODELS_DIR)
        if (
            existing.get("model_sha256") != metadata["model_sha256"]
            or existing.get("holdout_sha256") != frozen["sha256"]
            or existing.get("recipe_sha256") != recipe
        ):
            raise SystemExit("the existing v1.4 baseline does not belong to the frozen model and hold-out")
        with levels_path.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.reader(handle))
        if not rows or rows[0] != ["row", "label", "risk_level"] or len(rows) - 1 != existing.get("rows"):
            raise SystemExit("the existing v1.4 baseline levels file is incomplete or changed")
        print(
            f"[evaluate] v1.3 baseline frozen and verified on {existing['rows']:,} v1.4 rows: "
            f"PR-AUC {existing['ranking']['pr_auc']:.4f}, High FPR {existing['operating']['fpr']:.2%}, "
            f"SHA-256 {existing['holdout_sha256'][:16]}..."
        )
        return 0

    table = holdout.load_holdout(filename=holdout_v14.HOLDOUT_V14_FILENAME)
    frame = scorecard.feature_frame_for(table, config.MODELS_DIR)
    # Keep the baseline independent of scorecard.collect. The rank list is only an explanatory slice.
    from phishguard import data

    ranks_source = next(source for source in data.SOURCES if source.kind == "tranco")
    ranks = data.load_tranco(config.RAW_DIR / ranks_source.filename)
    report = scorecard.score_frame(frame, config.MODELS_DIR, ranks, popular=trained.popular)
    report.update(
        {
            "holdout_file": holdout_v14.HOLDOUT_V14_FILENAME,
            "holdout_sha256": frozen["sha256"],
            "source_limitation": holdout_v14.HOLDOUT_V14_SOURCE_LIMITATION,
            "model_sha256": metadata["model_sha256"],
            "recipe_sha256": scorecard_v13.recipe_fingerprint(config.MODELS_DIR),
        }
    )
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(
        json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n"
    )

    probabilities = trained.probabilities(frame)
    levels = np.where(
        probabilities >= trained.threshold,
        "High",
        np.where(probabilities >= trained.threshold_low, "Medium", "Low"),
    )
    with open(config.REPORTS_DIR / "v14_baseline_levels.csv", "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(("row", "label", "risk_level"))
        writer.writerows(
            (index, int(label), level)
            for index, (label, level) in enumerate(zip(table["label"], levels, strict=True))
        )
    print(
        f"[evaluate] v1.3 baseline on {len(table):,} v1.4 rows: PR-AUC {report['ranking']['pr_auc']:.4f}, "
        f"High FPR {report['operating']['fpr']:.2%}, SHA-256 {report['holdout_sha256'][:16]}..."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

