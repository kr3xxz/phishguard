"""Score the released model 1.4 once on the three sets of v1.5, before any v1.5 model exists.

Writes ``reports/v15_baseline.json`` and the row-level scores without URL text
(``reports/v15_baseline_scores.csv``), which the final comparison pairs with the scores of model 1.5.
An existing baseline is never replaced.

Usage from the project folder:  .venv\\Scripts\\python.exe -I scripts\\score_baseline_v15.py
"""

from __future__ import annotations

import csv
import json

import numpy as np
import pandas as pd

from phishguard import config, holdout_v15, model, reporting, scorecard_v14
from phishguard.evaluate import ranking_metrics
from phishguard.features import build_feature_frame
from phishguard.integrity import sha256_file

REPORT = config.REPORTS_DIR / "v15_baseline.json"
SCORES = config.REPORTS_DIR / "v15_baseline_scores.csv"
PINS = {"E": (holdout_v15.FILENAME, "HOLDOUT_V15_SHA256"), "S": (holdout_v15.SOLD_FILENAME, "SOLD_ENDINGS_V15_SHA256"), "M": (holdout_v15.METAMASK_FILENAME, "METAMASK_DECEMBER_V15_SHA256")}


def levels_of(probabilities: np.ndarray, trained: model.TrainedModel) -> dict[str, int]:
    names = [trained.risk_level(value) for value in probabilities]
    return {level: names.count(level) for level in ("High", "Medium", "Low")}


def main() -> int:
    if REPORT.exists() or SCORES.exists():
        raise SystemExit("the baseline of v1.5 exists already; it is scored once and never replaced")
    trained, metadata = model.load_model(config.MODELS_DIR)
    if metadata["model_version"] != "1.4":
        raise SystemExit(f"the baseline is model 1.4, not {metadata['model_version']}")
    report: dict = {
        "model_version": "1.4", "model_sha256": metadata["model_sha256"], "recipe_sha256": scorecard_v14.recipe_fingerprint(config.MODELS_DIR),
        "threshold": trained.threshold, "threshold_low": trained.threshold_low, "sets": {},
    }
    rows: list[tuple] = []
    for name, (filename, pin) in PINS.items():
        path = config.PROCESSED_DIR / filename
        if not getattr(config, pin) or sha256_file(path) != getattr(config, pin):
            raise SystemExit(f"{filename} is not frozen (config.{pin})")
        table = pd.read_csv(path)
        labels = table["label"].to_numpy()
        probabilities = trained.probabilities(build_feature_frame(table["url"].tolist(), trained.popular))
        entry: dict = {"file": filename, "sha256": getattr(config, pin), "rows": len(table)}
        parts = table["half"] if name == "S" else pd.Series("all", index=table.index)
        for part in sorted(parts.unique()):
            chosen = (parts == part).to_numpy()
            entry[part] = {kind: {"rows": int((chosen & (labels == label)).sum()), **levels_of(probabilities[chosen & (labels == label)], trained)}
                           for label, kind in ((0, "legitimate"), (1, "phishing")) if (chosen & (labels == label)).any()}
        if name == "E":
            entry["ranking"] = ranking_metrics(labels, probabilities)
        report["sets"][name] = entry
        rows += [(name, row, int(label), repr(float(value)), trained.risk_level(value)) for row, (label, value) in enumerate(zip(labels, probabilities, strict=True))]
    REPORT.write_text(json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n")
    with open(SCORES, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(("set", "row", "label", "probability", "risk_level"))
        writer.writerows(rows)
    print(json.dumps(report["sets"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
