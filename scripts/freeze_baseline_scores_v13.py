"""Save what model 1.2 says about every row of the fresh hold-out of v1.3 (run once).

The frozen baseline (``tests/fixtures/v12_baseline.json``) holds totals, slices and a trade-off
curve. To say in the end which errors of v1.2 the next release repaired and which are new, the
verdict of model 1.2 is needed row by row, and model 1.2 cannot be scored again once v1.3 has
changed a feature value that it reads. This script writes ``tests/fixtures/v12_baseline_scores.csv``:
row number, probability and risk level of model 1.2 for each of the 12,000 rows. No URL is written
and nothing is printed about a single row.

It scores the same model on the same set as the baseline did, so it learns nothing new; it refuses
to write unless its totals are exactly those of the frozen baseline. It also refuses for any other
model than the one the baseline was frozen with, and never overwrites the file.

Usage:  .venv\\Scripts\\python.exe -I scripts\\freeze_baseline_scores_v13.py
"""

from __future__ import annotations

import json

import numpy as np
import pandas as pd

from phishguard import config, data, model
from phishguard.integrity import sha256_file


def main() -> int:
    target = config.BASELINE_V12_SCORES_PATH
    if target.exists():
        print(f"{target.name} already exists; it is frozen and is not overwritten")
        return 1
    baseline = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))
    trained, metadata = model.load_model()
    if metadata.get("model_sha256") != baseline["model_sha256"] or metadata.get("model_version") != "1.2":
        print("the saved model is not the model 1.2 that the baseline was frozen with; nothing was written")
        return 1
    if sha256_file(config.PROCESSED_DIR / "holdout_v13.csv") != config.HOLDOUT_V13_SHA256:
        print("holdout_v13.csv is not the frozen file; nothing was written")
        return 1

    frame = data.load_feature_frame("holdout_v13", popular=trained.popular)
    probabilities = trained.probabilities(frame)
    high, medium = baseline["thresholds"]["high"], baseline["thresholds"]["medium"]
    if (trained.threshold, trained.threshold_low) != (high, medium):
        print("the thresholds of the saved model are not those of the baseline; nothing was written")
        return 1
    levels = np.where(probabilities >= high, "High", np.where(probabilities >= medium, "Medium", "Low"))
    labels = frame["label"].to_numpy()
    flagged = levels == "High"
    confusion = {
        "tp": int((flagged & (labels == 1)).sum()), "fp": int((flagged & (labels == 0)).sum()),
        "fn": int((~flagged & (labels == 1)).sum()), "tn": int((~flagged & (labels == 0)).sum()),
    }
    if confusion != baseline["holdout"]["confusion"]:
        print(f"the totals {confusion} are not those of the frozen baseline {baseline['holdout']['confusion']}; nothing was written")
        return 1

    table = pd.DataFrame({"row": np.arange(len(frame)), "probability": probabilities, "risk_level": levels})
    table.to_csv(target, index=False, encoding="utf-8", lineterminator="\n")
    print(f"{target.name}: {len(table):,} rows, totals as frozen ({confusion}), SHA-256 {sha256_file(target)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
