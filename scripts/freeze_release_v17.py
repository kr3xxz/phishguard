"""Freeze the verdicts of release 1.7 on set G, scored from its archive (v1.8, phase A).

1.7 runs with its own source and model in a process of their own, its list of names next to the model, so nothing that
1.8 changes in the live code can reach these verdicts. ``scripts/rollback_check.py`` puts 1.7 back with them. G was
spent by 1.7 already: scoring it again with the same model learns nothing new and is no new use of the set.
Writes ``reports/v18_frozen_1_7.json`` and ``reports/v18_frozen_1_7_scores.csv`` (no URL text). Never replaced.

Usage from the project folder:  .venv\\Scripts\\python.exe -I scripts\\freeze_release_v17.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

import score_baseline_v16 as v16  # noqa: E402  (the scoring of an archived release)

from phishguard import config, data, holdout_v17, reporting  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402

RELEASE = "1.7"
REPORT = config.REPORTS_DIR / "v18_frozen_1_7.json"
SCORES = config.REPORTS_DIR / "v18_frozen_1_7_scores.csv"


def main() -> int:
    if REPORT.exists() or SCORES.exists():
        raise SystemExit("the verdicts of 1.7 are frozen already; they are never replaced")
    path = config.PROCESSED_DIR / holdout_v17.FILENAME
    if sha256_file(path) != holdout_v17.SHA256:
        raise SystemExit(f"{path.name} is not the frozen set G")
    partial = SCORES.with_suffix(".partial")
    about = v16.score_archived(RELEASE, {"G": path}, partial)
    if not about["code"] == about["model"] == RELEASE:
        raise SystemExit(f"the archive holds {about}")
    scores, table = pd.read_csv(partial), data.load_table(path.stem)
    entry = {"file": path.name, "sha256": holdout_v17.SHA256, "rows": len(table), "all": v16.counts(scores),
             "parts": {part: v16.counts(scores[(table["part"] == part).to_numpy()]) for part in sorted(table["part"].unique())}}
    report = {"model_version": RELEASE, "model_sha256": about["model_sha256"], "threshold": about["threshold"], "threshold_low": about["threshold_low"],
              "scored_with": "the archived source of 1.7, with its list of names", "sets": {"G": entry}}
    REPORT.write_text(json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n")
    partial.replace(SCORES)
    print(json.dumps(report["sets"]["G"]["parts"], indent=None))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
