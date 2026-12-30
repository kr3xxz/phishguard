"""Score the released version 1.6 once on set G of v1.7, before any v1.7 model exists.

1.6 runs from the archive: its own source and its own model in a process of their own (``scripts/rollback_check.py``
unpacks them), so nothing that 1.7 changes in the live code can reach the baseline. Writes ``reports/v17_baseline.json``
and the row-level scores without any URL text (``reports/v17_baseline_scores.csv``), which the final comparison pairs
with the scores of 1.7 and with which the rollback check puts 1.6 back. An existing baseline is never replaced.

Usage from the project folder:  .venv\\Scripts\\python.exe -I scripts\\score_baseline_v17.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

import score_baseline_v16 as v16  # noqa: E402  (the scoring of an archived release)

from phishguard import config, data, holdout_v17, reporting  # noqa: E402
from phishguard.evaluate import ranking_metrics  # noqa: E402
from phishguard.features import read_host  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402

RELEASE = "1.6"
REPORT = config.REPORTS_DIR / "v17_baseline.json"
SCORES = config.REPORTS_DIR / "v17_baseline_scores.csv"


def main() -> int:
    if REPORT.exists() or SCORES.exists():
        raise SystemExit("the baseline of v1.7 exists already; it is scored once and never replaced")
    if json.loads((config.MODELS_DIR / config.METADATA_FILENAME).read_text(encoding="utf-8"))["model_version"] != RELEASE:
        raise SystemExit("a newer model is live: the baseline has to be scored before one exists")
    path = config.PROCESSED_DIR / holdout_v17.FILENAME
    if not holdout_v17.SHA256 or sha256_file(path) != holdout_v17.SHA256:
        raise SystemExit(f"{path.name} is not frozen (holdout_v17.SHA256)")
    partial = SCORES.with_suffix(".partial")
    about = v16.score_archived(RELEASE, {"G": path}, partial)
    if not about["code"] == about["model"] == RELEASE:
        raise SystemExit(f"the archive holds {about}")
    scores = pd.read_csv(partial)
    table = data.load_table(path.stem)
    under = table["domain"].map(lambda domain: read_host(domain)[2] in config.DISTRUSTED_ENDINGS).to_numpy()
    entry: dict = {"file": path.name, "sha256": holdout_v17.SHA256, "rows": len(table), "all": v16.counts(scores)}
    entry["parts"] = {part: v16.counts(scores[(table["part"] == part).to_numpy()]) for part in sorted(table["part"].unique())}
    entry["phishing_under_the_143_endings"] = v16.counts(scores[((table["part"] == "phishing").to_numpy()) & under])
    entry["ranking"] = ranking_metrics(scores["label"].to_numpy(), scores["probability"].to_numpy())
    report = {"model_version": RELEASE, "model_sha256": about["model_sha256"], "threshold": about["threshold"], "threshold_low": about["threshold_low"],
              "scored_with": "the archived source of 1.6", "sets": {"G": entry}}
    REPORT.write_text(json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n")
    partial.replace(SCORES)
    print(json.dumps(report["sets"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
