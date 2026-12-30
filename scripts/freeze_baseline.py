"""Freeze the v1.0 scores on every evaluation set of v1.1 (run once, before any model change).

v1.1 changes the data and the features, so the v1.0 model cannot be scored again later under the new
code. This script scores the saved v1.0 model on the three targeted sets, the challenge set,
validation, the test split (its second use, for comparison only) and the fresh hold-out, writes the
full result to ``reports/v10_baseline_scorecard.json`` and the headline numbers, with the SHA-256 of
every set, to ``tests/fixtures/v10_baseline.json``. It refuses to run for any other model version and
never overwrites an existing baseline.

Usage:  .venv\\Scripts\\python.exe -I scripts\\freeze_baseline.py
"""

from __future__ import annotations

import json
import sys
from datetime import date

from phishguard import config, holdout, model, scorecard
from phishguard.integrity import sha256_file


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    if config.BASELINE_V10_PATH.exists():
        print(f"{config.BASELINE_V10_PATH.name} already exists; the baseline is frozen and is not overwritten")
        return 1
    _, metadata = model.load_model()
    if metadata.get("model_version") != "1.0":
        print(f"the saved model is version {metadata.get('model_version')!r}, not 1.0; nothing was written")
        return 1

    card = scorecard.collect(with_holdout=True, with_test=True)
    scorecard.write(card, "v10_baseline_scorecard")
    frozen = scorecard.summary(card)
    frozen["frozen_on"] = date.today().isoformat()
    frozen["thresholds"] = {"high": metadata["threshold"], "medium": metadata["threshold_low"]}
    frozen["sets_sha256"] = {
        **{name: sha256_file(path) for name, path in config.TARGETED_SETS.items()},
        "challenge": sha256_file(config.CHALLENGE_PATH),
        "holdout": sha256_file(config.PROCESSED_DIR / holdout.HOLDOUT_FILENAME),
    }
    config.BASELINE_V10_PATH.write_text(json.dumps(frozen, indent=2), encoding="utf-8", newline="\n")

    print(f"v1.0 model {frozen['model_sha256'][:16]}..., thresholds {frozen['thresholds']}")
    for name, entry in frozen["targeted"].items():
        print(f"{name}: {entry['rows']} rows | High {entry['high']} ({entry['share_high']:.2%}) | "
              f"Medium {entry['medium']} | Low {entry['low']} | Medium or High {entry['share_medium_or_high']:.2%}")
    print(f"challenge: {frozen['challenge']['correct']}/{frozen['challenge']['rows']}")
    for name in ("validation", "test", "holdout"):
        entry = frozen[name]
        print(f"{name}: {entry['rows']} rows | PR-AUC {entry['pr_auc']:.4f} | ROC-AUC {entry['roc_auc']:.4f} | "
              f"recall {entry['recall']:.2%} | precision {entry['precision']:.2%} | FPR {entry['fpr']:.2%}")
        for slice_name, part in (entry["popularity"] or {}).items():
            rate = "n/a" if part["rate"] is None else f"{part['rate']:.2%}"
            print(f"    {slice_name}: {part['flagged']}/{part['rows']} flagged ({rate})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
