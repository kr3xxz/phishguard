"""Freeze the v1.1 scores on every evaluation set of v1.2 (run once, before any model change).

v1.2 changes the data, the features and the threshold rule, so model 1.1 cannot be scored again
later under the new code. This script scores the saved model 1.1 on the five targeted sets, the
challenge set, the validation split, the long-tail validation set (the hold-out of v1.1), the test
split (a third look, for continuity only) and the fresh hold-out of v1.2. It writes the full result
to ``reports/v11_baseline_scorecard.json`` and the numbers that the targets and tables of v1.2 need,
with the SHA-256 of every set and the trade-off curve of model 1.1 on the new hold-out, to
``tests/fixtures/v11_baseline.json``.

No row of the new hold-out is listed: the baseline holds totals, slices and the curve, never a URL.
The script refuses to run for any other model version, for sets that are not frozen yet, and never
overwrites an existing baseline.

Usage:  .venv\\Scripts\\python.exe -I scripts\\freeze_baseline_v12.py
"""

from __future__ import annotations

import json
import sys
from datetime import date

from phishguard import config, holdout, model, scorecard, scorecard_v12
from phishguard.integrity import sha256_file


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    if config.BASELINE_V11_PATH.exists():
        print(f"{config.BASELINE_V11_PATH.name} already exists; the baseline is frozen and is not overwritten")
        return 1
    _, metadata = model.load_model()
    if metadata.get("model_version") != "1.1":
        print(f"the saved model is version {metadata.get('model_version')!r}, not 1.1; nothing was written")
        return 1
    holdout_path = config.PROCESSED_DIR / holdout.HOLDOUT_V12_FILENAME
    sets = {**config.TARGETED_SETS, **config.TARGETED_SETS_V12}
    frozen_sets = {**config.TARGETED_SHA256, **config.TARGETED_V12_SHA256}
    not_frozen = [name for name, path in sets.items() if frozen_sets.get(name) != sha256_file(path)]
    if not config.HOLDOUT_V12_SHA256 or sha256_file(holdout_path) != config.HOLDOUT_V12_SHA256:
        not_frozen.append(holdout.HOLDOUT_V12_FILENAME)
    if not_frozen:
        print(f"not frozen yet (pin the SHA-256 in config.py first): {', '.join(not_frozen)}; nothing was written")
        return 1

    card = scorecard_v12.collect(with_holdout=True, with_test=True, holdout_errors=False)
    scorecard.write(card, "v11_baseline_scorecard")
    frozen = scorecard_v12.summary(card)
    frozen["frozen_on"] = date.today().isoformat()
    frozen["thresholds"] = {"high": metadata["threshold"], "medium": metadata["threshold_low"]}
    frozen["sets_sha256"] = {
        **{name: sha256_file(path) for name, path in sets.items()},
        "challenge": sha256_file(config.CHALLENGE_PATH),
        "long_tail_validation": sha256_file(config.PROCESSED_DIR / holdout.HOLDOUT_FILENAME),
        "holdout": sha256_file(holdout_path),
    }
    config.BASELINE_V11_PATH.write_text(json.dumps(frozen, indent=2), encoding="utf-8", newline="\n")

    print(f"model 1.1 {frozen['model_sha256'][:16]}..., thresholds {frozen['thresholds']}")
    for name, entry in frozen["targeted"].items():
        print(f"{name}: {entry['rows']} rows | High {entry['high']} ({entry['share_high']:.2%}) | "
              f"Medium {entry['medium']} | Low {entry['low']} | Medium or High {entry['share_medium_or_high']:.2%}")
    print(f"challenge: {frozen['challenge']['correct']}/{frozen['challenge']['rows']}")
    for name in scorecard_v12.LABELLED_SETS:
        entry = frozen[name]
        print(f"{name}: {entry['rows']} rows | PR-AUC {entry['pr_auc']:.4f} | ROC-AUC {entry['roc_auc']:.4f} | "
              f"recall {entry['recall']:.2%} | precision {entry['precision']:.2%} | FPR {entry['fpr']:.2%} | "
              f"Medium or High: recall {entry['recall_medium_or_high']:.2%}, FPR {entry['fpr_medium_or_high']:.2%}")
    new = frozen["holdout"]
    print(f"new hold-out, crawled home pages flagged: {new['home_pages']['flagged']} of {new['home_pages']['rows']} "
          f"({new['home_pages']['rate']:.2%})")
    curve = new["tradeoff"]
    for limit in (0.01, 0.02, 0.025, 0.03):
        allowed = int(limit * curve["legitimate"])
        print(f"new hold-out, recall of model 1.1 with at most {allowed} false alarms ({limit:.1%}): "
              f"{scorecard_v12.recall_at_false_positives(curve, allowed):.2%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
