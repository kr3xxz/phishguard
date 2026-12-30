"""Freeze the v1.2 scores on every evaluation set of v1.3 (run once, before any model change).

v1.3 changes the data, the features and the lists, so model 1.2 cannot be scored again later under
the new code. This script scores the saved model 1.2 on the seven targeted sets, the challenge set,
the validation split, both long-tail validation sets (the hold-outs of v1.1 and v1.2, the second
with the model's trade-off curve), the test split (a fourth look, for continuity only), the fresh
hold-out of v1.3, and it counts what the hosting list of v1.2 recognises in the newer phishing
file. It writes the full result to ``reports/v12_baseline_scorecard.json`` and the numbers that the
targets and tables of v1.3 need, with the SHA-256 of every set, to ``tests/fixtures/v12_baseline.json``.

No row of the new hold-out is listed and no domain of the newer phishing file is named: the
baseline holds totals, slices and curves. The script refuses to run for any other model version,
for sets that are not frozen yet, and never overwrites an existing baseline.

Usage:  .venv\\Scripts\\python.exe -I scripts\\freeze_baseline_v13.py
"""

from __future__ import annotations

import json
import sys
from datetime import date

from phishguard import config, holdout, model, scorecard, scorecard_v12, scorecard_v13
from phishguard.integrity import sha256_file


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    if config.BASELINE_V12_PATH.exists():
        print(f"{config.BASELINE_V12_PATH.name} already exists; the baseline is frozen and is not overwritten")
        return 1
    _, metadata = model.load_model()
    if metadata.get("model_version") != "1.2":
        print(f"the saved model is version {metadata.get('model_version')!r}, not 1.2; nothing was written")
        return 1
    holdout_path = config.PROCESSED_DIR / holdout.HOLDOUT_V13_FILENAME
    sets = {**config.TARGETED_SETS, **config.TARGETED_SETS_V12, **config.TARGETED_SETS_V13}
    frozen_sets = {**config.TARGETED_SHA256, **config.TARGETED_V12_SHA256, **config.TARGETED_V13_SHA256}
    not_frozen = [name for name, path in sets.items() if frozen_sets.get(name) != sha256_file(path)]
    if not config.HOLDOUT_V13_SHA256 or sha256_file(holdout_path) != config.HOLDOUT_V13_SHA256:
        not_frozen.append(holdout.HOLDOUT_V13_FILENAME)
    if not_frozen:
        print(f"not frozen yet (pin the SHA-256 in config.py first): {', '.join(not_frozen)}; nothing was written")
        return 1

    card = scorecard_v13.collect(with_holdout=True, with_test=True, holdout_errors=False)
    scorecard.write(card, "v12_baseline_scorecard")
    frozen = scorecard_v13.summary(card)
    frozen["frozen_on"] = date.today().isoformat()
    frozen["thresholds"] = {"high": metadata["threshold"], "medium": metadata["threshold_low"]}
    frozen["sets_sha256"] = {
        **{name: sha256_file(path) for name, path in sets.items()},
        "challenge": sha256_file(config.CHALLENGE_PATH),
        "long_tail_validation": sha256_file(config.PROCESSED_DIR / holdout.HOLDOUT_FILENAME),
        "validation_h12": sha256_file(config.PROCESSED_DIR / holdout.HOLDOUT_V12_FILENAME),
        "holdout": sha256_file(holdout_path),
    }
    config.BASELINE_V12_PATH.write_text(json.dumps(frozen, indent=2), encoding="utf-8", newline="\n")

    print(f"model 1.2 {frozen['model_sha256'][:16]}..., thresholds {frozen['thresholds']}")
    for name, entry in frozen["targeted"].items():
        print(f"{name}: {entry['rows']} rows | High {entry['high']} ({entry['share_high']:.2%}) | "
              f"Medium {entry['medium']} | Low {entry['low']} | Medium or High {entry['share_medium_or_high']:.2%}")
        if name in config.TARGETED_SETS_V13:
            for category, part in entry["by_category"].items():
                print(f"    {category}: {part['rows']} rows | High {part['high']} | Medium {part['medium']} | Low {part['low']}")
    print(f"blogspot by kind: {frozen['blogspot_kinds']}")
    print(f"hosting list against the newer phishing file: {frozen['platform_coverage']}")
    print(f"challenge: {frozen['challenge']['correct']}/{frozen['challenge']['rows']}")
    for name in scorecard_v13.LABELLED_SETS:
        entry = frozen[name]
        print(f"{name}: {entry['rows']} rows | PR-AUC {entry['pr_auc']:.4f} | ROC-AUC {entry['roc_auc']:.4f} | "
              f"recall {entry['recall']:.2%} | precision {entry['precision']:.2%} | FPR {entry['fpr']:.2%} "
              f"({entry['confusion']['fp']} false alarms) | Medium or High: recall {entry['recall_medium_or_high']:.2%}, "
              f"FPR {entry['fpr_medium_or_high']:.2%}")
        if name in scorecard_v13.LONG_TAIL_SETS:
            for key in ("home_pages", "crawled_pages", "subdomain"):
                part = entry[key]
                print(f"    legitimate {key}: {part['flagged']} of {part['rows']} flagged ({part['rate']:.2%})")
    curve = frozen["holdout"]["tradeoff"]
    for limit in (0.01, 0.02, 0.025, 0.03):
        allowed = int(limit * curve["legitimate"])
        print(f"new hold-out, recall of model 1.2 with at most {allowed} false alarms ({limit:.1%}): "
              f"{scorecard_v12.recall_at_false_positives(curve, allowed):.2%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
