"""How sure are the three differences between model 1.3 and model 1.2 on the fresh hold-out of v1.3?

Targets 3 to 5 of the v1.3 brief compare the two releases on the same 12,000 rows: PR-AUC, recall
at an equal number of false alarms, and the share of legitimate URLs on a host with a subdomain
that is flagged. The final model shows next to nothing on the validation data for any of the three,
so the targets ask for "not worse than v1.2" and a difference of the size of chance decides them.
This script says how large chance is: a paired bootstrap over the rows of the hold-out
(``scorecard_v13.paired_intervals``: the same resampled rows for both models, 2,000 resamples, a
seed that was written into the plan of Phase D before the hold-out was scored).

The intervals stand next to the verdicts of the target table and never replace them: a target that
fails by a hair has failed.

Model 1.2 cannot be scored by the live code any more; its probabilities and verdicts on these rows
were frozen while it was the live release (``tests/fixtures/v12_baseline_scores.csv``). The script
refuses to run before ``phishguard evaluate`` has put the saved model on the record of the hold-out:
it must never be the first look. Nothing is tuned here and nothing is printed about a single row.

Writes reports/v13_holdout_intervals.json.

Usage:  .venv\\Scripts\\python.exe -I scripts\\holdout_intervals_v13.py
"""

from __future__ import annotations

import json

import pandas as pd

from phishguard import config, data, model, scorecard_v13
from phishguard.integrity import sha256_file


def main() -> int:
    trained, metadata = model.load_model()
    known = {sha for use in scorecard_v13.holdout_uses() for sha in (use["model_sha256"], *use.get("rebuilt_as", []))}
    if metadata["model_sha256"] not in known:
        print("the saved model is not on the record of the hold-out: run `phishguard evaluate` first; nothing was scored")
        return 1
    if sha256_file(config.BASELINE_V12_SCORES_PATH) != config.BASELINE_V12_SCORES_SHA256:
        print("the frozen verdicts of model 1.2 are not the frozen file; nothing was scored")
        return 1

    frame = data.load_feature_frame("holdout_v13", popular=trained.popular)
    frozen = pd.read_csv(config.BASELINE_V12_SCORES_PATH, encoding="utf-8")
    if len(frozen) != len(frame):
        print("the frozen verdicts do not belong to this table; nothing was written")
        return 1
    labels = frame["label"].to_numpy()
    new = trained.probabilities(frame)
    intervals = scorecard_v13.paired_intervals(
        labels, new, frozen["probability"].to_numpy(), new >= trained.threshold, (frozen["risk_level"] == "High").to_numpy(),
        (frame["n_subdomains"] > 0).to_numpy(),
    )
    report = {
        "model_sha256": metadata["model_sha256"],
        "baseline_model_sha256": json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))["model_sha256"],
        "rows": int(len(frame)), "resamples": scorecard_v13.INTERVAL_RESAMPLES, "seed": scorecard_v13.INTERVAL_SEED,
        "method": "paired bootstrap over the rows of the hold-out, 95% percentile interval",
        "differences": intervals,
    }
    path = config.REPORTS_DIR / scorecard_v13.INTERVALS_FILENAME
    path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"model 1.3 against model 1.2 on the {len(frame):,} rows of the hold-out "
          f"({report['resamples']:,} paired resamples, seed {report['seed']}):")
    titles = {
        "pr_auc": ("PR-AUC", 1, 4, ""),
        "recall_at_equal_false_alarms": ("recall at an equal number of false alarms", 100, 2, " points"),
        "flagged_share_of_hosts_with_a_subdomain": ("flagged legitimate hosts with a subdomain, 1.2 minus 1.3", 100, 2, " points"),
    }
    for name, (title, scale, digits, unit) in titles.items():
        entry = intervals[name]
        print(f"  {title}: {scale * entry['difference']:+.{digits}f}{unit}, 95% interval {scale * entry['low']:+.{digits}f} to "
              f"{scale * entry['high']:+.{digits}f}; above zero in {entry['share_of_resamples_above_zero']:.0%} of the resamples")
    print(f"written to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
