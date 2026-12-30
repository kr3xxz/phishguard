"""Score the released model 1.3 once on the December set, before any v1.4 model exists.

Writes ``reports/v14_december_baseline.json`` and the row-level scores without URL text
(``reports/v14_december_baseline_scores.csv``), which the final comparison pairs with the scores of
model 1.4. An existing baseline is never replaced.

Usage from the project folder:  .venv\\Scripts\\python.exe -I scripts\\score_baseline_december.py
"""

from __future__ import annotations

import csv
import json

from phishguard import config, data, holdout, holdout_december, model, reporting, scorecard, scorecard_v13
from phishguard.integrity import sha256_file

REPORT = config.REPORTS_DIR / "v14_december_baseline.json"
SCORES = config.REPORTS_DIR / "v14_december_baseline_scores.csv"


def main() -> int:
    if REPORT.exists() or SCORES.exists():
        raise SystemExit("the December baseline exists already; it is scored once and never replaced")
    path = config.PROCESSED_DIR / holdout_december.FILENAME
    if not config.HOLDOUT_DECEMBER_SHA256 or sha256_file(path) != config.HOLDOUT_DECEMBER_SHA256:
        raise SystemExit("the December set is not frozen (config.HOLDOUT_DECEMBER_SHA256)")
    trained, metadata = model.load_model(config.MODELS_DIR)
    if metadata["model_version"] != "1.3":
        raise SystemExit(f"the baseline is model 1.3, not {metadata['model_version']}")
    table = holdout.load_holdout(filename=holdout_december.FILENAME)
    frame = scorecard.feature_frame_for(table, config.MODELS_DIR)
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    report = scorecard.score_frame(frame, config.MODELS_DIR, data.load_tranco(config.RAW_DIR / tranco.filename), popular=trained.popular)
    probabilities = trained.probabilities(frame)
    levels = [trained.risk_level(value) for value in probabilities]
    late = holdout_december.new_since_october(table)
    report.update(
        holdout_file=holdout_december.FILENAME, holdout_sha256=config.HOLDOUT_DECEMBER_SHA256,
        recipe_sha256=scorecard_v13.recipe_fingerprint(config.MODELS_DIR),
        phishing_first_listed_after_october={"rows": int(late.sum()), "high": int((late & (probabilities >= trained.threshold)).sum())},
    )
    REPORT.write_text(json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n")
    with open(SCORES, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(("row", "label", "probability", "risk_level"))
        writer.writerows((row, int(label), repr(float(value)), level) for row, (label, value, level) in enumerate(zip(table["label"], probabilities, levels, strict=True)))
    at = report["operating"]
    print(f"[evaluate] model 1.3 on December: PR-AUC {report['ranking']['pr_auc']:.4f}; legitimate at High {at['fp']} of {at['fp'] + at['tn']} ({at['fpr']:.2%}); "
          f"phishing at High {at['tp']} of {at['tp'] + at['fn']} ({at['recall']:.2%})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
