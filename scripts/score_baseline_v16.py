"""Score the released version 1.5 once on the three sets of v1.6, before any v1.6 model exists.

The live code already reads lure names by the rule of v1.6 (decision D-127), so 1.5 runs from the archive: its own
source and its own model in a process of their own (``scripts/rollback_check.py`` unpacks them). Writes
``reports/v16_baseline.json`` and the row-level scores without any URL text (``reports/v16_baseline_scores.csv``),
which the final comparison pairs with the scores of model 1.6. An existing baseline is never replaced.

Usage from the project folder:  .venv\\Scripts\\python.exe -I scripts\\score_baseline_v16.py
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rollback_check  # noqa: E402

from phishguard import config, data, holdout_v16, reporting  # noqa: E402
from phishguard.evaluate import ranking_metrics  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402

RELEASE = "1.5"
REPORT = config.REPORTS_DIR / "v16_baseline.json"
SCORES = config.REPORTS_DIR / "v16_baseline_scores.csv"
PINS = {"F": (holdout_v16.FILENAME, "HOLDOUT_V16_SHA256"), "N": (holdout_v16.SITES_FILENAME, "DISTRUSTED_SITES_V16_SHA256"), "L": (holdout_v16.LURES_FILENAME, "LURE_NAMES_V16_SHA256")}
#: What the counts of a set are split by.
PARTS = {"F": (), "N": ("part",), "L": ("kind", "behind")}
LEVELS = ("High", "Medium", "Low")

#: Runs inside the unpacked release: every ``phishguard`` module that it imports is the archived one.
_WORKER = r"""
import json, sys
from pathlib import Path

root, out = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(root / "src"))
import pandas as pd
import phishguard
from phishguard import config, features, model

assert Path(phishguard.__file__).resolve().is_relative_to(root.resolve()), "the live package was imported, not the archived one"
trained, metadata = model.load_model(root / "models")
parts = []
for argument in sys.argv[3:]:
    name, _, path = argument.partition("=")
    table = pd.read_csv(path, dtype={"url": str}, keep_default_na=False, na_filter=False, encoding="utf-8")
    frame = pd.concat([table[["url"]], features.build_feature_frame(table["url"].tolist(), trained.popular)], axis=1)
    probabilities = trained.probabilities(frame)
    parts.append(pd.DataFrame({"set": name, "row": range(len(table)), "label": table["label"].astype(int), "probability": [repr(float(value)) for value in probabilities],
                               "risk_level": trained.risk_levels(probabilities, frame)}))
pd.concat(parts, ignore_index=True).to_csv(out, index=False, encoding="utf-8", lineterminator="\n")
print(json.dumps({"code": config.MODEL_VERSION, "model": metadata["model_version"], "model_sha256": metadata["model_sha256"], "threshold": trained.threshold, "threshold_low": trained.threshold_low}))
"""


def score_archived(release: str, sets: dict[str, Path], out: Path) -> dict:
    """Scores and levels of an archived release on tables, written to ``out``; returns what the release says it is."""
    rollback_check.use(release)
    root = rollback_check.unpack()
    try:
        done = subprocess.run([sys.executable, "-I", "-W", "ignore", "-c", _WORKER, str(root), str(out), *(f"{name}={path}" for name, path in sets.items())],
                              capture_output=True, text=True, encoding="utf-8", cwd=root, check=False)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    if done.returncode != 0:
        raise RuntimeError(f"the archived code of {release} did not run:\n{done.stderr[-2000:]}")
    return json.loads(done.stdout.strip().splitlines()[-1])


def counts(rows: pd.DataFrame) -> dict:
    """Rows and risk levels of each class."""
    return {kind: {"rows": int(len(part)), **{level: int((part["risk_level"] == level).sum()) for level in LEVELS}}
            for label, kind in ((0, "legitimate"), (1, "phishing")) if len(part := rows[rows["label"] == label])}


def main() -> int:
    if REPORT.exists() or SCORES.exists():
        raise SystemExit("the baseline of v1.6 exists already; it is scored once and never replaced")
    if json.loads((config.MODELS_DIR / config.METADATA_FILENAME).read_text(encoding="utf-8"))["model_version"] != RELEASE:
        raise SystemExit("a newer model is live: the baseline has to be scored before one exists")
    sets = {}
    for name, (filename, pin) in PINS.items():
        path = config.PROCESSED_DIR / filename
        if not getattr(config, pin) or sha256_file(path) != getattr(config, pin):
            raise SystemExit(f"{filename} is not frozen (config.{pin})")
        sets[name] = path
    partial = SCORES.with_suffix(".partial")
    about = score_archived(RELEASE, sets, partial)
    if not about["code"] == about["model"] == RELEASE:
        raise SystemExit(f"the archive holds {about}")
    scores = pd.read_csv(partial)
    report: dict = {"model_version": RELEASE, "model_sha256": about["model_sha256"], "threshold": about["threshold"], "threshold_low": about["threshold_low"], "scored_with": "the archived source of 1.5", "sets": {}}
    for name, path in sets.items():
        table, rows = data.load_table(path.stem), scores[scores["set"] == name].reset_index(drop=True)
        entry: dict = {"file": path.name, "sha256": getattr(config, PINS[name][1]), "rows": len(table), "all": counts(rows)}
        if PARTS[name]:
            keys = table[list(PARTS[name])].agg(", ".join, axis=1)
            entry["parts"] = {key: counts(rows[(keys == key).to_numpy()]) for key in sorted(keys.unique())}
        if name == "F":
            entry["ranking"] = ranking_metrics(rows["label"].to_numpy(), rows["probability"].to_numpy())
        report["sets"][name] = entry
    REPORT.write_text(json.dumps(reporting.to_jsonable(report), indent=2), encoding="utf-8", newline="\n")
    partial.replace(SCORES)
    print(json.dumps(report["sets"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
