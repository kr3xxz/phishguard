"""Rollback check: can releases 1.2 to 1.7 still be run as they were released?

The models are archived with their source code (``models/archive/source_<release>.zip``, decision
D-083). For each release this script unpacks the archived source into ``scratch/rollback-<release>/``,
loads the archived model with that code in a separate Python process, scores a table and compares every
row with the verdicts that were frozen while the release was live: 1.2 on the hold-out of v1.3
(``tests/fixtures/v12_baseline_scores.csv``), 1.3 on the December set of v1.4
(``reports/v14_december_baseline_scores.csv``), 1.4 on the set that decides on v1.5
(``reports/v15_baseline_scores.csv``, the rows of set E), 1.5 on the three sets of v1.6
(``reports/v16_baseline_scores.csv``), 1.6 on set G of v1.7 (``reports/v17_baseline_scores.csv``), 1.7 on set G as well
(``reports/v18_frozen_1_7_scores.csv``, scored from its archive by ``scripts/freeze_release_v17.py``).

It learns nothing new about any table: the frozen verdicts are those of the same model, and
only the number of reproduced rows is printed. Nothing is fetched. The unpacked copy is removed at
the end.

Usage:  .venv\\Scripts\\python.exe -I scripts\\rollback_check.py
Exit code 0 when every verdict is reproduced, 1 otherwise, 2 when the archive is missing.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

from phishguard import config
from phishguard.integrity import sha256_file

ARCHIVE = config.MODELS_DIR / "archive"
RELEASE = "1.2"
WORK_DIR = config.PROJECT_ROOT / "scratch" / f"rollback-{RELEASE}"
#: What each release was frozen on: the tables, by the name of the set in the verdicts, and the verdicts.
FROZEN = {
    "1.2": ({"": "holdout_v13.csv"}, config.BASELINE_V12_SCORES_PATH),
    "1.3": ({"": "holdout_v14_december.csv"}, config.REPORTS_DIR / "v14_december_baseline_scores.csv"),
    "1.4": ({"E": "holdout_v15.csv"}, config.REPORTS_DIR / "v15_baseline_scores.csv"),
    "1.5": ({"F": "holdout_v16.csv", "N": "distrusted_endings_v16.csv", "L": "lure_names_v16.csv"}, config.REPORTS_DIR / "v16_baseline_scores.csv"),
    "1.6": ({"G": "holdout_v17.csv"}, config.REPORTS_DIR / "v17_baseline_scores.csv"),
    "1.7": ({"G": "holdout_v17.csv"}, config.REPORTS_DIR / "v18_frozen_1_7_scores.csv"),
}
#: The report that names the model a release was frozen with.
FROZEN_WITH = {"1.3": "v14_december_baseline.json", "1.4": "v15_baseline.json", "1.5": "v16_baseline.json", "1.6": "v17_baseline.json", "1.7": "v18_frozen_1_7.json"}


def use(release: str) -> None:
    """Point the script at one release."""
    global RELEASE, WORK_DIR
    RELEASE, WORK_DIR = release, config.PROJECT_ROOT / "scratch" / f"rollback-{release}"

#: Runs inside the unpacked copy: every ``phishguard`` module it imports is the archived one.
_WORKER = r"""
import json, sys
from pathlib import Path

root, frozen = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(root / "src"))
import numpy as np
import pandas as pd
import phishguard
from phishguard import config, features, model

assert Path(phishguard.__file__).resolve().is_relative_to(root.resolve()), "the live package was imported, not the archived one"
trained, metadata = model.load_model(root / "models")  # verifies the hashes of the model and of its list
verdicts = pd.read_csv(frozen, encoding="utf-8")
rows = scored = same = 0
largest = 0.0
for argument in sys.argv[3:]:  # <name of the set>=<table>
    name, _, table = argument.partition("=")
    urls = pd.read_csv(table, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["url"].tolist()
    frame = pd.concat([pd.DataFrame({"url": urls}), features.build_feature_frame(urls, trained.popular)], axis=1)
    probabilities = trained.probabilities(frame)
    if hasattr(trained, "risk_levels"):  # since 1.5: a look-alike is never Low
        levels = np.asarray(trained.risk_levels(probabilities, frame))
    else:
        levels = np.where(probabilities >= trained.threshold, "High", np.where(probabilities >= trained.threshold_low, "Medium", "Low"))
    kept = verdicts[verdicts["set"] == name].reset_index(drop=True) if name else verdicts
    rows, scored = rows + len(kept), scored + len(probabilities)
    if len(kept) == len(probabilities):
        same += int((levels == kept["risk_level"].to_numpy()).sum())
        largest = max(largest, float(np.abs(probabilities - kept["probability"].to_numpy()).max()))
print(json.dumps({
    "code_version": config.MODEL_VERSION, "package_version": phishguard.__version__, "model_version": metadata["model_version"],
    "model_sha256": metadata["model_sha256"], "rows": rows, "same_level": same, "largest_difference": largest, "rows_scored": scored,
}))
"""


def unpack() -> Path:
    """The archived source and model of the release, as a project of their own under ``scratch/``."""
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)  # a copy that an earlier run of this script left behind
    WORK_DIR.mkdir(parents=True)
    with zipfile.ZipFile(ARCHIVE / f"source_{RELEASE}.zip") as packed:
        packed.extractall(WORK_DIR)
    models = WORK_DIR / "models"
    models.mkdir(exist_ok=True)
    shutil.copyfile(ARCHIVE / f"phishguard_model_{RELEASE}.joblib", models / config.MODEL_FILENAME)
    shutil.copyfile(ARCHIVE / f"metadata_{RELEASE}.json", models / config.METADATA_FILENAME)
    # the list of widely used domains belongs to a model (its hash is in the metadata, and the
    # archived loader verifies it); it has not changed since v1.1
    shutil.copyfile(config.REFERENCE_PATH, models / config.REFERENCE_PATH.name)
    # since v1.7 a model can carry a list of names (metadata.json: known_names), which the archived loader looks
    # for next to the model; it lies in bundled/, which the source archive does not hold
    record = json.loads((models / config.METADATA_FILENAME).read_text(encoding="utf-8")).get("known_names")
    if record:
        source = config.BUNDLED_DIR / Path(record["file"]).name
        if not source.is_file() or sha256_file(source) != record["sha256"]:
            shutil.rmtree(WORK_DIR, ignore_errors=True)
            raise ValueError(f"the list of known names {source.name} is missing or is not the one that release {RELEASE} was saved with")
        shutil.copyfile(source, models / source.name)
    return WORK_DIR


def run(log=print) -> dict:
    """Unpack, score with the archived code, compare with the frozen verdicts. Returns the report."""
    tables, verdicts = FROZEN[RELEASE]
    root = unpack()
    try:
        done = subprocess.run(
            [sys.executable, "-I", "-W", "ignore", "-c", _WORKER, str(root), str(verdicts), *(f"{name}={config.PROCESSED_DIR / filename}" for name, filename in tables.items())],
            capture_output=True, text=True, encoding="utf-8", cwd=root, check=False,
        )
    finally:
        shutil.rmtree(root, ignore_errors=True)
    if done.returncode != 0:
        raise RuntimeError(f"the archived code of {RELEASE} did not run:\n{done.stderr[-2000:]}")
    report = json.loads(done.stdout.strip().splitlines()[-1])
    report["reproduced"] = (
        report["rows"] == report["rows_scored"] == report["same_level"] and report["largest_difference"] < 1e-9
        and report["code_version"] == report["model_version"] == RELEASE
    )
    log(f"release {RELEASE} from the archive: code {report['package_version']}, model {report['model_sha256'][:12]}..., "
        f"{report['same_level']:,} of {report['rows']:,} frozen verdicts reproduced, largest difference in probability "
        f"{report['largest_difference']:.1e}")
    return report


def check(release: str) -> int:
    """0 when every frozen verdict of a release is reproduced, 1 otherwise, 2 when there is no archive of it."""
    use(release)
    needed = [ARCHIVE / f"source_{RELEASE}.zip", ARCHIVE / f"phishguard_model_{RELEASE}.joblib", ARCHIVE / f"metadata_{RELEASE}.json"]
    missing = [path.name for path in needed if not path.is_file()]
    if missing:
        print(f"no archive of release {RELEASE} here ({', '.join(missing)} missing): a rebuilt copy has none")
        return 2
    if RELEASE == "1.2":
        frozen_with = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))["model_sha256"]
        if sha256_file(config.BASELINE_V12_SCORES_PATH) != config.BASELINE_V12_SCORES_SHA256:
            print("the frozen verdicts are not the frozen file")
            return 1
    else:
        frozen_with = json.loads((config.REPORTS_DIR / FROZEN_WITH[RELEASE]).read_text(encoding="utf-8"))["model_sha256"]
    if sha256_file(needed[1]) != frozen_with:
        print("the archived model is not the model the baseline was frozen with")
        return 1
    report = run()
    print(f"PASS: release {RELEASE} runs from the archive as it was released" if report["reproduced"] else "FAIL: the archive does not reproduce the frozen verdicts")
    return 0 if report["reproduced"] else 1


def main() -> int:
    results = [check(release) for release in FROZEN]
    return max((result for result in results if result != 2), default=2)


if __name__ == "__main__":
    raise SystemExit(main())
