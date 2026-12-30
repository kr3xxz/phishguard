"""Archive the live release: model, metadata, source code and reports, before the next one changes them.

    .venv\\Scripts\\python.exe -I scripts\\archive_release.py

Writes ``models/archive/phishguard_model_<release>.joblib``, ``metadata_<release>.json``,
``source_<release>.zip`` (``src/phishguard``, ``scripts``, ``pyproject.toml``, ``requirements.txt``) and
``reports/archive/v<release>/``. A model can only be run with the source it was trained with (decision
D-083), so both are kept together. Run it when a release is closed and before any file of the next one is
edited: the source of 1.4 had to be rebuilt afterwards by undoing edits, because this step came too late.

Nothing is ever overwritten: when any part of the archive exists already, the script stops without
writing. The zip holds the same bytes whenever it is written (fixed dates, sorted names).
"""

from __future__ import annotations

import json
import shutil
import sys
import zipfile
from pathlib import Path

import phishguard
from phishguard import config
from phishguard.integrity import sha256_file

ROOT = config.PROJECT_ROOT
ARCHIVE = config.MODELS_DIR / "archive"
#: The date written into the zip for every file, so that the archive does not depend on the clock.
FIXED_DATE = (2026, 1, 1, 0, 0, 0)


def source_files() -> list[Path]:
    """Every file that is needed to run or to retrain the release, sorted by its path."""
    found = [ROOT / "pyproject.toml", ROOT / "requirements.txt"]
    for folder in ("src/phishguard", "scripts"):
        found += [p for p in (ROOT / folder).rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"]
    return sorted(found, key=lambda p: p.relative_to(ROOT).as_posix())


def main() -> int:
    live = json.loads((config.MODELS_DIR / config.METADATA_FILENAME).read_text(encoding="utf-8"))
    release = live["model_version"]
    if not phishguard.__version__.startswith(release + ".") or config.MODEL_VERSION != release:
        print(f"the model is {release}, the code says {config.MODEL_VERSION} (package {phishguard.__version__}): the next release has begun, nothing was written")
        return 1
    if sha256_file(config.MODELS_DIR / config.MODEL_FILENAME) != live["model_sha256"]:
        print("the live model file is not the one its metadata describe, nothing was written")
        return 1
    copies = {config.MODELS_DIR / config.MODEL_FILENAME: ARCHIVE / f"phishguard_model_{release}.joblib",
              config.MODELS_DIR / config.METADATA_FILENAME: ARCHIVE / f"metadata_{release}.json"}
    source_zip, reports = ARCHIVE / f"source_{release}.zip", config.REPORTS_DIR / "archive" / f"v{release}"
    existing = [p.relative_to(ROOT).as_posix() for p in (*copies.values(), source_zip, reports) if p.exists()]
    if existing:
        print(f"release {release} is archived already ({', '.join(existing)}), nothing was written")
        return 1

    ARCHIVE.mkdir(parents=True, exist_ok=True)
    for source, target in copies.items():
        shutil.copy2(source, target)
        print(f"{target.relative_to(ROOT).as_posix()}: {target.stat().st_size:,} bytes, SHA-256 {sha256_file(target)}")
    members = source_files()
    with zipfile.ZipFile(source_zip, "w", zipfile.ZIP_DEFLATED) as packed:
        for path in members:
            info = zipfile.ZipInfo(path.relative_to(ROOT).as_posix(), date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            packed.writestr(info, path.read_bytes())
    print(f"{source_zip.relative_to(ROOT).as_posix()}: {len(members)} files, {source_zip.stat().st_size:,} bytes, SHA-256 {sha256_file(source_zip)}")
    copied = 0
    for path in sorted(config.REPORTS_DIR.rglob("*")):
        inside = path.relative_to(config.REPORTS_DIR)
        if path.is_file() and inside.parts[0] != "archive":
            target = reports / inside
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
            copied += 1
    print(f"{reports.relative_to(ROOT).as_posix()}: {copied} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
