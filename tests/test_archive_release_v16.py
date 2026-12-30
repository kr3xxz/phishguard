"""``scripts/archive_release.py`` keeps a release before the next one changes it, and never overwrites one (v1.6)."""

from __future__ import annotations

import importlib.util
import json
import zipfile

import pytest

import phishguard
from phishguard import config
from phishguard.integrity import sha256_file


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A small project of its own with one release in it; the script is pointed at it."""
    spec = importlib.util.spec_from_file_location("archive_release", config.PROJECT_ROOT / "scripts" / "archive_release.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    for name, text in {"pyproject.toml": "version", "requirements.txt": "packages", "src/phishguard/b.py": "b", "src/phishguard/a.py": "a", "src/phishguard/__pycache__/a.pyc": "no",
                       "scripts/run_all.ps1": "build", "models/phishguard_model.joblib": "model", "reports/one.md": "one", "reports/figures/two.png": "two", "reports/archive/v1.0/old.md": "old"}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(config, "MODELS_DIR", tmp_path / "models")
    monkeypatch.setattr(config, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(script, "ROOT", tmp_path)
    monkeypatch.setattr(script, "ARCHIVE", tmp_path / "models" / "archive")
    monkeypatch.setattr(config, "MODEL_VERSION", "7.3")
    monkeypatch.setattr(phishguard, "__version__", "7.3.0")
    live = {"model_version": "7.3", "model_sha256": sha256_file(tmp_path / "models" / config.MODEL_FILENAME)}
    (tmp_path / "models" / config.METADATA_FILENAME).write_text(json.dumps(live), encoding="utf-8")
    return tmp_path, script


def _everything(root) -> dict[str, bytes]:
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def test_the_model_its_source_and_its_reports_are_kept_together(project):
    root, script = project
    before = _everything(root)
    assert script.main() == 0
    kept = _everything(root)
    assert {name: kept[name] for name in before} == before  # nothing that was there has changed
    assert kept["models/archive/phishguard_model_7.3.joblib"] == b"model" and kept["models/archive/metadata_7.3.json"] == before["models/metadata.json"]
    assert (kept["reports/archive/v7.3/one.md"], kept["reports/archive/v7.3/figures/two.png"]) == (b"one", b"two")
    assert "reports/archive/v7.3/archive/v1.0/old.md" not in kept  # an archive does not hold the older ones
    with zipfile.ZipFile(root / "models" / "archive" / "source_7.3.zip") as packed:
        assert packed.namelist() == ["pyproject.toml", "requirements.txt", "scripts/run_all.ps1", "src/phishguard/a.py", "src/phishguard/b.py"]
        assert {entry.date_time for entry in packed.infolist()} == {script.FIXED_DATE}


def test_a_release_is_archived_once_and_never_overwritten(project, capsys):
    root, script = project
    assert script.main() == 0
    kept = _everything(root)
    (root / "reports" / "one.md").write_text("changed later", encoding="utf-8")
    assert script.main() == 1 and "archived already" in capsys.readouterr().out
    assert _everything(root) == {**kept, "reports/one.md": b"changed later"}


@pytest.mark.parametrize("change", ["the code is that of the next release", "the package is that of the next release", "another model file"])
def test_nothing_is_written_when_the_code_and_the_model_do_not_belong_together(project, monkeypatch, capsys, change):
    root, script = project
    if change.startswith("the code"):
        monkeypatch.setattr(config, "MODEL_VERSION", "7.4")
    elif change.startswith("the package"):
        monkeypatch.setattr(phishguard, "__version__", "7.4.0")
    else:
        (root / "models" / config.MODEL_FILENAME).write_text("another", encoding="utf-8")
    before = _everything(root)
    assert script.main() == 1 and "nothing was written" in capsys.readouterr().out
    assert _everything(root) == before


@pytest.mark.skipif(not (config.MODELS_DIR / "archive" / "source_1.5.zip").is_file(), reason="no archive here")
@pytest.mark.parametrize("release", ["1.2", "1.3", "1.4", "1.5"])
def test_every_release_that_can_be_put_back_has_its_model_metadata_source_and_reports(release):
    archive = config.MODELS_DIR / "archive"
    metadata = json.loads((archive / f"metadata_{release}.json").read_text(encoding="utf-8"))
    assert metadata["model_version"] == release and sha256_file(archive / f"phishguard_model_{release}.joblib") == metadata["model_sha256"]
    assert zipfile.is_zipfile(archive / f"source_{release}.zip") and any((config.REPORTS_DIR / "archive" / f"v{release}").glob("*_scorecard.json"))
