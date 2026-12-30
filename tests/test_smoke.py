"""Phase 0 smoke tests: the package imports, the config is sane, the CLI entry point exists."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_package_imports_and_has_version():
    import phishguard

    assert isinstance(phishguard.__version__, str) and phishguard.__version__


def test_global_seed_is_42():
    from phishguard import config

    assert config.SEED == 42


def test_all_configured_paths_live_inside_the_project_root():
    from phishguard import config

    root = config.PROJECT_ROOT
    assert (root / "pyproject.toml").is_file()
    for path in (
        config.RAW_DIR,
        config.PROCESSED_DIR,
        config.MODELS_DIR,
        config.FIGURES_DIR,
        config.DOCS_DIR,
    ):
        assert root in Path(path).parents


def test_requirements_txt_pins_exactly_what_is_installed():
    from importlib import metadata

    from phishguard import config

    text = (config.PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
    pins = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    names = {pin.partition("==")[0].lower() for pin in pins}
    stack = {"pandas", "numpy", "scikit-learn", "joblib", "tldextract", "flask", "pytest", "matplotlib"}
    assert stack <= names
    for pin in pins:
        name, _, version = pin.partition("==")
        assert version, f"not an exact pin: {pin}"
        assert metadata.version(name) == version, f"{name} is pinned to {version} but another version is installed"


def test_cli_help_exits_zero_and_lists_the_commands():
    proc = subprocess.run(
        [sys.executable, "-m", "phishguard.cli", "--help"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0
    for command in ("check", "batch", "train", "evaluate"):
        assert command in proc.stdout
