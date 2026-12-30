"""Shared fixtures: a tiny, made-up, deterministic URL dataset (no real phishing links, no network)."""

from __future__ import annotations

import functools
import importlib
import inspect
import pkgutil
from pathlib import Path
from types import ModuleType

import numpy as np
import pandas as pd
import pytest

import phishguard
from phishguard.features import build_feature_frame, registered_domain


def pytest_configure(config: pytest.Config) -> None:
    """Keep pytest's temporary files inside the project (``scratch/pytest-tmp``), not in the system temp."""
    if config.option.basetemp is None:
        scratch = Path(config.rootpath) / "scratch"
        scratch.mkdir(exist_ok=True)
        config.option.basetemp = str(scratch / "pytest-tmp")


@functools.cache
def _build_steps() -> list[tuple[ModuleType, str]]:
    """Every function of the package that builds tables (``prepare...``), with those that a later release adds."""
    modules = [importlib.import_module(f"phishguard.{info.name}") for info in pkgutil.iter_modules(phishguard.__path__) if not info.ispkg]
    return [(module, name) for module in modules for name, value in vars(module).items()
            if name.startswith("prepare") and inspect.isfunction(value) and value.__module__ == module.__name__]


#: The steps of ``phishguard evaluate``: each writes into ``reports/`` unless it is given a folder (v1.7).
_EVALUATION_STEPS = ("run_release", "write_limit_options", "run_baselines", "evaluate_model")


@functools.cache
def _evaluation_steps() -> list[tuple[ModuleType, str]]:
    """Every step of the evaluation in the package, with those that a later release adds."""
    modules = [importlib.import_module(f"phishguard.{info.name}") for info in pkgutil.iter_modules(phishguard.__path__) if not info.ispkg]
    return [(module, name) for module in modules for name in _EVALUATION_STEPS
            if inspect.isfunction(getattr(module, name, None)) and getattr(module, name).__module__ == module.__name__]


def _stopped_without(folder: str, what: str, fixture: str, name: str, step):
    @functools.wraps(step)
    def guarded(*args, **options):
        given = inspect.signature(step).bind_partial(*args, **options).arguments
        assert folder in given, f"{name} was called without a folder of its own: it would {what} (fixture `{fixture}`)"
        return step(*args, **options)
    guarded.guarded_by = f"stopped without {folder}: it would {what}"
    return guarded


def _stopped_in_the_real_folders(name: str, step):
    return _stopped_without("processed_dir", "rebuild the real tables", "build_steps_replaced", name, step)


@pytest.fixture(autouse=True)
def _no_build_in_the_real_folders(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stops a test that would rebuild the real tables, which other tests read at the same time (v1.6), or that would
    write into the real reports folder, where an evaluation is put on the record of its set (v1.7)."""
    for module, name in _build_steps():
        monkeypatch.setattr(module, name, _stopped_in_the_real_folders(name, getattr(module, name)))
    for module, name in _evaluation_steps():
        monkeypatch.setattr(module, name, _stopped_without("reports_dir", "write into the real reports folder", "evaluation_steps_replaced", name, getattr(module, name)))


@pytest.fixture
def evaluation_steps_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every step of ``phishguard evaluate`` does nothing. A test then replaces the steps that it is about."""
    for module, name in _evaluation_steps():
        empty = [] if name == "write_limit_options" else {}
        monkeypatch.setattr(module, name, lambda *args, empty=empty, **options: type(empty)())


@pytest.fixture
def build_steps_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every step of ``phishguard data`` does nothing. A test then replaces the steps that it is about."""
    for module, name in _build_steps():
        empty = {"splits": {}, "sources": []} if (module.__name__, name) == ("phishguard.data", "prepare") else {"rows": 0}
        monkeypatch.setattr(module, name, lambda *args, empty=empty, **options: dict(empty))


_WORDS = ["garden", "books", "city", "museum", "travel", "health", "school", "coffee", "music", "design",
          "market", "forest", "studio", "bakery", "library", "hotel", "river", "stone", "cloud", "bridge"]
_SLUG = ["council", "approves", "new", "budget", "for", "local", "schools", "after", "long", "debate",
         "team", "wins", "final", "match", "weather", "brings", "rain", "to", "the", "coast"]
_BRANDS = ["paypal", "amazon", "netflix", "microsoft", "apple", "chase"]
_ACTIONS = ["login", "verify", "update", "secure", "account", "confirm"]
_ALPHABET = list("abcdefghijklmnopqrstuvwxyz0123456789")


def make_tiny_urls(n_per_kind: int = 100, seed: int = 0) -> pd.DataFrame:
    """Four kinds of invented URLs: legitimate bare and deep, phishing bare and deep."""
    rng = np.random.default_rng(seed)
    rows: list[tuple[str, int]] = []
    for i in range(n_per_kind):
        first, second = rng.choice(_WORDS, 2, replace=False)
        tld = rng.choice(["com", "org", "net", "co.uk", "de", "edu"])
        rows.append((f"https://www.{first}{second}{i}.{tld}", 0))
        slug = "-".join(rng.choice(_SLUG, 6))
        rows.append((f"https://www.{first}{second}news{i}.com/2023/{1 + i % 12:02d}/{slug}", 0))
        brand, action = rng.choice(_BRANDS), rng.choice(_ACTIONS)
        token = "".join(rng.choice(_ALPHABET, 10))
        rows.append((f"http://{brand}-{action}.{token}.{rng.choice(['xyz', 'top', 'site'])}/", 1))
        rows.append((f"http://198.51.100.{1 + i % 250}/{brand}/{action}.php?id={token}&e=user{i}@example.org", 1))
    frame = pd.DataFrame(rows, columns=["url", "label"])
    frame["label"] = frame["label"].astype("int8")
    frame["source"] = "test"
    frame["domain"] = frame["url"].map(registered_domain)
    return frame


@pytest.fixture(scope="session")
def tiny_urls() -> pd.DataFrame:
    """400 invented URLs with labels (columns ``url``, ``label``, ``source``, ``domain``)."""
    return make_tiny_urls()


@pytest.fixture(scope="session")
def tiny_frame(tiny_urls: pd.DataFrame) -> pd.DataFrame:
    """The tiny dataset joined with its feature table, like ``data.load_feature_frame`` returns."""
    return pd.concat([tiny_urls, build_feature_frame(tiny_urls["url"].tolist())], axis=1)


@pytest.fixture(scope="session")
def tiny_model_dir(tiny_frame: pd.DataFrame, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A small trained and saved model (same code path as the real one) for interface tests."""
    from phishguard import model

    held_domains = tiny_frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0)
    held = tiny_frame["domain"].isin(held_domains)
    trained = model.fit_final(
        tiny_frame[~held].reset_index(drop=True),
        tiny_frame[held].reset_index(drop=True),
        C=1.0,
        min_df=1,
        tld_min_frequency=1,
        calibration="sigmoid",
    )
    directory = tmp_path_factory.mktemp("tiny-model")
    model.save_model(trained, {"note": "tiny test model"}, directory)
    return directory
