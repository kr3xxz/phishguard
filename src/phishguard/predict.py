"""Public prediction API: ``predict(url) -> Result``.

Only the text of the URL is analysed. Nothing here opens, resolves or pings the URL.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path

from phishguard import config, explain, model
from phishguard.features import build_feature_frame, validate_url


@dataclass(frozen=True)
class Result:
    """Outcome of analysing one URL.

    For input that cannot be analysed, ``error`` explains why and ``label``, ``probability`` and
    ``risk_level`` are ``None``.
    """

    url: str  # the input as given (trimmed)
    label: str | None  # "phishing" or "legitimate"
    probability: float | None  # calibrated probability of phishing, 0-1
    risk_level: str | None  # "Low", "Medium" or "High"
    reasons: list[dict] = field(default_factory=list)  # plain-English reasons, strongest first
    model_version: str | None = None
    error: str | None = None
    note: str | None = None  # why the risk level is not the one that the probability alone gives (v1.5)

    def to_dict(self) -> dict:
        """Plain dictionary with the fields in a fixed order, ready for JSON."""
        return asdict(self)


@lru_cache(maxsize=4)
def _cached_model(model_dir: str) -> tuple[model.TrainedModel, dict]:
    return model.load_model(Path(model_dir))


def get_model(model_dir: Path | None = None) -> tuple[model.TrainedModel, dict]:
    """The verified model and its metadata; loaded on first use and then kept in memory."""
    directory = Path(model_dir) if model_dir else model.default_model_dir()
    return _cached_model(str(directory))


def clear_model_cache() -> None:
    """Forget the loaded model (used after retraining and by the tests)."""
    _cached_model.cache_clear()


def _shown(raw: object) -> str:
    """The input as it is echoed back: trimmed text, cut to the longest URL the detector accepts."""
    return raw.strip()[: config.MAX_URL_LENGTH] if isinstance(raw, str) else ""


def predict_many(urls: Iterable[object], *, model_dir: Path | None = None) -> list[Result]:
    """Analyse several URLs at once (much faster than one call each). Order is preserved.

    Raises :class:`phishguard.model.ModelNotFoundError` or
    :class:`phishguard.model.ModelIntegrityError` when the model cannot be used; invalid *input*
    never raises, it yields a ``Result`` with ``error`` set.
    """
    items = list(urls)
    checks = [validate_url(item) for item in items]
    valid = [index for index, check in enumerate(checks) if check.ok]
    results: list[Result | None] = [None] * len(items)
    version: str | None = None
    if valid:
        trained, _ = get_model(model_dir)
        version = trained.version
        typed = [checks[index].url for index in valid]
        frame = build_feature_frame(typed, trained.popular)
        frame.insert(0, "url", typed)  # the reasons name what was typed where the model reads another spelling
        judged = trained.judge(frame)  # an address on a lure name can be judged by its bare host
        explanations = explain.reasons(trained, judged.frame, by_name=judged.by_name, by_age=judged.by_age)
        levels = trained.risk_levels(judged.probabilities, frame)
        for index, probability, reasons, level, as_written, aged in zip(valid, judged.probabilities.tolist(), explanations, levels, judged.as_written, judged.by_age, strict=True):
            if aged:
                note = explain.AGE_NOTE
            elif trained.risk_level(probability) != trained.risk_level(as_written):
                note = explain.NAME_NOTE
            else:
                note = explain.FLOOR_NOTE if level != trained.risk_level(probability) else None
            results[index] = Result(
                url=_shown(items[index]),
                label=trained.label(probability),
                probability=probability,
                risk_level=level,
                reasons=reasons,
                model_version=version,
                note=note,
            )
    for index, check in enumerate(checks):
        if not check.ok:
            results[index] = Result(
                url=_shown(items[index]), label=None, probability=None, risk_level=None, model_version=version, error=check.message
            )
    return results  # type: ignore[return-value]


def predict(url: str, *, model_dir: Path | None = None) -> Result:
    """Analyse one URL and return its label, calibrated probability, risk level and reasons."""
    return predict_many([url], model_dir=model_dir)[0]
