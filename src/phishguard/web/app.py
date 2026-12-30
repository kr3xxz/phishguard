"""Flask application: one page with a form plus the JSON endpoint ``POST /api/check``.

The server only ever listens on 127.0.0.1. The analysed URL is echoed as text, never as a link, and
nothing here opens it. There is no JavaScript: the page is plain HTML and one stylesheet, and what
moves on it is CSS. Where something is drawn for a result (the meter of the probability, the bars
of the reasons) is worked out here and written as attributes of inline SVG, because the
Content-Security-Policy of the page allows no ``style`` attribute.
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from flask import Flask, jsonify, render_template, request, session
from werkzeug.exceptions import HTTPException

from phishguard import config
from phishguard.model import ModelIntegrityError, ModelNotFoundError
from phishguard.predict import Result, get_model, predict

SECURITY_HEADERS: dict[str, str] = {
    # Nothing may load except the page's own stylesheet and images; no scripts at all, no framing.
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

_TOO_LONG = f"The URL is too long (more than {config.WEB_MAX_URL_LENGTH:,} characters)."


@dataclass(frozen=True)
class Example:
    """An address that the page offers to try: the page shows the label, the server keeps the address."""

    key: str
    label: str
    url: str


_CYRILLIC_I = chr(0x0456)  # looks like the Latin letter i; written as a number so that no editor can swap the two

# Four addresses of the README, one for each kind of result. A button of the page sends only the key.
EXAMPLES: tuple[Example, ...] = (
    Example("signin", "Known sign-in page", "https://github.com/login"),
    Example("blog", "Free blog platform", "https://qevradul.blogspot.cz/"),
    Example("lookalike", "Look-alike spelling", f"https://wikiped{_CYRILLIC_I}a.org/login"),
    Example("ip", "Numbers, not a name", "http://192.168.1.10/paypal/login.php"),
)
_EXAMPLE_URLS: dict[str, str] = {example.key: example.url for example in EXAMPLES}

_MIN_STRENGTH = 4  # percent: the shortest bar of a reason, so that it can still be seen
_MIN_ZONE = 12.0  # percent of the track: a zone narrower than this has no room for its name
_MIN_GAP = 16.0  # percent of the track: thresholds closer than this turn their numbers away from each other


def gauge(probability: float, low: float, high: float) -> dict:
    """Where the meter of a result is drawn, in percent of its track, as text for SVG attributes.

    ``low`` and ``high`` are the two thresholds of the model in percent. Every number is kept on the
    track (0 to 100) and in order, so that a model with unusual thresholds cannot draw outside it. A
    zone has its name in its middle if it is wide enough for one. Which zone a result is in is not
    decided here: that is the risk level the model gave, and rounded numbers could contradict it.
    """

    def on_track(value: float) -> float:
        return round(min(100.0, max(0.0, value)), 1)

    value, upper = on_track(100 * probability), on_track(high)
    lower = min(on_track(low), upper)
    close = upper - lower < _MIN_GAP
    zones = (("Low", 0.0, lower), ("Medium", lower, upper), ("High", upper, 100.0))
    return {
        "value": f"{value:.1f}",
        "low": f"{lower:.1f}",
        "high": f"{upper:.1f}",
        "medium_width": f"{upper - lower:.1f}",
        "high_width": f"{100.0 - upper:.1f}",
        "zones": [{"name": name, "middle": f"{(start + stop) / 2:.1f}"} for name, start, stop in zones if stop - start >= _MIN_ZONE],
        "low_anchor": "end" if close else "middle",
        "high_anchor": "start" if close else "middle",
    }


def reason_strengths(weights: Sequence[float]) -> list[int]:
    """How much each reason counts next to the strongest one, in percent (never under 4: a bar must be seen)."""
    strongest = max((abs(weight) for weight in weights), default=0.0)
    if strongest <= 0:
        return [_MIN_STRENGTH] * len(weights)
    return [max(_MIN_STRENGTH, round(100 * abs(weight) / strongest)) for weight in weights]


def reason_bars(reasons: Sequence[dict]) -> list[dict]:
    """The bar of every reason, in percent of its drawing, as text for SVG attributes.

    A bar starts in the middle and is half as long as the reason is strong: it points to the right
    for a reason that raises the risk and to the left for one that lowers it.
    """
    bars = []
    for reason, strength in zip(reasons, reason_strengths([reason["weight"] for reason in reasons]), strict=True):
        width = strength / 2
        start = 50.0 if reason["direction"] == "increases" else 50.0 - width
        bars.append({"strength": strength, "x": f"{start:.1f}", "width": f"{width:.1f}"})
    return bars


def create_app(model_dir: Path | None = None) -> Flask:
    """Build the web application. ``model_dir`` overrides where the model is loaded from."""
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),  # new for every start; only signs the form token cookie
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=config.WEB_MAX_BODY_BYTES,
    )
    app.json.sort_keys = False

    def form_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    def page(status: int = 200, **context):
        thresholds = {"low": 40.0, "high": 70.0}
        try:
            trained, _ = get_model(model_dir)
            thresholds = {"low": 100 * trained.threshold_low, "high": 100 * trained.threshold}
        except (ModelNotFoundError, ModelIntegrityError) as error:
            context.setdefault("problem", str(error))
        values = {"result": None, "entered": "", "problem": None, "gauge": None, "bars": [], **context}
        result = values["result"]
        if result is not None and not result.error and not values["problem"]:
            values["gauge"] = gauge(result.probability, thresholds["low"], thresholds["high"])
            values["bars"] = reason_bars(result.reasons)
        return (
            render_template(
                "index.html",
                csrf_token=form_token(),
                max_length=config.WEB_MAX_URL_LENGTH,
                examples=EXAMPLES,
                **values,
            ),
            status,
        )

    @app.after_request
    def add_security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        return response

    @app.get("/")
    def index():
        return page()

    @app.post("/")
    def check_form():
        sent, expected = request.form.get("csrf_token", ""), session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
            return "Bad request: the form token is missing or wrong. Reload the page and try again.", 400
        chosen = request.form.get("example")
        if chosen is not None and chosen not in _EXAMPLE_URLS:
            return "Bad request: there is no such example. Reload the page and try again.", 400
        # a button of an example sends its key; the address it stands for is analysed like one that was typed
        entered = _EXAMPLE_URLS[chosen] if chosen is not None else request.form.get("url", "")
        if len(entered) > config.WEB_MAX_URL_LENGTH:
            shown = entered[: config.WEB_MAX_URL_LENGTH]
            return page(result=Result(url=shown, label=None, probability=None, risk_level=None, error=_TOO_LONG), entered=shown)
        return page(result=predict(entered, model_dir=model_dir), entered=entered)

    @app.post("/api/check")
    def check_api():
        if not request.is_json:
            return jsonify(error="Send JSON with the header Content-Type: application/json."), 415
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or "url" not in payload:
            return jsonify(error='Send a JSON object like {"url": "https://example.com/"}.'), 400
        url = payload["url"]
        if not isinstance(url, str):
            return jsonify(error="The value of 'url' must be a string."), 400
        if not url.strip():
            return jsonify(error="No URL was given."), 400
        if len(url) > config.WEB_MAX_URL_LENGTH:
            return jsonify(error=_TOO_LONG), 400
        result = predict(url, model_dir=model_dir)
        return jsonify(result.to_dict()), (422 if result.error else 200)

    @app.errorhandler(ModelNotFoundError)
    @app.errorhandler(ModelIntegrityError)
    def model_unavailable(error):
        if request.path.startswith("/api/"):
            return jsonify(error=str(error)), 503
        return page(status=503, problem=str(error), entered=request.form.get("url", "")[: config.WEB_MAX_URL_LENGTH])

    @app.errorhandler(HTTPException)
    def http_error(error: HTTPException):
        if request.path.startswith("/api/"):
            return jsonify(error=f"{error.code} {error.name}"), error.code
        return f"{error.code} {error.name}", error.code, {"Content-Type": "text/plain; charset=utf-8"}

    return app


def run_server(port: int = config.WEB_PORT, model_dir: Path | None = None) -> None:
    """Serve the page on 127.0.0.1 (never on a public interface) with debug mode off."""
    create_app(model_dir).run(host=config.WEB_HOST, port=port, debug=False)
