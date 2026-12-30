"""Tests for the local Flask web app: the page, the form and the JSON endpoint."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from phishguard import config
from phishguard.web import app as web_app

PHISHING_LIKE = "http://198.51.100.9/paypal/login.php?id=abc123&e=user1@example.org"
LEGITIMATE_LIKE = "https://www.gardenbooks12.com"
RESULT_KEYS = ["url", "label", "probability", "risk_level", "reasons", "model_version", "error", "note"]


@pytest.fixture
def client(tiny_model_dir):
    application = web_app.create_app(model_dir=tiny_model_dir)
    application.config["TESTING"] = True
    return application.test_client()


def _token(client) -> str:
    page = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def _submit(client, url: str):
    return client.post("/", data={"url": url, "csrf_token": _token(client)})


# --------------------------------------------------------------------------------------------------
# page and form
# --------------------------------------------------------------------------------------------------


def test_the_page_has_a_form_a_token_and_the_disclaimer(client):
    response = client.get("/")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert '<form method="post"' in page and 'name="url"' in page
    assert 'name="csrf_token"' in page
    assert f'maxlength="{config.WEB_MAX_URL_LENGTH}"' in page
    assert "the link was not visited" in page


def test_submitting_a_phishing_like_url_shows_a_high_risk_card_with_reasons(client):
    response = _submit(client, PHISHING_LIKE)
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "risk-high" in page and "High risk" in page and "phishing" in page.lower()
    assert "<meter" in page  # probability bar
    assert page.count('class="reason') >= 3
    assert "increases the risk" in page
    assert "the link was not visited" in page


def test_submitting_a_plain_home_page_shows_a_low_or_medium_card(client):
    page = _submit(client, LEGITIMATE_LIKE).get_data(as_text=True)
    assert "risk-high" not in page
    assert "risk-low" in page or "risk-medium" in page
    assert "decreases the risk" in page


def test_the_analysed_url_is_shown_as_text_and_never_as_a_link(client):
    page = _submit(client, PHISHING_LIKE).get_data(as_text=True)
    assert "198.51.100.9/paypal/login.php" in page
    assert "<a " not in page and "<a>" not in page
    assert 'href="http' not in page and 'src="http' not in page


def test_html_in_the_url_is_rendered_escaped(client):
    page = _submit(client, "http://example.com/<script>alert(1)</script>").get_data(as_text=True)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<script>alert(1)</script>" not in page
    assert "<script" not in page  # the page has no script at all


def test_quotes_in_the_url_cannot_break_out_of_the_input_field(client):
    page = _submit(client, 'http://example.com/"onmouseover="alert(1)').get_data(as_text=True)
    assert '"onmouseover="alert(1)' not in page
    assert "&#34;onmouseover=&#34;alert(1)" in page


def test_html_in_input_that_cannot_be_analysed_is_escaped_too(client):
    response = _submit(client, "<script>alert(1)</script>")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "<script" not in page and "&lt;script&gt;" in page
    assert "cannot be analysed" in page.lower() or "error" in page.lower()


def test_the_form_is_refused_without_a_valid_csrf_token(client):
    client.get("/")
    assert client.post("/", data={"url": PHISHING_LIKE}).status_code == 400
    assert client.post("/", data={"url": PHISHING_LIKE, "csrf_token": "wrong"}).status_code == 400


def test_the_form_reports_empty_and_too_long_input(client):
    assert "No URL was given" in _submit(client, "   ").get_data(as_text=True)
    too_long = "http://example.com/" + "a" * config.WEB_MAX_URL_LENGTH
    page = _submit(client, too_long).get_data(as_text=True)
    assert "too long" in page and "risk-high" not in page


# --------------------------------------------------------------------------------------------------
# JSON endpoint
# --------------------------------------------------------------------------------------------------


def test_api_returns_the_result_as_json(client):
    response = client.post("/api/check", json={"url": PHISHING_LIKE})
    body = response.get_json()
    assert response.status_code == 200
    assert response.mimetype == "application/json"
    assert list(body) == RESULT_KEYS
    assert body["url"] == PHISHING_LIKE and body["label"] == "phishing" and body["risk_level"] == "High"
    assert 0.0 <= body["probability"] <= 1.0 and body["error"] is None
    assert 3 <= len(body["reasons"]) <= config.MAX_REASONS
    assert set(body["reasons"][0]) == {"text", "direction", "weight"}


def test_api_calls_a_plain_home_page_legitimate(client):
    assert client.post("/api/check", json={"url": LEGITIMATE_LIKE}).get_json()["label"] == "legitimate"


@pytest.mark.parametrize(
    "payload",
    [{"url": ""}, {"url": "   "}, {"url": 123}, {"url": None}, {"url": ["http://example.com"]}, {"url": {"a": 1}}, {}, {"link": "x"}, [], "text", 5],
    ids=["empty", "blank", "number", "null", "list", "object", "no-key", "wrong-key", "array-body", "string-body", "number-body"],
)
def test_api_rejects_bad_requests_with_400_and_a_message(client, payload):
    response = client.post("/api/check", json=payload)
    assert response.status_code == 400
    assert response.get_json()["error"]


def test_api_rejects_urls_longer_than_the_limit(client):
    at_limit = "http://example.com/" + "a" * (config.WEB_MAX_URL_LENGTH - len("http://example.com/"))
    assert len(at_limit) == config.WEB_MAX_URL_LENGTH == 2048
    assert client.post("/api/check", json={"url": at_limit}).status_code == 200
    response = client.post("/api/check", json={"url": at_limit + "a"})
    assert response.status_code == 400 and "2,048" in response.get_json()["error"]


def test_api_rejects_a_huge_request_body(client):
    response = client.post("/api/check", json={"url": "http://example.com/" + "a" * 200_000})
    assert response.status_code in (400, 413)


def test_api_needs_a_json_content_type_and_valid_json(client):
    assert client.post("/api/check", data={"url": PHISHING_LIKE}).status_code == 415
    assert client.post("/api/check", data="url=x", content_type="text/plain").status_code == 415
    broken = client.post("/api/check", data="{not json", content_type="application/json")
    assert broken.status_code == 400 and broken.get_json()["error"]
    null_body = client.post("/api/check", data="null", content_type="application/json")
    assert null_body.status_code == 400 and null_body.get_json()["error"]


def test_api_answers_422_for_a_string_that_is_not_an_analysable_url(client):
    response = client.post("/api/check", json={"url": "javascript:alert(1)"})
    body = response.get_json()
    assert response.status_code == 422
    assert body["label"] is None and "http" in body["error"]


def test_api_returns_script_text_as_plain_json_data(client):
    url = "http://example.com/<script>alert(1)</script>"
    response = client.post("/api/check", json={"url": url})
    assert response.status_code == 200 and response.mimetype == "application/json"
    assert response.get_json()["url"] == url
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_api_only_accepts_post(client):
    assert client.get("/api/check").status_code == 405


def test_a_missing_model_gives_503_not_a_crash(tmp_path):
    from phishguard import predict as predict_module

    predict_module.clear_model_cache()
    client = web_app.create_app(model_dir=tmp_path).test_client()
    response = client.post("/api/check", json={"url": PHISHING_LIKE})
    assert response.status_code == 503 and "phishguard train" in response.get_json()["error"]
    page = client.post("/", data={"url": PHISHING_LIKE, "csrf_token": _token(client)})
    assert page.status_code == 503 and "phishguard train" in page.get_data(as_text=True)


# --------------------------------------------------------------------------------------------------
# hardening
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("request_kind", ["page", "result", "api-ok", "api-bad", "not-found", "static"])
def test_every_response_carries_the_security_headers(client, request_kind):
    response = {
        "page": lambda: client.get("/"),
        "result": lambda: _submit(client, PHISHING_LIKE),
        "api-ok": lambda: client.post("/api/check", json={"url": PHISHING_LIKE}),
        "api-bad": lambda: client.post("/api/check", json={"url": 1}),
        "not-found": lambda: client.get("/nothing-here"),
        "static": lambda: client.get("/static/style.css"),
    }[request_kind]()
    policy = response.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
    assert "unsafe-inline" not in policy and "unsafe-eval" not in policy and "script-src" not in policy
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_the_stylesheet_is_served_and_the_page_has_no_inline_style_or_script(client):
    assert client.get("/static/style.css").status_code == 200
    page = _submit(client, PHISHING_LIKE).get_data(as_text=True)
    assert "<style" not in page and " style=" not in page and "<script" not in page and "javascript:" not in page


def test_templates_never_mark_user_input_as_safe():
    templates = list((Path(web_app.__file__).parent / "templates").glob("*.html"))
    assert templates
    for template in templates:
        text = template.read_text(encoding="utf-8")
        assert "|safe" not in text.replace(" ", "") and "autoescape false" not in text.lower()


def test_the_session_cookie_is_http_only_and_same_site_strict(client):
    cookie = client.get("/").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_the_server_binds_to_localhost_only_with_debug_off(tiny_model_dir, monkeypatch):
    import flask

    calls = []
    monkeypatch.setattr(flask.Flask, "run", lambda self, **kwargs: calls.append(kwargs))
    web_app.run_server(port=5001, model_dir=tiny_model_dir)
    assert config.WEB_HOST == "127.0.0.1" and config.WEB_PORT == 5000
    assert calls == [{"host": "127.0.0.1", "port": 5001, "debug": False}]


def test_the_app_is_not_in_debug_mode_and_has_a_random_secret(tiny_model_dir):
    first = web_app.create_app(model_dir=tiny_model_dir)
    second = web_app.create_app(model_dir=tiny_model_dir)
    assert first.debug is False
    assert len(first.secret_key) >= 32 and first.secret_key != second.secret_key
