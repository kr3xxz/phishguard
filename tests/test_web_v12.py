"""The web page and names in other alphabets (v1.2).

Since v1.2 an address can be typed in its own letters and the reasons can contain such letters. The
web layer was not changed for that; these tests hold that it did not need to be: the page and the
JSON answer are UTF-8, the address is echoed as typed, and nothing in it becomes markup.
"""

from __future__ import annotations

import re

import pytest

from phishguard.web import app as web_app

CYRILLIC = "https://сайт.рф/страница"
CHINESE = "https://例え.jp/"


@pytest.fixture
def client(tiny_model_dir):
    application = web_app.create_app(model_dir=tiny_model_dir)
    application.config["TESTING"] = True
    return application.test_client()


def _submit(client, url: str):
    page = client.get("/").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    return client.post("/", data={"url": url, "csrf_token": token})


@pytest.mark.parametrize("url", [CYRILLIC, CHINESE])
def test_an_address_in_another_alphabet_gets_a_result_card_and_is_echoed_as_typed(client, url):
    response = _submit(client, url)
    page = response.get_data(as_text=True)
    assert response.status_code == 200 and "charset=utf-8" in response.headers["Content-Type"].lower()
    assert url.split("//", 1)[1].split("/", 1)[0] in page  # the host as it was typed
    assert "risk-" in page and page.count('class="reason') >= 1
    assert "<a " not in page and "<script" not in page


def test_the_api_answers_for_such_an_address_with_the_same_verdict_as_for_its_wire_spelling(client):
    typed = client.post("/api/check", json={"url": "https://сайт.рф/"}).get_json()
    sent = client.post("/api/check", json={"url": "https://xn--80aswg.xn--p1ai/"}).get_json()
    assert typed["error"] is None and typed["url"] == "https://сайт.рф/"
    assert (typed["probability"], typed["risk_level"]) == (sent["probability"], sent["risk_level"])
    assert [reason["text"] for reason in typed["reasons"]] == [reason["text"] for reason in sent["reasons"]]
