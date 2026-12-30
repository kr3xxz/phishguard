"""v1.2 Phase E: the reasons for names in other alphabets and for Blogspot country blogs.

Since Phase C the model reads such addresses differently; here the sentences catch up. A name in
another alphabet is stated as a fact with its written form, a name that mixes alphabets is called
that, text quoted in its wire spelling is shown with its written form, and a blog on a Blogspot
country domain is told which address was read. The wording functions are tested directly, the
grouping on a tiny model, the rest on the released model when it is there.
"""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config, explain, idn, model, reputation
from phishguard.features import SPEC_BY_NAME, build_feature_frame

UP, DOWN = 1, -1
TOWARDS_PHISHING = ", which counts as a sign of phishing here"
IN_ITS_FAVOUR = ", which counts in its favour here"
LOOK_ALIKE_WORDS = ("look-alike", "look like Latin", "disguise", "can imitate", "mixes letters")  # what would call a name a trick
POPULAR = reputation.PopularDomains(["google.com", "blogspot.com", "blogspot.cz", "github.io", "xn--mller-kva.de"])

# --------------------------------------------------------------------------------------------------
# which kind of name a host has
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "kind"),
    [
        ("example.com", "plain"),
        ("192.168.1.10", "plain"),
        ("xn--9.com", "plain"),  # only pretends to be punycode
        ("xn--80aswg.xn--p1ai", "cyrillic"),
        ("xn--mller-kva.de", "accented_latin"),
        ("shop.xn--mller-kva.de", "accented_latin"),
        ("xn--r8jz45g.jp", "east_asian"),
        ("xn--80aswg.example.com", "cyrillic"),  # a subdomain counts: the reason is about the host
        ("example.xn--p1ai", "cyrillic"),  # so does the ending
        ("xn--pypal-4ve.com", "lookalike"),  # Latin letters with one Cyrillic letter
        ("xn--slon-53d.com", "lookalike"),
        ("xn--80ak6aa92e.com", "lookalike"),  # only Cyrillic letters, each the twin of a Latin one ("apple"), under a Latin ending
        ("xn--e1awd7f.com", "lookalike"),  # the same with four letters that read "epic"
        ("xn--e1afmkfd.com", "cyrillic"),  # a Russian word whose letters are not all twins, under .com
        ("xn--80ak6aa92e.xn--p1ai", "cyrillic"),  # twins under a Cyrillic ending are a word in its own alphabet
    ],
)
def test_a_host_is_plain_named_in_one_alphabet_or_a_look_alike(host, kind):
    assert idn.host_kind(host) == kind


# --------------------------------------------------------------------------------------------------
# the sentence for a name in another alphabet
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "fact"),
    [
        ("xn--80aswg.xn--p1ai", "The host name is written in Cyrillic letters ('сайт.рф')"),
        ("xn--mller-kva.de/kontakt", "The host name is written with accented letters ('müller.de')"),
        ("xn--r8jz45g.jp", "The host name is written in Chinese, Japanese or Korean characters ('例え.jp')"),
        ("shop.xn--mller-kva.de", "The host name is written with accented letters ('shop.müller.de')"),
    ],
)
def test_a_name_in_one_alphabet_is_stated_as_a_fact_with_the_way_the_model_counts_it(text, fact):
    assert explain.name_sentence(text, UP) == fact + TOWARDS_PHISHING
    assert explain.name_sentence(text, DOWN) == fact + IN_ITS_FAVOUR
    assert explain.name_sentence(text) == fact  # the bare fact
    assert not any(word in explain.name_sentence(text, UP) for word in LOOK_ALIKE_WORDS)


@pytest.mark.parametrize(
    ("text", "fact"),
    [
        ("xn--pypal-4ve.com/signin", "A name in the host mixes letters of two alphabets ('xn--pypal-4ve.com' shows as 'pаypal.com')"),
        ("xn--80ak6aa92e.com", "A name in the host is written in letters of another alphabet that look like Latin letters "
                               "('xn--80ak6aa92e.com' shows as 'аррӏе.com')"),
    ],
)
def test_a_look_alike_name_is_called_that_and_judged_only_when_the_arrow_agrees(text, fact):
    assert explain.name_sentence(text, UP) == fact + ", which is how look-alike addresses are made"
    assert explain.name_sentence(text, DOWN) == fact + IN_ITS_FAVOUR


def test_a_host_without_such_a_name_says_so():
    assert explain.name_sentence("example.com/a", DOWN) == "The host name uses only plain Latin letters, digits and hyphens"
    assert explain.name_sentence("example.com/a", UP) == "The host name uses only plain Latin letters, digits and hyphens" + TOWARDS_PHISHING


def test_the_feature_table_no_longer_calls_punycode_a_disguise():
    spec = SPEC_BY_NAME["has_punycode"]
    assert spec.note == "" and "punycode" not in spec.high.lower()
    assert explain.feature_sentence("has_punycode", 1, +1, UP) == "The host name is written in another alphabet or with accented letters"


def test_non_ascii_text_is_about_the_part_after_the_host_and_is_not_called_an_imitation():
    spec = SPEC_BY_NAME["has_non_ascii"]
    assert spec.note == ""
    assert explain.feature_sentence("has_non_ascii", 1, +1, UP) == "Contains non-ASCII characters after the host name"
    assert explain.feature_sentence("has_non_ascii", 0, -1, DOWN) == "Uses only plain ASCII characters after the host name"


# --------------------------------------------------------------------------------------------------
# text shown in its wire spelling comes with its written form
# --------------------------------------------------------------------------------------------------


def test_the_popularity_sentence_names_a_site_as_it_is_written():
    nothing = {"popular_main_1k": 0.0, "popular_main_10k": 0.0, "popular_main_100k": 0.0}
    assert explain.popularity_sentence("xn--80aswg.xn--p1ai", nothing, POPULAR, UP) == "сайт.рф is not among the 5 most widely used sites"
    credited = {**nothing, "popular_main_1k": 1.0}
    assert explain.popularity_sentence("xn--mller-kva.de", credited, POPULAR, DOWN) == "müller.de is a widely used site (top 1,000)"
    assert explain.popularity_sentence("example.org", nothing, POPULAR, UP) == "example.org is not among the 5 most widely used sites"


# --------------------------------------------------------------------------------------------------
# a Blogspot country blog is told which address was read
# --------------------------------------------------------------------------------------------------


def test_the_hosting_sentence_names_the_address_that_was_typed_and_the_one_that_was_read():
    read, typed = "secure-update-acc.blogspot.com/login", "https://secure-update-acc.blogspot.cz/login"
    assert explain.hosting_sentence(read, 1.0, POPULAR, UP, typed=typed) == (
        "Hosted on a platform where anyone can publish pages (blogspot.cz, read here as the same address on blogspot.com); "
        "its popularity is not counted"
    )
    # typed under the main address, or by a caller that does not know what was typed: as before
    assert explain.hosting_sentence(read, 1.0, POPULAR, UP, typed="https://secure-update-acc.blogspot.com/login") == (
        "Hosted on a platform where anyone can publish pages (blogspot.com); its popularity is not counted"
    )
    assert explain.hosting_sentence(read, 1.0, POPULAR, UP) == (
        "Hosted on a platform where anyone can publish pages (blogspot.com); its popularity is not counted"
    )
    assert explain.hosting_sentence("someone.github.io/x", 1.0, POPULAR, DOWN, typed="https://someone.github.io/x") == (
        "Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted" + IN_ITS_FAVOUR
    )


# --------------------------------------------------------------------------------------------------
# grouping and selection, on a tiny model
# --------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def trained(tiny_urls):
    frame = pd.concat([tiny_urls, build_feature_frame(tiny_urls["url"].tolist())], axis=1)
    held = frame["domain"].isin(frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    return model.fit_final(frame[~held].reset_index(drop=True), frame[held].reset_index(drop=True),
                           C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid")


def everything(trained, url: str) -> list[dict]:
    frame = build_feature_frame([url], trained.popular)
    frame.insert(0, "url", [url])
    return explain.all_reasons(trained, frame)[0]


def test_the_hyphens_and_digits_of_a_name_in_another_alphabet_are_reasons_of_their_own(trained):
    # until v1.1 the punycode reason took them in, because they were the hyphens and digits of the
    # encoding; since v1.2 they are counted on the name as written
    items = everything(trained, "https://xn--mller-kva.de/kontakt")
    assert {"punycode", "hyphens", "characters"} <= {item["topic"] for item in items}
    name = next(item for item in items if item["topic"] == "punycode")
    assert name["text"].startswith("The host name is written with accented letters ('müller.de')")
    assert name["text"].endswith(TOWARDS_PHISHING if name["direction"] == "increases" else IN_ITS_FAVOUR)


def test_the_randomness_of_a_name_in_another_alphabet_stays_part_of_the_reason_about_the_name(trained):
    # "few vowels" and "reads like ordinary words" are statements about Latin letters. A Cyrillic name
    # has none, and the sentence "The host name reads like ordinary words" would claim what nobody
    # measured. The two terms stay inside the one reason about the name, as they did until v1.1.
    frame = build_feature_frame(["https://xn--80aswg.xn--p1ai/"], trained.popular)
    items, part = explain.all_reasons(trained, frame)[0], explain.contributions(trained, frame)[0]
    assert "host_randomness" not in {item["topic"] for item in items}
    assert not any("ordinary words" in item["text"] or "few vowels" in item["text"] or "mix of characters" in item["text"]
                   for item in items if item["topic"] != "path")
    name = next(item for item in items if item["topic"] == "punycode")
    expected = part.numeric["has_punycode"] + part.numeric["host_entropy"] + part.numeric["consonant_vowel_ratio"]
    assert name["weight"] == pytest.approx(expected)


def test_quoted_text_of_a_name_in_another_alphabet_comes_with_its_written_form():
    sent = " (сайт.рф is sent as xn--80aswg.xn--p1ai; the model compares the text as sent)"
    assert explain.quote_sentence("xn--80aswg.xn--p1ai", 0, 10, "phishing") == (
        "The text 'xn--80aswg' resembles phishing addresses in the training data" + sent
    )
    # a quote that lies after the host needs no such note, and a plain host never does
    assert explain.quote_sentence("xn--80aswg.xn--p1ai/login", 20, 25, "legitimate") == (
        "The text 'login' resembles legitimate addresses in the training data"
    )
    assert explain.quote_sentence("example.com/login", 0, 11, "legitimate") == (
        "The text 'example.com' resembles legitimate addresses in the training data"
    )


def test_an_ending_in_another_alphabet_is_shown_as_written():
    assert explain.ending_sentence("xn--p1ai", UP) == (
        "The address ends in '.рф' (sent as '.xn--p1ai'), an ending that leans towards phishing in the training data"
    )
    assert explain.ending_sentence("com", DOWN) == "The address ends in '.com', an ending that leans towards legitimate sites in the training data"


def test_the_reasons_of_a_model_use_those_sentences(trained):
    items = everything(trained, "https://сайт.рф/")
    for item in items:
        if item["topic"] == "ngrams":
            assert item["text"].endswith("the model compares the text as sent)") or "xn--" not in item["text"]
        if item["topic"] == "tld":
            assert item["text"].startswith("The address ends in '.рф' (sent as '.xn--p1ai')")


def test_only_a_look_alike_name_is_a_red_flag_that_is_always_listed(trained):
    def candidates(url: str) -> dict:
        frame = build_feature_frame([url], trained.popular)
        frame.insert(0, "url", [url])
        return {item["topic"]: item for item in explain._candidate_rows(trained, frame)[0]}

    plain_name = candidates("https://xn--mller-kva.de/")["punycode"]
    assert plain_name["priority"] is False
    look_alike = candidates("https://xn--slon-53d.com/")["punycode"]
    assert look_alike["priority"] is (look_alike["weight"] > 0)
    after_host = candidates("https://example.com/über-uns")["non_ascii"]
    assert after_host["priority"] is False  # no longer about letters in the host


def test_the_reasons_of_the_blog_name_the_typed_address_when_predict_is_used(tiny_model_dir):
    from phishguard.predict import predict

    result = predict("https://secure-update-acc.blogspot.cz/login", model_dir=tiny_model_dir)
    trained_tiny, _ = model.load_model(tiny_model_dir)
    frame = build_feature_frame([result.url], trained_tiny.popular)
    frame.insert(0, "url", [result.url])
    hosting = next(item for item in explain.all_reasons(trained_tiny, frame)[0] if item["topic"] == "hosting_platform")
    assert "(blogspot.cz, read here as the same address on blogspot.com)" in hosting["text"]
    shown = [reason["text"] for reason in result.reasons if "anyone can publish" in reason["text"]]
    assert all("blogspot.cz, read here as the same address on blogspot.com" in text for text in shown)


# --------------------------------------------------------------------------------------------------
# the released model: the Definition of Done of v1.2
# --------------------------------------------------------------------------------------------------

needs_real_model = pytest.mark.skipif(
    not (config.MODELS_DIR / config.MODEL_FILENAME).is_file(), reason="run `phishguard train` first"
)


@needs_real_model
@pytest.mark.parametrize("url", ["https://xn--80aswg.xn--p1ai/", "https://сайт.рф/", "https://xn--mller-kva.de/", "https://xn--r8jz45g.jp/"])
def test_no_reason_calls_a_plain_name_in_another_alphabet_a_look_alike(url):
    from phishguard.predict import predict

    result = predict(url)
    assert result.risk_level != "High"
    for reason in result.reasons:
        assert not any(word in reason["text"] for word in LOOK_ALIKE_WORDS), reason
        assert "punycode" not in reason["text"]


@needs_real_model
def test_a_brand_in_look_alike_letters_is_high_with_a_look_alike_reason():
    from phishguard.predict import predict

    result = predict("https://xn--pypal-4ve.com/signin")
    assert (result.label, result.risk_level) == ("phishing", "High")
    brand = [reason for reason in result.reasons if "well-known brand" in reason["text"]]
    assert len(brand) == 1 and brand[0]["direction"] == "increases"
    # Until v1.5 a second reason ("mixes letters of two alphabets") said how the address is sent and shown. It is one
    # fact with the look-alike, and since v1.6 one reason (D-136; tests/test_explain_v16.py).
    assert "'xn--pypal-4ve.com' shows as 'pаypal.com'" in brand[0]["text"]
    assert not any("mixes letters of two alphabets" in reason["text"] for reason in result.reasons)


@needs_real_model
def test_a_blogspot_country_blog_is_high_and_told_that_it_is_user_content_under_its_typed_address():
    from phishguard.predict import predict

    result = predict("https://secure-update-acc.blogspot.cz/login")
    assert (result.label, result.risk_level) == ("phishing", "High")
    hosting = [reason for reason in result.reasons if "anyone can publish" in reason["text"]]
    assert len(hosting) == 1 and hosting[0]["direction"] == "increases"
    assert hosting[0]["text"].startswith(
        "Hosted on a platform where anyone can publish pages (blogspot.cz, read here as the same address on blogspot.com)"
    )


@needs_real_model
def test_released_model_never_shows_a_new_sentence_against_its_arrow():
    from phishguard.predict import predict_many

    urls: list[str] = []
    for path in config.TARGETED_SETS_V12.values():
        urls += pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["url"].tolist()
    results = [result for result in predict_many(urls) if not result.error]
    assert len(results) == 477
    for result in results:
        for reason in result.reasons:
            rises = reason["direction"] == "increases"
            if reason["text"].endswith(TOWARDS_PHISHING) or "which is how look-alike addresses are made" in reason["text"]:
                assert rises, (result.url, reason)
            if reason["text"].endswith(IN_ITS_FAVOUR):
                assert not rises, (result.url, reason)
            assert "punycode" not in reason["text"] and "disguise" not in reason["text"], (result.url, reason)
