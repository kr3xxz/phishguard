"""v1.1 Phase E: every reason states one fact, and no sentence contradicts its arrow.

The rules are tested on the wording functions directly (so they do not depend on what a tiny model
happened to learn), on every candidate reason of a tiny model, and on the released model when it is
there.
"""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config, explain, model, reputation
from phishguard.features import FEATURE_SPECS, SPEC_BY_NAME, build_feature_frame

UP, DOWN = 1, -1
TOWARDS_PHISHING = ", which counts as a sign of phishing here"
IN_ITS_FAVOUR = ", which counts in its favour here"
JUDGEMENTS = ("which can hide", "which hides", "typical of phishing", "rarely do", "looks machine-generated",
              "which can disguise", "which can imitate")

POPULAR = reputation.PopularDomains(
    ["google.com", "paypal.com", "github.com", "github.io", "wikipedia.org", "bit.ly"]
    + [f"filler{n}.com" for n in range(994)]  # ranks 7 to 1,000
    + ["midsize.com"]  # rank 1,001
)


# --------------------------------------------------------------------------------------------------
# a sentence never points against its arrow
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, value, sign, direction, sentence",
    [
        # the reader's expectation and the model agree: the plain sentence
        ("url_length", 13, -1, DOWN, "The URL is short (13 characters)"),
        ("url_length", 80, +1, UP, "The URL is long (80 characters)"),
        ("n_hyphens", 0, -1, DOWN, "Contains no hyphens"),
        ("n_subdomains", 2, +1, UP, "Has 2 subdomain level(s) in front of the registered domain"),
        ("letter_ratio", 0.92, +1, DOWN, "Almost entirely made of letters (92%)"),
        ("letter_ratio", 0.48, -1, UP, "A small share of the URL is letters (48%)"),
        # they disagree: the sentence says which way the model reads the fact
        ("url_length", 13, -1, UP, "The URL is short (13 characters)" + TOWARDS_PHISHING),
        ("url_length", 80, +1, DOWN, "The URL is long (80 characters)" + IN_ITS_FAVOUR),
        ("n_hyphens", 9, +1, DOWN, "Contains 9 hyphen(s)" + IN_ITS_FAVOUR),
        ("n_hyphens", 0, -1, UP, "Contains no hyphens" + TOWARDS_PHISHING),
        ("longest_digit_run", 8, +1, DOWN, "Contains a run of 8 digit(s)" + IN_ITS_FAVOUR),
        ("letter_ratio", 0.92, +1, UP, "Almost entirely made of letters (92%)" + TOWARDS_PHISHING),
        ("uppercase_ratio", 0.18, +1, DOWN, "Mixes upper- and lower-case letters in the path (18% upper case)" + IN_ITS_FAVOUR),
        # a judgement is only made when the arrow agrees with it
        ("has_port", 1, +1, UP, "Specifies a port number, which ordinary sites rarely do"),
        ("has_port", 1, +1, DOWN, "Specifies a port number" + IN_ITS_FAVOUR),
        ("n_at", 1, +1, UP, "Contains '@', which can hide the real destination"),
        ("n_at", 1, +1, DOWN, "Contains '@'" + IN_ITS_FAVOUR),
        ("is_shortener", 1, +1, UP, "Uses a link-shortening service, which hides the destination"),
        # v1.2: a name in another alphabet is a fact and carries no judgement (until v1.1: "The host uses
        # punycode ('xn--'), which can disguise look-alike characters"). The reasons of a model word this
        # fact by kind of name: tests/test_explain_v12.py.
        ("has_punycode", 1, +1, UP, "The host name is written in another alphabet or with accented letters"),
        ("has_punycode", 1, +1, DOWN, "The host name is written in another alphabet or with accented letters" + IN_ITS_FAVOUR),
        ("consonant_vowel_ratio", 5, +1, UP, "The host name has few vowels, so it looks machine-generated"),
        ("consonant_vowel_ratio", 5, +1, DOWN, "The host name has few vowels" + IN_ITS_FAVOUR),
        ("consonant_vowel_ratio", 1, -1, UP, "The host name reads like ordinary words" + TOWARDS_PHISHING),
    ],
)
def test_a_feature_sentence_agrees_with_its_arrow(name, value, sign, direction, sentence):
    assert explain.feature_sentence(name, value, sign, direction) == sentence


def test_no_sentence_template_carries_a_judgement_of_its_own():
    for spec in FEATURE_SPECS:
        for template in (spec.high, spec.low, spec.zero):
            assert not any(phrase in template for phrase in JUDGEMENTS), (spec.name, template)
        assert spec.leans in (1, -1)
        assert spec.note == "" or spec.note.startswith(", ")
    assert SPEC_BY_NAME["letter_ratio"].leans == -1  # "almost entirely letters" is the reassuring side
    assert {spec.name for spec in FEATURE_SPECS if spec.note} >= {"n_at", "has_port", "has_userinfo", "is_shortener"}
    # v1.2: the two features about other alphabets state facts; the look-alike judgement is made by
    # explain.name_sentence for names that mix alphabets, and by the brand features
    assert SPEC_BY_NAME["has_punycode"].note == "" and SPEC_BY_NAME["has_non_ascii"].note == ""


@pytest.mark.parametrize(
    "found, words_host, words_path, unvouched, in_model, direction, sentence",
    [
        ((), 0, 0, 0, True, DOWN, "Contains no sign-in or account words such as login, verify or billing"),
        ((), 0, 0, 0, True, UP, "Contains no sign-in or account words such as login, verify or billing" + TOWARDS_PHISHING),
        (("account", "login"), 1, 1, 2, True, UP, "Contains 2 sign-in or account words ('account', 'login'), on an address that "
                                                   "is not known to belong to a widely used site"),
        (("login",), 0, 1, 1, True, DOWN, "Contains the sign-in or account word 'login'" + IN_ITS_FAVOUR),
        (("signin",), 0, 1, 0, True, DOWN, "Contains the sign-in or account word 'signin', on a widely used domain, where that is expected"),
        (("account", "signin"), 1, 1, 0, True, UP, "Contains 2 sign-in or account words ('account', 'signin')" + TOWARDS_PHISHING),
        (("login",), 0, 1, 1, False, UP, "Contains the sign-in or account word 'login'"),  # a model from before v1.1
        (("verify", "account", "update"), 0, 3, 3, False, DOWN,
         "Contains 3 sign-in or account words ('verify', 'account', 'update')" + IN_ITS_FAVOUR),
        # more than three are not all spelled out; one word in host and path is one word
        (("secure", "update", "account", "verify"), 2, 2, 4, True, UP,
         "Contains 4 sign-in or account words ('secure', 'update', 'account', ...), on an address that is not known to belong to a widely used site"),
        (("login",), 1, 1, 2, True, UP, "Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site"),
        ((), 1, 1, 2, True, UP, "Contains 2 sign-in or account words, on an address that is not known to belong to a widely used site"),
    ],
)
def test_the_sign_in_sentence_names_the_words_once_and_agrees_with_its_arrow(found, words_host, words_path, unvouched, in_model, direction, sentence):
    values = {"n_suspicious_words_host": float(words_host), "n_suspicious_words_path": float(words_path),
              "sign_in_words_unvouched": float(unvouched)}
    assert explain.sign_in_sentence(values, direction, knows_reputation=in_model, found=found) == sentence


@pytest.mark.parametrize(
    "text, found",
    [
        ("github.com/login", ("login",)),
        ("accounts.google.com/signin", ("account", "signin")),
        ("paypal.com.secure-login.xyz/signin", ("secure", "login", "signin")),
        ("wallet.coinbase.com/sign-in", ("wallet", "sign-in")),
        ("login.example.com/login?next=/login", ("login",)),  # the same word three times is one word
        ("login@example.com:8080/home", ()),  # only the host and what follows it are read, as by the features
        ("wikipedia.org", ()),
    ],
)
def test_the_words_named_are_the_ones_the_features_counted(text, found):
    assert explain.sign_in_words(text) == found


@pytest.mark.parametrize(
    "text, fired, mismatch, sentence",
    [
        ("github.com/login", "popular_main_1k", False, "github.com is a widely used site (top 1,000)"),
        ("accounts.google.com/signin", "popular_main_1k", False, "google.com is a widely used site (top 1,000)"),
        # widely used, but the credit is not given: the sentence must not call the site unknown
        ("dashboard.midsize.com/login", None, False,
         "midsize.com is widely used, but only its main and sign-in addresses are given credit for that"),
        ("paypal.midsize.com/login", None, True, "The popularity of midsize.com is not counted for this address"),
        ("www.google.com/url?q=https://evil-site.xyz/login", None, False, "The popularity of google.com is not counted for this address"),
        ("paypa1.com/login", None, True, "paypa1.com is not among the 1,001 most widely used sites"),
        ("unknown-shop.example/login", None, False, "unknown-shop.example is not among the 1,001 most widely used sites"),
    ],
)
def test_the_popularity_sentence_says_what_the_list_really_says(text, fired, mismatch, sentence):
    values = {"popular_main_1k": float(fired == "popular_main_1k"), "popular_main_10k": 0.0, "popular_main_100k": 0.0,
              "brand_in_subdomain": float(mismatch), "brand_in_domain": 0.0, "brand_typo": 0.0}
    direction = DOWN if fired else UP
    assert explain.popularity_sentence(text, values, POPULAR, direction) == sentence


def test_a_popularity_sentence_against_its_arrow_says_so():
    values = {"popular_main_1k": 1.0, "popular_main_10k": 0.0, "popular_main_100k": 0.0}
    assert explain.popularity_sentence("github.com/login", values, POPULAR, UP) == (
        "github.com is a widely used site (top 1,000)" + TOWARDS_PHISHING
    )
    nothing = dict.fromkeys(values, 0.0)
    assert explain.popularity_sentence("unknown-shop.example/", nothing, POPULAR, DOWN) == (
        "unknown-shop.example is not among the 1,001 most widely used sites" + IN_ITS_FAVOUR
    )
    assert explain.popularity_sentence("unknown-shop.example/", nothing, None, UP) == "The site is not among the widely used ones"


def test_the_hosting_sentence_agrees_with_its_arrow():
    assert explain.hosting_sentence("someone.github.io/x", 1.0, POPULAR, UP) == (
        "Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted"
    )
    assert explain.hosting_sentence("someone.github.io/x", 1.0, POPULAR, DOWN) == (
        "Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted" + IN_ITS_FAVOUR
    )
    assert explain.hosting_sentence("example.com/", 0.0, POPULAR, DOWN) == "Not hosted on a platform where anyone can publish pages"
    assert explain.hosting_sentence("example.com/", 0.0, POPULAR, UP) == (
        "Not hosted on a platform where anyone can publish pages" + TOWARDS_PHISHING
    )


# --------------------------------------------------------------------------------------------------
# one fact, one reason (any model: only the grouping is tested, not what was learned)
# --------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def trained(tiny_urls, tmp_path_factory):
    """A tiny model with a popularity list, so that every v1.1 feature is part of it."""
    directory = tmp_path_factory.mktemp("explain-reasons")
    legitimate = sorted(set(tiny_urls.loc[tiny_urls["label"] == 0, "domain"]))[:60]
    path = directory / "popular_domains_tiny.txt"
    path.write_text("".join(f"{domain}\n" for domain in [*legitimate, "github.io", "bit.ly"]), encoding="utf-8", newline="\n")
    popular = reputation.PopularDomains.from_file(path, reputation.sha256_file(path))
    frame = pd.concat([tiny_urls, build_feature_frame(tiny_urls["url"].tolist(), popular)], axis=1)
    held = frame["domain"].isin(frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    return model.fit_final(frame[~held].reset_index(drop=True), frame[held].reset_index(drop=True),
                           C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid", popular=popular)


def everything(trained, url: str) -> tuple[list[dict], explain.Contributions]:
    frame = build_feature_frame([url], trained.popular)
    return explain.all_reasons(trained, frame)[0], explain.contributions(trained, frame)[0]


def topics(items: list[dict]) -> set[str]:
    return {item["topic"] for item in items}


def weight_of(items: list[dict], topic: str) -> float:
    return next(item["weight"] for item in items if item["topic"] == topic)


def features_of(*names: str) -> list[str]:
    return [spec.name for spec in FEATURE_SPECS if spec.topic in names]


def test_sign_in_words_make_one_reason_with_the_net_effect_of_their_three_features(trained):
    items, part = everything(trained, "https://unknown-shop.example/account/login")
    assert [item["topic"] for item in items].count("sign_in_words") == 1
    assert not topics(items) & {"words_host", "words_path", "words_unvouched"}
    net = sum(part.numeric[name] for name in ("n_suspicious_words_host", "n_suspicious_words_path", "sign_in_words_unvouched"))
    assert weight_of(items, "sign_in_words") == pytest.approx(net)
    words = [item["text"] for item in items if "sign-in or account word" in item["text"]]
    assert len(words) == 1 and "'account', 'login'" in words[0]
    assert not any("typical of phishing" in item["text"] for item in items)


def test_an_ip_host_is_one_reason_that_takes_in_its_digits_dots_and_letters(trained):
    items, part = everything(trained, "http://192.168.1.10/paypal/login.php")
    absorbed = ("characters", "host_size", "host_randomness", "dots", "subdomains", "popularity")
    assert "ip_host" in topics(items) and not topics(items) & set(absorbed)
    expected = sum(part.numeric[name] for name in features_of("ip_host", *absorbed)) + part.tld_weight
    assert weight_of(items, "ip_host") == pytest.approx(expected)
    ip = next(item for item in items if item["topic"] == "ip_host")
    assert ip["text"].startswith("Uses a raw IP address instead of a domain name")
    for phrase in ("digit(s)", "Contains no digits", "share of the URL is letters", "dots", "vowels", "ordinary words",
                   "Has no subdomain", "subdomain level", "domain name itself"):
        assert not any(phrase in item["text"] for item in items if item["topic"] != "ngrams"), phrase
    assert "punctuation" in topics(items)  # unrelated to an IPv4 address: stays a reason of its own


def test_an_ipv6_host_also_takes_in_its_colons_and_brackets(trained):
    items, part = everything(trained, "http://[2001:db8::1]/login")
    assert "ip_host" in topics(items) and "punctuation" not in topics(items)


def test_an_e_mail_address_is_one_reason_unless_the_at_sign_is_in_the_host_part(trained):
    items, part = everything(trained, "https://example.org/contact?mail=someone@example.com")
    assert "email" in topics(items) and "at_sign" not in topics(items)
    assert weight_of(items, "email") == pytest.approx(sum(part.numeric[name] for name in features_of("email", "at_sign")))
    both, _ = everything(trained, "https://someone@example.org/contact?mail=someone@example.com")
    assert {"email", "at_sign"} <= topics(both)  # text before '@' in the host part is a fact of its own
    plain, _ = everything(trained, "https://someone@example.org/contact")
    assert "at_sign" in topics(plain)


def test_a_punycode_host_no_longer_takes_in_hyphens_and_digits(trained):
    # Until v1.1 the punycode reason took in the hyphens, the digits and the randomness of the host,
    # because they were those of the encoding. Since v1.2 hyphens and digits are counted on the name
    # as written ("сайт" has neither), so each is a fact of its own again. The randomness of the
    # host (vowels, mix of characters) stays inside the reason about the name: its sentences speak
    # of Latin letters. (A name that also imitates a well-known one: tests/test_explain_v16.py.)
    items, part = everything(trained, "https://xn--80aswg.xn--p1ai/signin")
    assert {"punycode", "hyphens", "characters"} <= topics(items) and "host_randomness" not in topics(items)
    expected = sum(part.numeric[name] for name in features_of("punycode", "host_randomness"))
    assert weight_of(items, "punycode") == pytest.approx(expected)


def test_a_platform_or_shortener_says_once_that_its_popularity_does_not_count(trained):
    hosted, _ = everything(trained, "https://random-verify-acc.github.io/paypal/login")
    assert "hosting_platform" in topics(hosted) and "popularity" not in topics(hosted)
    assert sum("popular" in item["text"] or "widely used" in item["text"] for item in hosted if item["topic"] != "sign_in_words") == 1
    short, _ = everything(trained, "https://bit.ly/3xVerifyAcct")
    assert "shortener" in topics(short) and not topics(short) & {"popularity", "hosting_platform"}


def test_an_ordinary_url_keeps_its_reasons_apart(trained):
    items, _ = everything(trained, "https://www.gardenbooks12.com/a-b/c?d=1")
    assert {"hyphens", "characters", "dots", "subdomains", "host_size", "popularity", "sign_in_words", "path", "query"} <= topics(items)


SAMPLE = [
    "https://github.com/login", "http://192.168.1.10/paypal/login.php", "http://[2001:db8::1]/login",
    "https://xn--pypal-4ve.com/signin", "https://example.org/contact?mail=someone@example.com",
    "https://random-verify-acc.github.io/paypal/login", "https://bit.ly/3xVerifyAcct", "https://www.wikipedia.org/",
    "http://paypal.com@198.51.100.77/login", "http://secure-update.example.top:8080/account/verify?id=123&session=abc",
]


def test_no_contribution_is_lost_or_counted_twice_by_the_grouping(trained, tiny_urls):
    urls = SAMPLE + tiny_urls["url"].tolist()[:60]
    frame = build_feature_frame(urls, trained.popular)
    for items, part in zip(explain.all_reasons(trained, frame), explain.contributions(trained, frame), strict=True):
        from_features = [item for item in items if item["topic"] not in ("tld", "ngrams")]
        names = [item["topic"] for item in from_features]
        assert len(names) == len(set(names))  # one reason per fact
        expected = sum(part.numeric.values()) + (part.tld_weight if part.tld == "(ip)" else 0.0)
        assert sum(item["weight"] for item in from_features) == pytest.approx(expected, abs=1e-6)


def test_every_candidate_sentence_of_a_model_agrees_with_its_arrow(trained, tiny_urls):
    urls = SAMPLE + tiny_urls["url"].tolist()
    said_so = 0
    for items in explain.all_reasons(trained, build_feature_frame(urls, trained.popular)):
        for item in items:
            direction = UP if item["weight"] > 0 else DOWN
            assert item["direction"] == ("increases" if direction == UP else "decreases")
            assert "{" not in item["text"] and "}" not in item["text"]
            if item["topic"] == "tld":
                assert ("leans towards phishing" in item["text"]) == (direction == UP)
            elif item["topic"] == "ngrams":
                assert ("resembles phishing" in item["text"]) == (direction == UP)
            elif item["text"].endswith(TOWARDS_PHISHING):
                assert direction == UP
                said_so += 1
            elif item["text"].endswith(IN_ITS_FAVOUR):
                assert direction == DOWN
                said_so += 1
            else:  # no explicit statement: the sentence must be one a reader takes the same way as the model
                assert item["expects"] == direction, item
            if any(phrase in item["text"] for phrase in JUDGEMENTS):
                assert direction == UP, item
    assert said_so > 50  # the tiny model does read many facts the other way round; the rule is exercised


def test_the_shown_reasons_are_the_strongest_candidates_with_the_same_wording(trained):
    frame = build_feature_frame(SAMPLE, trained.popular)
    for shown, items in zip(explain.reasons(trained, frame), explain.all_reasons(trained, frame), strict=True):
        assert 1 <= len(shown) <= config.MAX_REASONS
        candidates = {(item["text"], item["direction"], round(item["weight"], 3)) for item in items}
        for reason in shown:
            assert set(reason) == {"text", "direction", "weight"}  # the public shape is unchanged
            assert (reason["text"], reason["direction"], reason["weight"]) in candidates


def test_a_model_from_before_v11_is_still_explained(tiny_frame):
    # no reputation features in that model: sign-in words are worded plainly and popularity is not mentioned
    import types

    from phishguard.features import FEATURE_NAMES, POPULARITY_FEATURES

    old_names = [name for name in FEATURE_NAMES if name not in (*POPULARITY_FEATURES, "sign_in_words_unvouched", "brand_typo")]
    pipeline = model.build_pipeline("final", C=1.0, min_df=1, tld_min_frequency=1, numeric_features=old_names)
    old = types.SimpleNamespace(pipeline=pipeline.fit(tiny_frame, tiny_frame["label"]), popular=None)
    items = explain.all_reasons(old, build_feature_frame(["https://unknown-shop.example/account/login"]))[0]
    assert "sign_in_words" in topics(items) and "popularity" not in topics(items)
    assert not any("widely used" in item["text"] for item in items)
    words = next(item for item in items if item["topic"] == "sign_in_words")
    assert words["text"].startswith("Contains 2 sign-in or account words ('account', 'login')")


# --------------------------------------------------------------------------------------------------
# the released model
# --------------------------------------------------------------------------------------------------

needs_real_model = pytest.mark.skipif(
    not (config.MODELS_DIR / config.MODEL_FILENAME).is_file(), reason="run `phishguard train` first"
)
DEFINITION_OF_DONE = [
    "https://github.com/login", "https://accounts.google.com/signin", "https://www.paypal.com/signin",
    "http://paypal.com.secure-login.xyz/signin", "https://paypa1.com/login", "https://random-verify-acc.github.io/paypal/login",
    "http://192.168.1.10/paypal/login.php", "https://www.wikipedia.org/",
]


def _real_urls() -> list[str]:
    urls = list(DEFINITION_OF_DONE)
    for path in (*config.TARGETED_SETS.values(), config.CHALLENGE_PATH):
        urls += pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["url"].tolist()
    return urls


@needs_real_model
def test_released_model_never_shows_a_sentence_against_its_arrow_or_a_fact_twice():
    from phishguard.predict import predict_many

    results = [result for result in predict_many(_real_urls()) if not result.error]
    assert len(results) > 700
    for result in results:
        texts = [reason["text"] for reason in result.reasons]
        assert sum("sign-in or account word" in text for text in texts) <= 1, result.url
        assert not any("typical of phishing" in text for text in texts), result.url
        if any("raw IP address" in text for text in texts):
            assert not any("digit(s)" in text or "share of the URL is letters" in text or "vowels" in text for text in texts), result.url
        authority = result.url.split("//", 1)[-1].split("/", 1)[0]
        if any("e-mail address" in text for text in texts) and "@" not in authority:
            assert not any(text.startswith("Contains '@'") for text in texts), result.url
        for reason in result.reasons:
            rises = reason["direction"] == "increases"
            if any(phrase in reason["text"] for phrase in JUDGEMENTS) or reason["text"].endswith(TOWARDS_PHISHING):
                assert rises, (result.url, reason)
            if reason["text"].endswith(IN_ITS_FAVOUR) or "is a widely used site" in reason["text"] or "where that is expected" in reason["text"]:
                assert not rises, (result.url, reason)


@needs_real_model
def test_released_model_gives_the_named_examples_of_the_brief_one_clean_reason_each():
    from phishguard.predict import predict

    ip = [reason["text"] for reason in predict("http://192.168.1.10/paypal/login.php").reasons]
    assert sum("IP address" in text for text in ip) == 1 and not any("digit(s)" in text for text in ip)
    for url, domain in (("https://github.com/login", "github.com"), ("https://accounts.google.com/signin", "google.com"),
                        ("https://www.paypal.com/signin", "paypal.com")):
        result = predict(url)
        assert result.risk_level == "Low"
        assert {"text": f"{domain} is a widely used site (top 1,000)", "direction": "decreases"}.items() <= next(
            reason for reason in result.reasons if "widely used site" in reason["text"]).items()
    trained = model.load_model()[0]
    wikipedia = explain.all_reasons(trained, build_feature_frame(["https://www.wikipedia.org/"], trained.popular))[0]
    short = next(item for item in wikipedia if item["topic"] == "url_size")
    assert short["text"].startswith("The URL is short (13 characters)")
    assert short["text"].endswith(TOWARDS_PHISHING) == (short["direction"] == "increases")
