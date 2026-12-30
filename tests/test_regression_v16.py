"""Regression tests of the live release (1.6): what the saved model must keep doing.

The limits of v1.1 to v1.5 stand unchanged (their tests lived in ``test_regression_v11.py`` to
``test_regression_v15.py`` while those models were the saved model): the sign-in set, the look-alike
set, hosted phishing, internationalised names, the thresholds, the URLs of both Definitions of Done.
v1.3 adds its sets (tenant names, look-alikes of names that are on no brand list, the hosting list
against the newer phishing file), the pooled long-tail limit and its own Definition of Done; v1.5
won back the two look-alikes that 1.4 had let fall to Low; v1.6 judges a lure name by the name. Its
other aim, fewer ordinary sites called phishing for the ending of their name, was not reached
(decision D-139), and a test here keeps the documents from saying otherwise.

These tests need the real data and a model of this release (``scripts/run_all.ps1``); in a checkout
without one they are skipped. A new release may move the numbers, never past these limits. If a
limit has to move, that is a decision for ``DECISIONS.md``, not an edit made here in passing.
"""

from __future__ import annotations

import json

import pandas as pd
import pytest

from phishguard import config, crawlindex, data, features, hosting, model, scorecard, scorecard_v13, scorecard_v16
from phishguard.features import host_registered_domain, parse_url, refang
from phishguard.predict import predict_many


def _saved_version() -> str | None:
    path = config.MODELS_DIR / config.METADATA_FILENAME
    return json.loads(path.read_text(encoding="utf-8")).get("model_version") if path.is_file() else None


needs_real_model = pytest.mark.skipif(
    not (config.MODELS_DIR / config.MODEL_FILENAME).is_file() or _saved_version() != config.MODEL_VERSION,
    reason="run scripts/run_all.ps1 first (no model of this release in models/)",
)
V10 = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
V11 = json.loads(config.BASELINE_V11_PATH.read_text(encoding="utf-8"))
V12 = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))
SCORECARD_PATH = config.REPORTS_DIR / f"{scorecard_v16.SCORECARD_STEM}.json"

SIGN_IN_PAGES = [
    ("https://github.com/login", "github.com"),
    ("https://accounts.google.com/signin", "google.com"),
    ("https://www.paypal.com/signin", "paypal.com"),
]
PHISHING = [
    "http://paypal.com.secure-login.xyz/signin",  # brand in the subdomain of an unrelated domain
    "https://paypa1.com/login",  # look-alike spelling
    "https://random-verify-acc.github.io/paypal/login",  # user content on a widely used platform
    "http://192.168.1.10/paypal/login.php",  # raw IP address
    "https://xn--pypal-4ve.com/signin",  # v1.2: a brand written with a letter of another alphabet
    "https://secure-update-acc.blogspot.cz/login",  # v1.2: a blog on a Blogspot country domain
]
LOOK_ALIKE_KINDS = ("foreign_letter", "digit_swap", "letter_pair", "mixed_alphabet")  # every kind but the typing errors


def _levels(items: list[dict]) -> list[str]:
    return [item["risk_level"] for item in items]


@pytest.fixture(scope="module")
def targeted() -> dict:
    sets = {**config.TARGETED_SETS, **config.TARGETED_SETS_V12, **config.TARGETED_SETS_V13}
    return {name: scorecard.run_targeted(path) for name, path in sets.items()}


# --------------------------------------------------------------------------------------------------
# the three targeted sets of v1.1
# --------------------------------------------------------------------------------------------------


@needs_real_model
def test_legitimate_sign_in_pages_stay_inside_the_limits_of_the_brief(targeted):
    report = targeted["legit_signin"]
    assert report["rows"] == 440 and report["errors"] == 0
    assert report["share_high"] <= scorecard.MAX_SIGNIN_HIGH, f"{report['high']} of 440 at High"  # at most 5%
    assert report["share_medium_or_high"] <= scorecard.MAX_SIGNIN_FLAGGED  # at most 10% flagged at all
    assert report["high"] < V10["targeted"]["legit_signin"]["high"] / 10  # v1.0: 374


@needs_real_model
def test_sign_in_pages_on_the_main_and_sign_in_hosts_of_well_known_sites_are_not_called_phishing(targeted):
    # these are the addresses the popularity credit exists for; one in a hundred may slip, not more
    own = []
    for item in targeted["legit_signin"]["items"]:
        host = parse_url(refang(item["url"])).host
        domain = host_registered_domain(host)
        if host in (domain, "www." + domain) or host.split(".")[0] in crawlindex.HOST_LABELS:
            own.append(item)
    assert len(own) == 210
    assert sum(item["risk_level"] == "High" for item in own) <= len(own) // 100
    assert sum(item["risk_level"] != "Low" for item in own) <= len(own) // 20


@needs_real_model
def test_look_alikes_and_brand_tricks_are_caught_as_well_as_by_v10(targeted):
    report = targeted["lookalike_tricks"]
    assert report["rows"] == 118 and report["errors"] == 0
    assert report["share_high"] >= scorecard.MIN_LOOKALIKES_CAUGHT  # at least 95%
    assert report["high"] >= V10["targeted"]["lookalike_tricks"]["high"]  # no drop from v1.0 (117)
    for category, entry in report["by_category"].items():  # no kind of trick may fall through as a whole
        assert entry["high"] >= 0.8 * entry["rows"], category
    assert report["by_category"]["homograph"]["high"] == report["by_category"]["homograph"]["rows"] == 7
    assert report["by_category"]["punycode"]["high"] == report["by_category"]["punycode"]["rows"] == 7


@needs_real_model
def test_phishing_on_hosting_platforms_is_caught_as_well_as_by_v10(targeted):
    report = targeted["hosted_phishing"]
    assert report["rows"] == 78 and report["errors"] == 0
    assert report["high"] >= V10["targeted"]["hosted_phishing"]["high"]  # no drop from v1.0 (78 of 78)


# --------------------------------------------------------------------------------------------------
# the two targeted sets of v1.2
# --------------------------------------------------------------------------------------------------


@needs_real_model
def test_legitimate_sites_with_internationalised_names_stay_inside_the_limit_of_the_brief(targeted):
    report = targeted["legit_idn"]
    assert report["rows"] == 437 and report["errors"] == 0
    assert report["share_high"] <= scorecard_v13.MAX_IDN_HIGH, f"{report['high']} of 437 at High"  # at most 10%
    assert report["high"] < V11["targeted"]["legit_idn"]["high"] / 5  # v1.1: 432


@needs_real_model
def test_a_blog_with_a_page_or_a_tell_tale_name_is_caught_and_no_blog_name_makes_an_address_low(targeted):
    # Target 12 of v1.3 (decision D-081). A bare blog address with a name without meaning is judged by
    # what the training data knows of bare Blogspot addresses, about one in two; what must hold is that
    # it is never Low and that the name its author chose cannot make it so.
    report = targeted["blogspot_country"]
    assert report["rows"] == 40 and report["errors"] == 0
    notes = pd.read_csv(config.TARGETED_SETS_V12["blogspot_country"], dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["note"]
    kinds = scorecard_v13.blogspot_kinds(report["items"], notes.tolist())
    assert kinds["telltale_or_page"]["rows"] == 30 and kinds["bare_plain"]["rows"] == 10
    # v1.5 missed the limit of 29 of 30 by two (decision D-121), and v1.6, fitted on the same tables, does so again: three
    # tell-tale names without a page are Medium. The rule for lure names cannot help where there is no page.
    assert kinds["telltale_or_page"]["high"] >= 27 and scorecard_v13.MIN_BLOGSPOT_CAUGHT == 29
    assert kinds["telltale_or_page"]["low"] == 0 and kinds["bare_plain"]["low"] == 0
    with_a_page = [item for item in report["items"] if parse_url(refang(item["url"])).path not in ("", "/")]
    assert len(with_a_page) == 20 and all(item["risk_level"] == "High" for item in with_a_page)  # the limit of v1.2
    assert report["high"] > V11["targeted"]["blogspot_country"]["high"]


# --------------------------------------------------------------------------------------------------
# the sets of v1.3
# --------------------------------------------------------------------------------------------------


@needs_real_model
def test_a_tenant_with_a_page_or_a_tell_tale_name_is_caught_and_a_bare_one_is_not_waved_through(targeted):
    report = targeted["tenant_names"]  # target 13
    assert report["rows"] == 80 and report["errors"] == 0
    kinds = report["by_category"]
    caught = kinds["bare_telltale"]["high"] + kinds["with_page"]["high"]
    assert caught >= scorecard_v13.MIN_TENANT_CAUGHT * (kinds["bare_telltale"]["rows"] + kinds["with_page"]["rows"])
    plain = kinds["bare_plain"]
    assert plain["rows"] == 40 and plain["rows"] - plain["low"] >= scorecard_v13.MIN_TENANT_NOT_LOW * plain["rows"]


@needs_real_model
def test_two_tenants_of_one_platform_with_names_without_meaning_get_the_same_side_of_every_threshold(targeted):
    # the name is not read by the n-grams, so two meaningless names can differ only by their counts
    by_platform: dict[str, set[str]] = {}
    for item in targeted["tenant_names"]["items"]:
        if item["category"] == "bare_plain":
            host = parse_url(refang(item["url"])).host
            by_platform.setdefault(host.split(".", 1)[1], set()).add(item["risk_level"])
    assert len(by_platform) == 20 and all(len(levels) == 1 for levels in by_platform.values()), by_platform


@needs_real_model
def test_look_alikes_of_names_on_no_brand_list_are_caught_unless_they_are_typing_errors(targeted):
    # Target 14 of the brief asked for 90% of the whole set and is recorded as FAIL: 40 of the 128
    # entries are typing errors, and no rule tells such a slip from an ordinary name without a brand
    # list (decision D-087). What the release does reach is the floor here.
    report = targeted["lookalike_unlisted"]
    assert report["rows"] == 128 and report["errors"] == 0
    kinds = report["by_category"]
    made = [kinds[name] for name in LOOK_ALIKE_KINDS]
    assert sum(entry["rows"] for entry in made) == 88
    assert sum(entry["high"] for entry in made) >= 0.95 * 88  # look-alike characters and mixed alphabets
    # Model 1.4 had let two bare look-alikes of wikipedia.org fall to Low (D-115). Since v1.5 an address with a
    # look-alike spelling is at least Medium, whatever the rest of it says (D-119).
    assert not [item["url"] for item in report["items"] if item["category"] in LOOK_ALIKE_KINDS and item["risk_level"] == "Low"]
    for name in LOOK_ALIKE_KINDS:
        assert kinds[name]["high"] >= 0.8 * kinds[name]["rows"], name
    assert report["high"] >= V12["targeted"]["lookalike_unlisted"]["high"] + 40  # model 1.2: 49 of 128


@needs_real_model
def test_the_hosting_list_recognises_the_platforms_of_a_phishing_file_it_was_not_made_from():
    try:
        lines = scorecard_v13.newer_phishing_lines()
    except FileNotFoundError:
        pytest.skip("run `phishguard data` first")
    trained, _ = model.load_model()
    coverage = scorecard_v13.platform_coverage(lines, trained.popular)  # target 15
    assert coverage["domains"] >= 100
    assert coverage["share"] >= scorecard_v13.MIN_PLATFORM_COVERAGE, coverage


# --------------------------------------------------------------------------------------------------
# the thresholds
# --------------------------------------------------------------------------------------------------


@needs_real_model
def test_validation_and_both_long_tail_sets_keep_their_false_positive_limits():
    _, metadata = model.load_model()
    assert metadata["validation"]["operating"]["fpr"] <= config.TARGET_FPR + 1e-12  # at most 1%
    tail = metadata["long_tail_guard"]
    assert tail["rows"] == 13_859  # the legitimate URLs of the hold-out of v1.3 and of the August table (decision D-113)
    assert tail["high"]["rate"] <= config.LONG_TAIL_FPR + 1e-12
    assert tail["medium"]["rate"] <= config.LONG_TAIL_MEDIUM_FPR + 1e-12  # at most 10%


@needs_real_model
def test_the_model_stays_at_the_standing_recall_where_the_validation_split_alone_decides():
    # The standing limit of v1.0 and v1.1, held at the threshold where it was defined: the release
    # operates at a stricter one since v1.2 (decision D-069), and there target 7 is recorded as FAIL.
    trained, metadata = model.load_model()
    frame = data.load_feature_frame("validation", popular=trained.popular)
    phishing = trained.probabilities(frame)[frame["label"].to_numpy() == 1]
    without_the_long_tail_limit = metadata["long_tail_guard"]["high"]["threshold_without"]
    needed = (V10["validation"]["recall"] - scorecard.MAX_RECALL_DROP) * len(phishing)
    assert len(phishing) == 14_831 and int((phishing >= without_the_long_tail_limit).sum()) >= needed


# --------------------------------------------------------------------------------------------------
# the URLs of the Definitions of Done of v1.1 and v1.2
# --------------------------------------------------------------------------------------------------


@needs_real_model
@pytest.mark.parametrize(("url", "domain"), SIGN_IN_PAGES)
def test_a_real_sign_in_page_is_legitimate_and_the_reasons_name_the_popularity_of_the_site(url, domain):
    from phishguard.predict import predict

    result = predict(url)
    assert (result.label, result.risk_level) == ("legitimate", "Low")
    popularity = [reason for reason in result.reasons if reason["text"] == f"{domain} is a widely used site (top 1,000)"]
    assert len(popularity) == 1 and popularity[0]["direction"] == "decreases"


@needs_real_model
@pytest.mark.parametrize("url", PHISHING)
def test_look_alike_hosted_and_ip_phishing_stay_at_high_risk(url):
    from phishguard.predict import predict

    result = predict(url)
    assert (result.label, result.risk_level) == ("phishing", "High")
    assert not any("is a widely used site" in reason["text"] for reason in result.reasons)  # nothing vouches for these


@needs_real_model
def test_a_user_content_page_is_told_that_the_popularity_of_its_platform_does_not_count():
    from phishguard.predict import predict

    texts = [reason["text"] for reason in predict("https://random-verify-acc.github.io/paypal/login").reasons]
    assert "Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted" in texts


@needs_real_model
def test_a_plain_home_page_of_a_well_known_site_stays_legitimate():
    from phishguard.predict import predict

    result = predict("https://www.wikipedia.org/")
    assert (result.label, result.risk_level) == ("legitimate", "Low")


@needs_real_model
@pytest.mark.parametrize("url", ["https://xn--80aswg.xn--p1ai/", "https://сайт.рф/"])
def test_a_plain_name_in_another_alphabet_is_not_called_phishing_in_either_spelling(url):
    from phishguard.predict import predict

    result = predict(url)
    assert result.error is None and result.risk_level != "High" and result.label == "legitimate"


@needs_real_model
def test_the_two_spellings_of_a_name_get_the_same_verdict():
    from phishguard.predict import predict

    for written, wire in (("https://сайт.рф/", "https://xn--80aswg.xn--p1ai/"), ("https://müller.de/kontakt", "https://xn--mller-kva.de/kontakt")):
        first, second = predict(written), predict(wire)
        assert (first.probability, first.risk_level) == (second.probability, second.risk_level)


@needs_real_model
def test_a_blog_gets_the_same_verdict_under_its_country_address_and_its_main_address():
    from phishguard.predict import predict

    for name in ("secure-update-acc", "qevradul"):
        country, main = predict(f"https://{name}.blogspot.cz/"), predict(f"https://{name}.blogspot.com/")
        assert (country.probability, country.risk_level) == (main.probability, main.risk_level)


# --------------------------------------------------------------------------------------------------
# the Definition of Done of v1.3
# --------------------------------------------------------------------------------------------------


@needs_real_model
def test_a_brand_with_a_foreign_letter_is_high_and_no_reason_calls_it_a_typing_error():
    from phishguard.predict import predict

    result = predict("https://xn--pypal-4ve.com/signin")  # point 2
    assert (result.label, result.risk_level) == ("phishing", "High")
    assert not any("typing error" in reason["text"] for reason in result.reasons)
    spelled = [reason for reason in result.reasons if "reads as the well-known brand 'paypal'" in reason["text"]]
    assert len(spelled) == 1 and spelled[0]["direction"] == "increases"
    assert "written with a letter of another alphabet" in spelled[0]["text"]
    # and the bare address, which the correction of the sentence must not have made weaker (decision D-092)
    assert predict("https://xn--pypal-4ve.com/").risk_level == "High"


def test_the_longest_word_of_a_thai_name_is_counted_with_its_marks():
    name = "ท่องเที่ยว"  # point 3: ten characters, three of them marks that belong to a letter
    assert features.extract_features(f"https://{name}.com/")["longest_token_length"] == len(name) == 10


@needs_real_model
def test_a_bare_blog_address_with_a_meaningless_name_is_not_low_and_no_reason_quotes_its_name():
    from phishguard.predict import predict

    result = predict("https://qevradul.blogspot.cz/")  # point 4
    assert result.risk_level != "Low"
    assert not any("qevradul" in reason["text"] for reason in result.reasons)
    for reason in result.reasons:
        if "resembles" in reason["text"] and "*" in reason["text"]:
            assert "the model does not read it" in reason["text"]


@needs_real_model
def test_a_page_on_graph_org_is_told_that_it_is_on_a_platform_where_anyone_can_publish():
    from phishguard.predict import predict

    result = predict("https://graph.org/Kundenservice-12-03")  # point 5
    hosting = [reason for reason in result.reasons if "anyone can publish pages (graph.org)" in reason["text"]]
    assert len(hosting) == 1 and hosting[0]["direction"] == "increases"
    assert not any("graph.org is a widely used site" in reason["text"] for reason in result.reasons)


@needs_real_model
def test_a_look_alike_of_an_unlisted_name_in_a_foreign_letter_is_flagged_with_a_look_alike_reason(targeted):
    from phishguard.predict import predict

    # Point 6 of v1.3, first statement. With a page it is High. The bare address was Low with model 1.4 (D-115)
    # and is at least Medium since v1.5 (D-119).
    name = "https://wikiped" + chr(0x0456) + "a.org/"
    for url, level in ((name + "login", ("High",)), (name, ("High", "Medium"))):
        result = predict(url)
        assert result.risk_level in level, (url, result.risk_level, result.probability)
        spelled = [reason for reason in result.reasons if "reads as 'wikipedia', the name of a widely used site" in reason["text"]]
        assert len(spelled) == 1 and spelled[0]["direction"] == "increases", result.reasons
    foreign = targeted["lookalike_unlisted"]["by_category"]["foreign_letter"]
    assert foreign["rows"] == 28 and foreign["high"] >= 26 and foreign["low"] == 0


@needs_real_model
def test_typing_errors_of_unlisted_names_are_not_called_look_alikes_and_are_judged_by_the_rest_of_the_address(targeted):
    # Point 6, second statement ("so is one with a single typing error and a sign-in path"), is not
    # met and is reported that way: there is no rule for a typing error in a name that is on no brand
    # list (decision D-087), so such an address is judged by the rest of it. At release 9 of the 20
    # with a sign-in path are High, 6 Medium and 5 Low (`wikipedai.org/login` is Low); a first guess
    # of "at least 10", written before the long-tail limit moved to 1.5%, was wrong by one. The
    # numbers here are what the release does, so that a later release cannot do less unnoticed.
    popular = model.load_model()[0].popular
    typos = [item for item in targeted["lookalike_unlisted"]["items"] if item["category"] == "typo"]
    with_a_path = [item for item in typos if parse_url(refang(item["url"])).path not in ("", "/")]
    assert len(typos) == 40 and len(with_a_path) == 20
    assert sum(item["risk_level"] == "High" for item in with_a_path) >= 9  # model 1.4: 12 (of all 40)
    assert sum(item["risk_level"] != "Low" for item in with_a_path) >= 15
    assert all(features.host_spelling(refang(item["url"]), popular) is None for item in typos)


# --------------------------------------------------------------------------------------------------
# the saved scorecard
# --------------------------------------------------------------------------------------------------


def test_the_saved_scorecard_of_16_belongs_to_the_archived_model_and_keeps_every_verdict():
    """A record since 1.7: the counts of the live model on the fixed sets are compared with this card by target 9 of the
    scorecard of 1.7 (no count may be worse)."""
    if not SCORECARD_PATH.is_file():
        pytest.skip("run `phishguard evaluate` first")
    card = json.loads(SCORECARD_PATH.read_text(encoding="utf-8"))
    assert card["model_version"] == "1.6" and card["model_sha256"] == "fd8f0087bee5093e63dcd22b5fbe8376d55c61dfc74bb137a00c6676ae1aaf00"  # models/archive/phishguard_model_1.6.joblib
    assert card["targets"] == scorecard_v16.targets(card)  # the table follows from the numbers in the same file
    assert [(line["number"], line["verdict"]) for line in card["targets"]] == [
        (1, "PASS"),  # F, N and L: frozen by their hashes, no domain in common with any table
        (2, "PASS"),  # model 1.5 scored first
        (3, "FAIL"),  # N: 45.29% of ordinary sites at High, as in 1.5 (half was asked)
        (4, "FAIL"),  # N: 80.73% at Medium or High, as in 1.5 (two thirds were asked)
        (5, "FAIL"),  # N, weighted by how common the endings are: 29.09%, as in 1.5
        (6, "PASS"),  # F: 92 of 6,291 ordinary pages at High, 1.46% (2.0% allowed; F holds few pages under these endings, D-138)
        (7, "PASS"),  # F: phishing at High 55.10%, as in 1.5
        (8, "PASS"),  # F: phishing at Medium or High 80.80%, as in 1.5
        (9, "FAIL"),  # F against N, one site in ten flagged: 23.92%, as in 1.5 (10 points more were asked)
        (10, "PASS"),  # L: no page behind a lure name lowers its level (1.5: 169 of 960)
        (11, "PASS"),  # the spent sets: as in 1.5
        (12, "FAIL"),  # no count is worse than in 1.5, but 17 typing errors are at Low, as in 1.5 ("none" was asked)
        (13, "PASS"),  # validation recall 69.85%, as in 1.5
        (14, "NOT VERIFIED"),  # the build and the suite answer that one (docs/PROGRESS.md, final audit)
    ]
    # a model that was rejected (D-139) may stand before the released one; test_release_v16.py says which
    assert len(card["holdout_uses"]) <= 2 and card["holdout_uses"][-1]["recipe_sha256"] == card["recipe_sha256"]


def test_the_documents_may_not_call_16_fairer_or_a_better_catcher_of_new_phishing():
    """1.6 is fitted on the tables of 1.5. What it does better is the page behind a lure name, and nothing else."""
    if not SCORECARD_PATH.is_file():
        pytest.skip("run `phishguard evaluate` first")
    card = json.loads(SCORECARD_PATH.read_text(encoding="utf-8"))
    f, n = card["f"], card["n"]["frozen"]
    for part in (f["recall_at_own_threshold"], f["medium_or_high"], f["legitimate_at_high"], n["high"], n["medium_or_high"]):
        assert abs(part["difference"]) < 0.005
    assert n["high"]["new"] > 0.4 and n["medium_or_high"]["new"] > 0.75  # ordinary sites under distrusted endings: still unsolved
    assert sum(kind["milder_in_1_5"] for kind in card["lures"].values()) > sum(kind["milder"] for kind in card["lures"].values())


# --------------------------------------------------------------------------------------------------
# the reasons never read against their arrow
# --------------------------------------------------------------------------------------------------


@needs_real_model
def test_no_reason_of_the_new_sets_reads_against_its_arrow_or_shows_a_tenant_name_in_a_quote():

    rows = pd.concat(
        [pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8") for path in config.TARGETED_SETS_V13.values()],
        ignore_index=True,
    )
    results = predict_many(rows["url"].tolist())
    assert len(results) == 208 and not any(result.error for result in results)
    for url, result in zip(rows["url"], results, strict=True):
        tenant = hosting.tenant_labels(features.strip_www(parse_url(url).host))
        for reason in result.reasons:
            rises = reason["direction"] == "increases"
            if reason["text"].endswith(", which counts as a sign of phishing here") or "which is how look-alike addresses are made" in reason["text"]:
                assert rises, (url, reason)
            if reason["text"].endswith(", which counts in its favour here"):
                assert not rises, (url, reason)
            if "reads as" in reason["text"] or "typing error away" in reason["text"]:
                assert rises, (url, reason)
            if tenant and reason["text"].startswith("The text '"):
                assert tenant not in reason["text"], (url, reason)


# --------------------------------------------------------------------------------------------------
# new in v1.6: a lure name is judged by the name
# --------------------------------------------------------------------------------------------------

ORDINARY_PAGES = ("/wiki/Main_Page", "/about", "/news/2026/12/22/story.html", "/2026/11/garden-show-opens-on-saturday")


@needs_real_model
def test_an_ordinary_page_behind_a_look_alike_never_lowers_its_verdict():
    """In the look-alike sets every address with a path has a lure in it, so they cannot show this. Model 1.4 called 62%
    of such look-alikes Low; 1.5 called none Low but nearly three in four only Medium, whatever the bare name got."""
    unlisted = pd.read_csv(config.TARGETED_SETS_V13["lookalike_unlisted"], dtype=str, keep_default_na=False)
    listed = pd.read_csv(config.TARGETED_SETS["lookalike_tricks"], dtype=str, keep_default_na=False)
    rows = pd.concat([unlisted[unlisted["category"].isin(LOOK_ALIKE_KINDS)], listed[listed["category"].isin(["typosquat", "homograph", "punycode"])]])
    hosts = sorted(set(rows["url"].str.extract(r"^(https?://[^/?#]+)")[0]))
    assert len(hosts) == 84
    alone = predict_many([host + "/" for host in hosts])
    assert not [result.url for result in alone if result.risk_level == "Low"]
    order = {"Low": 0, "Medium": 1, "High": 2}
    for page in ORDINARY_PAGES:
        for bare, result in zip(alone, predict_many([host + page for host in hosts]), strict=True):
            assert order[result.risk_level] >= order[bare.risk_level] and result.probability >= bare.probability - 1e-12, result.url
    assert all(result.risk_level == "High" for result in predict_many([host + "/login" for host in hosts]))


