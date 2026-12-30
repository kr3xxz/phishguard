"""Keeping the hosting list current (v1.3): the candidate rule, and the list it led to.

A registered domain is a candidate when a list of phishing URLs shows many different authors under
a widely used name: at least ``config.PLATFORM_CANDIDATE_MIN_HOSTS`` different hosts, or fewer hosts
but at least ``config.PLATFORM_CANDIDATE_MIN_URLS`` URLs, on a domain of the reference list that
the hosting list does not recognise. Every candidate is either listed or recorded as reviewed with
a reason; a test fails when one is neither, which is how the list stays current.
"""

from __future__ import annotations

import pytest

from phishguard import config, data, features, holdout, hosting, platforms


class _Popular:
    def __init__(self, domains: set[str]) -> None:
        self._domains = domains

    def rank(self, domain: str):
        return 7 if domain in self._domains else None


def _urls() -> list[str]:
    urls = [f"http://tenant{n}.freehost-test.com/login" for n in range(6)]  # ranked, six hosts, unknown: a candidate
    urls += [f"http://u{n}.ownwildcard-test.xyz/" for n in range(40)]  # many hosts, not ranked: a phisher's own domain
    urls += [f"https://user{n}.github.io/x" for n in range(9)]  # ranked and recognised already
    urls += [f"http://pages.onehost-test.com/page-{n}" for n in range(35)]  # one host, many pages
    urls += [f"http://dept{n}.unitest.ac.id/" for n in range(8)]  # an institution's hosts
    urls += [f"http://few{n}.small-test.org/" for n in range(4)] + ["http://198.51.100.9/a", "no url at all"]
    urls += ["http://www.tenant0.freehost-test.com/other"]  # www. is not another host
    return urls


POPULAR = _Popular({"freehost-test.com", "github.io", "onehost-test.com", "unitest.ac.id", "small-test.org"})


def test_candidates_are_ranked_domains_with_many_phishing_hosts_or_many_pages_that_the_list_does_not_know():
    found = {candidate.domain: candidate for candidate in platforms.candidates(_urls(), POPULAR)}
    assert set(found) == {"freehost-test.com", "onehost-test.com", "unitest.ac.id"}
    assert (found["freehost-test.com"].hosts, found["freehost-test.com"].urls, found["freehost-test.com"].kind) == (6, 7, "hosts")
    assert (found["onehost-test.com"].hosts, found["onehost-test.com"].urls, found["onehost-test.com"].kind) == (1, 35, "pages")
    assert found["unitest.ac.id"].institution and not found["freehost-test.com"].institution
    assert found["freehost-test.com"].rank == 7


def test_the_two_floors_come_from_the_configuration():
    assert (config.PLATFORM_CANDIDATE_MIN_HOSTS, config.PLATFORM_CANDIDATE_MIN_URLS) == (5, 30)
    few = platforms.candidates(_urls(), POPULAR, min_hosts=4, min_urls=1000)
    assert "small-test.org" in {candidate.domain for candidate in few}  # four hosts are enough now
    assert "onehost-test.com" not in {candidate.domain for candidate in few}  # 35 pages are not


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("ulm.ac.id", True), ("hust.edu.vn", True), ("harvard.edu", True), ("service.gov.uk", True), ("caixa.gov.br", True),
        ("example.com", False), ("education.com", False), ("acme.co.uk", False), ("gov-services.xyz", False), ("mybluehost.me", False),
    ],
)
def test_an_institution_is_told_by_the_ending_of_its_domain(domain, expected):
    assert platforms.is_institution(domain) is expected


def test_a_candidate_is_open_until_it_is_listed_or_reviewed(monkeypatch):
    monkeypatch.setattr(config, "PLATFORM_REVIEWED", {})
    open_now = [candidate.domain for candidate in platforms.unreviewed(_urls(), POPULAR)]
    assert open_now == ["freehost-test.com", "onehost-test.com"]  # the institution is set aside by rule
    monkeypatch.setattr(config, "PLATFORM_REVIEWED", {"onehost-test.com": "one customer's portal"})
    assert [candidate.domain for candidate in platforms.unreviewed(_urls(), POPULAR)] == ["freehost-test.com"]
    monkeypatch.setattr(config, "USER_CONTENT_TENANT_DOMAINS", config.USER_CONTENT_TENANT_DOMAINS | {"freehost-test.com"})
    hosting.user_content_platform.cache_clear()
    try:
        assert platforms.unreviewed(_urls(), POPULAR) == []
    finally:
        hosting.user_content_platform.cache_clear()


# --------------------------------------------------------------------------------------------------
# the list that the rule led to
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "platform"),
    [
        ("sitebuilder172504.dynadot.com", "dynadot.com"),  # a tenant of a domain found by the rule
        ("a.b.mybluehost.me", "mybluehost.me"),
        ("some-shop.squarespace.com", "squarespace.com"),
        ("login-office.dns05.com", "dns05.com"),  # a sign-in word inside a tenant's name is still a tenant's name
        ("view.genial.ly", "genial.ly"),
        ("bank-x.canadacentral.cloudapp.azure.com", "cloudapp.azure.com"),
        ("graph.org", "graph.org"),  # pages of many authors under the main host
        ("telegra.ph", "telegra.ph"),
        ("taplink.cc", "taplink.cc"),
    ],
)
def test_hosts_of_the_platforms_found_in_v13_are_user_content(host, platform):
    assert hosting.user_content_platform(host) == platform
    assert features.is_hosting_platform(host)


@pytest.mark.parametrize("host", ["dynadot.com", "www.dynadot.com", "squarespace.com", "www.squarespace.com", "azure.com",
                                  "portal.azure.com", "www.odoo.com", "genial.ly",
                                  "account.squarespace.com", "login.squarespace.com", "sso.teachable.com"])
def test_the_main_host_and_the_sign_in_hosts_of_a_domain_whose_tenants_live_on_subdomains_are_the_companys_own(host):
    # the rule of the popularity credit (D-059). The legitimate sign-in set holds such a page
    # (account.squarespace.com), and of 8,679 phishing hosts under the listed domains 2 carry such a label
    assert hosting.user_content_platform(host) is None


def test_no_tenant_domain_is_listed_twice_or_reviewed_as_well():
    assert not config.USER_CONTENT_TENANT_DOMAINS & config.USER_CONTENT_DOMAINS
    assert not set(config.PLATFORM_REVIEWED) & (config.USER_CONTENT_TENANT_DOMAINS | config.USER_CONTENT_DOMAINS)
    assert all(reason.strip() for reason in config.PLATFORM_REVIEWED.values())
    assert len(config.USER_CONTENT_TENANT_DOMAINS) >= 150


def test_an_institution_is_never_listed_as_a_platform():
    listed = config.USER_CONTENT_TENANT_DOMAINS | config.USER_CONTENT_DOMAINS
    assert not [domain for domain in listed if platforms.is_institution(domain)]


needs_the_older_phishing_file = pytest.mark.skipif(
    not (config.RAW_DIR / next(source for source in data.SOURCES if source.kind == "phishing_links").filename).is_file()
    or not config.REFERENCE_PATH.is_file(),
    reason="run `phishguard data` first",
)


@needs_the_older_phishing_file
def test_every_candidate_of_the_training_phishing_file_is_listed_or_reviewed():
    # The rule is run on training material only: the older phishing file. The newer file feeds the
    # hold-outs and is never read here (target 15 of the v1.3 brief measures the list against it).
    source = next(source for source in data.SOURCES if source.kind == "phishing_links")
    lines = holdout.read_lines(config.RAW_DIR / source.filename)
    left = platforms.unreviewed(lines, data.project_popular())
    assert left == [], [candidate.domain for candidate in left]
