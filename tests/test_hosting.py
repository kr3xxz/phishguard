"""User-content hosting: platforms where anyone can publish a page, and link shorteners.

A well-known registered domain must never make such a URL look safe, so one function decides whether
a host is user content and names the platform.
"""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config, hosting
from phishguard.features import host_registered_domain, parse_url, validate_url

# Every platform named in the v1.1 brief, with the name the user should be told.
NAMED_IN_THE_BRIEF = [
    ("random-verify-acc.github.io", "github.io"),
    ("sites.google.com", "sites.google.com"),
    ("docs.google.com", "docs.google.com"),
    ("drive.google.com", "drive.google.com"),
    ("login-7f3a2.firebaseapp.com", "firebaseapp.com"),
    ("login-7f3a2.web.app", "web.app"),
    ("fancy-otter.netlify.app", "netlify.app"),
    ("my-app.vercel.app", "vercel.app"),
    ("my-app.pages.dev", "pages.dev"),
    ("some-blog.blogspot.com", "blogspot.com"),
    ("someblog.wordpress.com", "wordpress.com"),
    ("some-site.weebly.com", "weebly.com"),
    ("user123.wixsite.com", "wixsite.com"),
    ("some-site.000webhostapp.com", "000webhostapp.com"),
    ("some-app.glitch.me", "glitch.me"),
    ("app.user.repl.co", "repl.co"),
    ("some-app.herokuapp.com", "herokuapp.com"),
    ("a1b2c3.ngrok.io", "ngrok.io"),
    ("a1b2-203-0-113-9.ngrok-free.app", "ngrok-free.app"),
    ("www.dropbox.com", "dropbox.com"),
    ("onedrive.live.com", "onedrive.live.com"),
    ("1drv.ms", "1drv.ms"),
    ("team.notion.site", "notion.site"),
    ("forms.office.com", "forms.office.com"),
    ("bit.ly", "bit.ly"),
    ("tinyurl.com", "tinyurl.com"),
]


@pytest.mark.parametrize("host, platform", NAMED_IN_THE_BRIEF)
def test_every_platform_named_in_the_brief_is_user_content(host, platform):
    assert hosting.user_content_platform(host) == platform


OFFICIAL_HOSTS = [
    "accounts.google.com", "www.google.com", "google.com", "myaccount.google.com", "github.com", "www.paypal.com",
    "login.live.com", "www.office.com", "login.microsoftonline.com", "www.wikipedia.org", "www.amazon.com",
    "signin.aws.amazon.com", "appleid.apple.com", "www.bbc.co.uk", "example.com",
    # private suffixes of the public suffix list that belong to a government, not to a hosting platform
    "www.tax.service.gov.uk", "www.account.publishing.service.gov.uk",
]


@pytest.mark.parametrize("host", OFFICIAL_HOSTS)
def test_official_hosts_of_the_same_companies_are_not_user_content(host):
    assert hosting.user_content_platform(host) is None


def test_a_subdomain_of_a_listed_host_is_user_content_too():
    assert hosting.user_content_platform("anything.sites.google.com") == "sites.google.com"
    assert hosting.user_content_platform("tenant-my.sharepoint.com") == "sharepoint.com"


def test_platforms_from_the_public_suffix_list_need_no_entry_of_their_own():
    assert hosting.user_content_platform("bucket.s3.amazonaws.com") is not None
    assert hosting.user_content_platform("some-worker.someone.workers.dev") == "workers.dev"
    assert "workers.dev" not in config.USER_CONTENT_DOMAINS


def test_ip_addresses_and_empty_hosts_are_not_platforms():
    assert hosting.user_content_platform("") is None
    assert hosting.user_content_platform("192.0.2.7") is None
    assert hosting.is_user_content("192.0.2.7") is False
    assert hosting.is_user_content("some-site.weebly.com") is True


def test_the_lists_are_clean():
    domains, hosts = config.USER_CONTENT_DOMAINS, config.USER_CONTENT_HOSTS
    assert all(entry == entry.lower().strip() and "/" not in entry for entry in domains | hosts)
    # a listed "domain" is a whole registered domain; a listed "host" is one host below an official domain
    assert [entry for entry in sorted(domains) if host_registered_domain(entry) != entry] == []
    assert [entry for entry in sorted(hosts) if host_registered_domain(entry) == entry] == []
    assert not {host_registered_domain(entry) for entry in hosts} & domains
    assert len(domains) >= 100 and len(hosts) >= 10


def test_every_listed_platform_has_a_documented_group():
    grouped = set().union(*config.USER_CONTENT_GROUPS.values())
    assert grouped == config.USER_CONTENT_DOMAINS | config.USER_CONTENT_HOSTS
    assert set(config.USER_CONTENT_GROUPS) >= {"named in the brief", "site builders and blog hosts", "link shorteners"}


def test_every_url_of_the_hosted_phishing_set_is_recognised_as_user_content():
    frame = pd.read_csv(config.TARGETED_SETS["hosted_phishing"], dtype=str, keep_default_na=False)
    missed = [url for url in frame["url"] if not hosting.is_user_content(parse_url(validate_url(url).url).host)]
    assert missed == []


def test_no_url_of_the_legitimate_sign_in_set_is_on_a_user_content_host():
    frame = pd.read_csv(config.TARGETED_SETS["legit_signin"], dtype=str, keep_default_na=False)
    flagged = [url for url in frame["url"] if hosting.is_user_content(parse_url(validate_url(url).url).host)]
    assert flagged == []
