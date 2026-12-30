"""One-time assembly of ``tests/fixtures/legit_signin.csv`` (run once in Phase A of v1.1, then frozen).

The set holds real sign-in, account, password and verification URLs of well-known services, chosen
by rule and without looking at any model score:

* the services are the hand-written list ``bundled/wellknown_services.csv`` (domain, category);
* a URL qualifies when Common Crawl captured it (bundled index lines, crawl CC-MAIN-2026-47) or when
  it is the service's entry in Apple's curated list of change-password URLs;
* the whole path must read like a sign-in page (``/login``, ``/account/password``, ``/business/login``):
  articles, documentation, product pages called "accounts" and files such as ``robots.txt`` are left
  out, and so are hosts that look like a customer site of a platform;
* per service at most two URLs: first a plain sign-in page, then a page of another style or format
  (password, verification, account, a sign-in host such as ``login.<domain>``, or a URL with a query
  string for every fourth service that has one);
* the three URLs named in the v1.1 brief are always included.

No page is visited: the evidence is the index line or the list entry, and it is written next to
every row. After this script has run, the file's SHA-256 is pinned in ``config.TARGETED_SHA256`` and
a test fails if the file changes.

Usage:  .venv\\Scripts\\python.exe -I scripts\\build_signin_fixture.py
"""

from __future__ import annotations

import csv
import json
import re
import sys
import urllib.parse
from collections import Counter, defaultdict

from phishguard import config, crawlindex, data, holdout
from phishguard.features import host_registered_domain, normalise_url, parse_url, validate_url

BRIEF_URLS = ("https://github.com/login", "https://accounts.google.com/signin", "https://www.paypal.com/signin")
MAX_LENGTH = 200
PER_SERVICE = 2
SESSION_KEYS = re.compile(r"(?i)(?:^|[?&])(?:token|key|code|sid|session|sessionid|signature|sig|state|nonce|ticket)=")
HOST_STYLE_LABELS = set(crawlindex.HOST_LABELS)


#: Hosts of well-known services on which anyone can publish: a "login" page there proves nothing.
USER_CONTENT_HOSTS = (
    "sites.google.com", "docs.google.com", "drive.google.com", "script.google.com", "groups.google.com",
    "forms.office.com", "onedrive.live.com", "express.adobe.com", "indd.adobe.com", "community.adobe.com",
)
USER_CONTENT_DOMAINS = ("sharepoint.com", "dropbox.com", "medium.com", "tumblr.com")


#: Path segments of pages that only talk about signing in: articles, documentation, product pages.
STOP_SEGMENTS = frozenset(
    "tag tags blog blogs docs doc documentation api topic topics support help videos video sitemap question "
    "questions articles article news press jobs wiki forum forums community learn guide guides tutorial "
    "tutorials product products category categories faq faqs developers developer legal policy policies".split()
)
#: Sites where the first path segment is a user or project name (``bitbucket.org/<user>/<repo>``).
USER_PATH_DOMAINS = frozenset(
    "github.com gitlab.com bitbucket.org codepen.io replit.com huggingface.co kaggle.com sourceforge.net "
    "npmjs.com pypi.org vk.com facebook.com instagram.com twitter.com x.com pinterest.com reddit.com "
    "soundcloud.com vimeo.com flickr.com deviantart.com patreon.com substack.com".split()
)
LOCALE = re.compile(r"^[a-z]{2}(?:[-_][A-Za-z]{2,4})?$")
PLAIN_LABEL = re.compile(r"^[a-z]{2,12}$")


def _only_companions(segment: str) -> bool:
    words = crawlindex._WORD.findall(crawlindex._EXTENSION.sub("", segment.lower()))
    return bool(words) and all(word in crawlindex._COMPANIONS for word in words)


def clean_signin_path(url: str, style: str) -> bool:
    """True when the whole path reads like a sign-in, account, password or verification page.

    Allowed: an optional language segment, at most three further segments made of sign-in words, and
    (except for account pages and sites with user paths) one short plain word in front, as in
    ``/business/login``. A host that is itself a sign-in host may have an empty path.
    """
    parsed = parse_url(url)
    segments = [segment for segment in parsed.path.split("/") if segment]
    if any(segment.lower() in STOP_SEGMENTS for segment in segments):
        return False
    if segments and re.search(r"\.(?:txt|xml|pdf|js|css|json|ico|png|jpg)$|cacerts", segments[-1].lower()):
        return False
    core = [segment for segment in segments if not LOCALE.match(segment)]
    if len(core) > 3:
        return False
    styled = [segment for segment in core if crawlindex._segment_styles(segment)]
    free = [segment for segment in core if not crawlindex._segment_styles(segment) and not _only_companions(segment)]
    if not styled:
        return not free and len(core) <= 1  # sign-in host: nothing, or one neutral word, after it
    strict = style == "account" or host_registered_domain(parsed.host) in USER_PATH_DOMAINS
    if len(free) > (0 if strict else 1):
        return False
    return not free or (core[0] == free[0] and free[0].isalpha() and len(free[0]) <= 14)


def official_looking_host(url: str) -> bool:
    """Main host, a sign-in host, or one short plain subdomain (``dashboard.``, ``wallet.``, ``app.``)."""
    host = parse_url(url).host
    domain = host_registered_domain(host)
    if host in (domain, f"www.{domain}") or on_signin_host(url):
        return True
    subdomain = host[: -len(domain) - 1]
    return bool(PLAIN_LABEL.match(subdomain))


# --------------------------------------------------------------------------------------------------
# Hand review. Every selected row was read once (2026-12-02, before any model was run on the set).
# Rows are only ever dropped here, never replaced, so the final set is a subset of what was read.
# --------------------------------------------------------------------------------------------------
PERSONAL_KEYS = re.compile(
    r"(?i)(?:^|[?&])(?:token|key|code|sid|session|sessionid|authsessionid|signature|sig|state|nonce|ticket|"
    r"invitecode|cifsec|flowid|orgurl|msockid|gclid)="
)
NON_PAGE_HOST_LABELS = frozenset({"docs", "doc", "hilfe", "help", "support"})
EMBEDDED_URL = re.compile(r"(?i)https?://([^/?#&\s]+)")
REMOVED_BY_HAND: dict[str, str] = {
    "www.apple.com/kr/macosx/recovery": "product page about system recovery",
    "www.icloud.com/ca-es/recovery": "page about a data recovery service",
    "www.ibm.com/financing": "product page about asset recovery",
    "security.salesforce.com/de/mfa": "information page",
    "community.vultr.com/user/accounts": "member list of a forum",
    "uk.godaddy.com/email-account": "product page",
    ".squarespace.com/mfa": "customer site of a site builder",
    "www.shopify.com/au/customer-accounts": "product page",
    "mailchimp.com/de/resources": "article",
    "okta.com/oauth2": "product page",
    "auth0.com/platform/login-security": "product page",
    "1password.com/password-management": "product page",
    ".zendesk.com/": "customer help centre of a platform",
    "www.ssa.gov/recovery": "page about the Recovery Act",
    "www.va.gov/recovery": "page about the Recovery Act",
    "catalyst.harvard.edu/login-help": "help page",
    "apec.umn.edu/graduate/idp": "IDP is a study plan here, not an identity provider",
    "ucard.umn.edu/accounts": "information page about card accounts",
    "animation.usc.edu/mfa-page": "MFA is a degree here",
    "fixandgo.vodafone.co.uk/confirmation": "order confirmation, not a verification page",
    "security.target.com/two-factor-auth": "information page",
    "www.youtube.com/TheEmmys/login": "path below a channel name",
    "vendorportal.newegg.com%2Frobots.txt": "the return address is a robots.txt file",
}


def review(row: dict) -> str | None:
    """Reason for dropping a selected row, or None to keep it."""
    url = row["url"]
    parsed = parse_url(url)
    decoded = urllib.parse.unquote(url)
    for fragment, reason in REMOVED_BY_HAND.items():
        if fragment in url:
            return reason
    if PERSONAL_KEYS.search(url) or PERSONAL_KEYS.search(decoded):
        return "personal or session parameter in the query"
    if "&amp;" in url:
        return "broken address (HTML entity)"
    if parsed.host.split(".")[0] in NON_PAGE_HOST_LABELS:
        return "help or documentation host"
    if row["provenance"] == "apple" and parsed.path in ("", "/") and not parsed.query and not parsed.fragment:
        return "home page, not an account page"
    own = host_registered_domain(parsed.host)
    for host in EMBEDDED_URL.findall(urllib.parse.unquote(parsed.query)):
        if host_registered_domain(host.lower().split(":")[0]) != own:
            return "return address on another site"
    return None


def usable(url: str) -> bool:
    """Short enough to read, free of session-specific parameters, and not on a user-content host."""
    host = parse_url(url).host
    if host in USER_CONTENT_HOSTS or host_registered_domain(host) in USER_CONTENT_DOMAINS:
        return False
    return len(url) <= MAX_LENGTH and not SESSION_KEYS.search(url)


def on_signin_host(url: str) -> bool:
    return parse_url(url).host.split(".")[0] in HOST_STYLE_LABELS


def host_class(url: str) -> int:
    """0 for the service's main host, 1 for a sign-in or account host, 2 for any other subdomain."""
    host = parse_url(url).host
    domain = host_registered_domain(host)
    if host in (domain, f"www.{domain}"):
        return 0
    return 1 if on_signin_host(url) else 2


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    pages = holdout.load_bundled(config.BUNDLED_SIGNIN_PAGES)
    pages["status"] = pages["status"].astype(int)
    pages = pages[pages["url"].map(usable) & pages["url"].map(official_looking_host)]
    pages = pages[[clean_signin_path(url, style) for url, style in zip(pages["url"], pages["style"])]]
    by_domain: dict[str, list] = defaultdict(list)
    for row in pages.itertuples():
        by_domain[row.domain].append(row)

    apple_source = next(source for source in data.SOURCES if source.kind == "change_password_urls")
    apple = json.loads((config.RAW_DIR / apple_source.filename).read_text(encoding="utf-8"))
    apple_by_domain = {host_registered_domain(key.lower()): url for key, url in sorted(apple.items())}

    with open(config.BUNDLED_DIR / "wellknown_services.csv", encoding="utf-8", newline="") as handle:
        services = [(row["domain"].strip().lower(), row["category"].strip()) for row in csv.DictReader(handle)]

    rows: list[dict] = []
    seen: set[str] = set()

    def add(url: str, category: str, style: str, provenance: str, evidence: str) -> bool:
        check = validate_url(url)
        if not check.ok or normalise_url(check.url) in seen:
            return False
        seen.add(normalise_url(check.url))
        domain = host_registered_domain(parse_url(check.url).host)
        rows.append(
            {
                "url": check.url, "label": "legitimate", "category": category,
                "note": f"{style} page of {domain}", "style": style, "provenance": provenance, "evidence": evidence,
            }
        )
        return True

    def crawl_evidence(page) -> str:
        return f"{config.CRAWL_ID} index, HTTP {page.status}, captured {page.timestamp[:8]}"

    # the URLs named in the brief come first
    captured = {normalise_url(row.url): row for row in pages.itertuples()}
    categories = {host_registered_domain(host): category for host, category in services}
    for url in BRIEF_URLS:
        page = captured.get(normalise_url(url))
        domain = host_registered_domain(parse_url(url).host)
        if page is not None:
            add(url, categories[domain], "signin", "commoncrawl", crawl_evidence(page))
        else:
            add(url, categories[domain], "signin", "brief", "named in the v1.1 brief; not among the bundled index lines")

    for position, (host, category) in enumerate(services):
        domain = host_registered_domain(host)
        taken = sum(1 for row in rows if host_registered_domain(parse_url(row["url"]).host) == domain)
        candidates = sorted(
            by_domain.get(domain, []),
            key=lambda page: (page.status != 200, host_class(page.url), len(page.url), page.url),
        )
        plain = [page for page in candidates if not parse_url(page.url).query]
        with_query = [page for page in candidates if parse_url(page.url).query]

        def take(options) -> bool:
            for page in options:
                if add(page.url, category, page.style, "commoncrawl", crawl_evidence(page)):
                    return True
            return False

        if taken < PER_SERVICE:
            first = [page for page in plain if page.style == "signin" and not on_signin_host(page.url)]
            taken += take(first or plain or with_query)
        if taken < PER_SERVICE:
            chosen_styles = {row["style"] for row in rows if host_registered_domain(parse_url(row["url"]).host) == domain}
            if position % 4 == 0 and with_query:
                second = with_query
            else:
                second = (
                    [page for page in plain if page.style in ("password", "verify") and page.style not in chosen_styles]
                    + [page for page in plain if on_signin_host(page.url)]
                    + [page for page in plain if page.style not in chosen_styles]
                    + with_query
                )
            taken += take(second)
        if taken < PER_SERVICE and domain in apple_by_domain and usable(apple_by_domain[domain]):
            url = apple_by_domain[domain]
            style = crawlindex.signin_style(url) or "password"
            add(url, category, style, "apple",
                f"apple/password-manager-resources {config.APPLE_PMR_COMMIT[:8]}, quirks/change-password-URLs.json")

    selected = len(rows)
    reasons = Counter()
    kept = []
    for row in rows:
        reason = None if row["provenance"] == "brief" else review(row)
        if reason is None:
            kept.append(row)
        else:
            reasons[reason] += 1
    rows = kept
    print(f"selected by rule: {selected}; dropped in the hand review: {selected - len(rows)} {dict(reasons)}")

    path = config.TARGETED_SETS["legit_signin"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"{path.name}: {len(rows)} rows on {len({host_registered_domain(parse_url(r['url']).host) for r in rows})} registered domains")
    for column in ("category", "style", "provenance"):
        print(f"  by {column}: {dict(Counter(row[column] for row in rows).most_common())}")
    print(f"  with a query string: {sum(1 for row in rows if parse_url(row['url']).query)}; "
          f"on a sign-in host: {sum(1 for row in rows if on_signin_host(row['url']))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
