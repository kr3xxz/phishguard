"""Keeping the hosting list current (v1.3): which registered domains carry pages of many authors?

The hosting list (``hosting.py``, ``config.USER_CONTENT_*``) was written by hand in v1.1 and
extended by one rule in v1.2. Platforms that it does not know keep appearing: a list of phishing
URLs shows them as a widely used registered domain with many different hosts under it (one per
tenant), or with many pages under one host (one per author). This module finds such domains in a
list of phishing URLs:

* **candidate**: a registered domain of the reference list (the 100,000 most used domains) under
  which the list shows at least ``config.PLATFORM_CANDIDATE_MIN_HOSTS`` different hosts, or fewer
  hosts but at least ``config.PLATFORM_CANDIDATE_MIN_URLS`` URLs, and of whose hosts fewer than half
  are read as user content today. The rank matters: an unranked domain with thousands of hosts is
  a phisher's own domain, not a place where many people publish;
* **institution**: a candidate under an academic, school, government or military ending. Its many
  hosts are departments, and when they carry phishing they were broken into. It is set aside by
  rule and never listed;
* every other candidate has to be decided by a person: listed (``config.USER_CONTENT_TENANT_DOMAINS``
  or one of the user-content groups) or recorded in ``config.PLATFORM_REVIEWED`` with the reason
  why it is not a platform. :func:`unreviewed` returns the candidates that are neither; a test
  keeps that list empty for the training phishing file, and ``scripts/find_platforms.py`` prints it
  for any other file of URLs.

Only training material may be used to extend the list: the older phishing file. The newer one
feeds evaluation data. Pure text processing; nothing is looked up online.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from phishguard import config, features, hosting, idn

#: Labels of a public suffix that mark an institution's own name space (``ac.id``, ``edu.vn``, ``gov.br``).
INSTITUTION_LABELS: frozenset[str] = frozenset({"ac", "edu", "gov", "gob", "gouv", "govt", "go", "mil", "sch", "k12"})


@dataclass(frozen=True)
class Candidate:
    """A widely used registered domain that a phishing list shows with many hosts or many pages."""

    domain: str
    hosts: int  # different hosts of the domain in the list (``www.`` ignored)
    urls: int  # URLs of the list on the domain
    rank: int  # rank of the domain in the reference list
    kind: str  # "hosts": many tenants on subdomains; "pages": many pages under few hosts
    institution: bool  # under an academic, school, government or military ending: set aside by rule


def is_institution(domain: str) -> bool:
    """True when the registered domain lies under an academic, school, government or military ending."""
    suffix = features.split_host(domain)[2]
    return bool(set(suffix.split(".")) & INSTITUTION_LABELS)


def phishing_hosts(urls: Iterable[str]) -> dict[str, dict[str, int]]:
    """Registered domain -> {host: number of URLs} for every analysable URL of a list. IP addresses
    are left out, ``www.`` is ignored and a host typed in its own alphabet is counted by its wire
    spelling."""
    found: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for text in urls:
        check = features.validate_url(text)
        if not check.ok:
            continue
        host = idn.to_wire(features.strip_www(features.parse_url(check.url).host))
        if host and not features.is_ip_host(host):
            found[features.host_registered_domain(host)][host] += 1
    return found


def candidates(urls: Iterable[str], popular, *, min_hosts: int | None = None, min_urls: int | None = None) -> list[Candidate]:
    """The candidates of a list of phishing URLs, the one with the most hosts first.

    ``popular`` is the reference list of widely used domains (``reputation.PopularDomains``); a
    domain that it does not hold is never a candidate.
    """
    min_hosts = config.PLATFORM_CANDIDATE_MIN_HOSTS if min_hosts is None else min_hosts
    min_urls = config.PLATFORM_CANDIDATE_MIN_URLS if min_urls is None else min_urls
    result = []
    for domain, hosts in phishing_hosts(urls).items():
        rank = popular.rank(domain) if popular is not None else None
        n_urls = sum(hosts.values())
        if rank is None or (len(hosts) < min_hosts and n_urls < min_urls):
            continue
        if 2 * sum(1 for host in hosts if hosting.is_user_content(host)) >= len(hosts):
            continue  # the list recognises it already
        kind = "hosts" if len(hosts) >= min_hosts else "pages"
        result.append(Candidate(domain, len(hosts), n_urls, int(rank), kind, is_institution(domain)))
    return sorted(result, key=lambda candidate: (-candidate.hosts, -candidate.urls, candidate.domain))


def unreviewed(urls: Iterable[str], popular, **floors) -> list[Candidate]:
    """Candidates that nobody has decided yet: not an institution, not recognised by the hosting list, not
    recorded in ``config.PLATFORM_REVIEWED`` and no ending whose names are sold (``config.SOLD_ENDINGS``, v1.5)."""
    return [
        candidate for candidate in candidates(urls, popular, **floors)
        if not candidate.institution and candidate.domain not in config.PLATFORM_REVIEWED and candidate.domain not in config.SOLD_ENDINGS
    ]
