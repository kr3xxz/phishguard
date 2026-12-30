"""User-content hosting: is this host a place where anyone can publish a page?

A page on ``someone.github.io``, ``sites.google.com/view/...`` or behind a link shortener says
nothing about GitHub, Google or the shortener: its author is unknown. Four sources answer the
question, in this order:

1. single hosts of otherwise official domains (``config.USER_CONTENT_HOSTS``);
2. whole registered domains (``config.USER_CONTENT_DOMAINS``), which include the link shorteners;
3. registered domains whose tenants live on subdomains (``config.USER_CONTENT_TENANT_DOMAINS``,
   v1.3, found by the candidate rule of ``platforms.py``): every host under such a domain except its
   main host and its sign-in hosts;
4. names that are a platform under every public suffix (``config.USER_CONTENT_NAMES``, v1.2):
   ``blogspot.cz`` and ``blogspot.com.br`` are Blogger just as ``blogspot.com`` is;
5. the private section of the public suffix list bundled with tldextract (``workers.dev``,
   ``s3.amazonaws.com`` and several thousand more), so that a platform does not have to be listed
   here to be recognised. Not among them since v1.5: endings that are sold as domain names
   (``config.SOLD_ENDINGS``). ``firm.uk.com`` was bought like ``firm.co.uk`` and is no page on a platform.

Pure text processing: nothing is looked up online.
"""

from __future__ import annotations

from functools import lru_cache

from phishguard import config, crawlindex, features

#: Private suffixes below a government ending (``service.gov.uk``) are official services, not a place
#: where anyone can publish.
_GOVERNMENT_LABELS = frozenset({"gov", "gouv", "gob", "govt", "mil"})


@lru_cache(maxsize=131072)
def user_content_platform(host: str) -> str | None:
    """Name of the user-content platform that ``host`` belongs to, or None for any other host."""
    host = host.lower().strip(".")
    if not host or features.is_ip_host(host):
        return None
    for listed in config.USER_CONTENT_HOSTS:
        if host == listed or host.endswith("." + listed):
            return listed
    domain = features.host_registered_domain(host)
    if domain in config.USER_CONTENT_DOMAINS:
        return domain
    if domain in config.USER_CONTENT_TENANT_DOMAINS:
        # A tenant's host. The main host of such a domain and its sign-in hosts (login., account., ...)
        # are the company's own, as for the popularity credit (decision D-059): of 8,679 phishing
        # hosts under these domains in the older phishing file, 2 carry such a label.
        bare = features.strip_www(host)
        if bare != domain and bare.split(".")[0] not in crawlindex.HOST_LABELS:
            return domain
    _, name, suffix = features.split_host(host)
    if suffix and name in config.USER_CONTENT_NAMES:  # blogspot.cz, blogspot.com.br, ...
        return domain
    result = features._EXTRACT(host, include_psl_private_domains=True)
    if result.is_private and result.suffix and domain not in config.SOLD_ENDINGS:
        official = set(features.split_host(host)[2].split(".")) & _GOVERNMENT_LABELS
        return None if official else result.suffix
    return None


def is_user_content(host: str) -> bool:
    """True when the host is on a user-content platform or is a link shortener."""
    return user_content_platform(host) is not None


def tenant_labels(host: str) -> str:
    """The labels that a tenant chose: what stands in front of the platform a host belongs to.

    ``some-blog.blogspot.com`` -> ``some-blog``, ``a.b.pages.dev`` -> ``a.b``. Empty for a host that is
    not on a user-content platform, for the platform's own host and for a platform whose tenants are
    told apart by the path (``sites.google.com``, link shorteners).
    """
    host = host.lower().strip(".")
    platform = user_content_platform(host)
    if platform is None or host == platform or not host.endswith("." + platform):
        return ""
    return host[: -len(platform) - 1]


@lru_cache(maxsize=131072)
def canonical_host(host: str) -> str:
    """The host under the main domain of its platform, when the platform serves the same pages under
    several registered domains: ``some-blog.blogspot.cz`` -> ``some-blog.blogspot.com``.

    Any other host is returned unchanged. The model reads this name (``features``), so that one blog
    is one address to it; what the user typed is still what the reasons name.
    """
    subdomain, name, suffix = features.split_host(host)
    main = config.USER_CONTENT_NAMES.get(name) if suffix else None
    if main is None or f"{name}.{suffix}" == main:
        return host
    return f"{subdomain}.{main}" if subdomain else main
