"""Domain reputation: a ranked list of widely used registered domains, and the rule for using it.

The list (the top of a pinned Tranco list, kept in ``data/reference/``) is never an allowlist. It
only answers "is this registered domain widely used?". Whether that may count for a given URL is
decided by :func:`vouch`, and the answer is no whenever the page could belong to someone other than
the owner of the domain, or the address is built to look like something it is not:

* the lookup key is the registered domain from the public suffix list and nothing else, so
  ``paypal.com.evil.xyz`` is looked up as ``evil.xyz``;
* an IP address or a user part before ``@``: no credit;
* a host with punycode or non-ASCII letters is looked up by its wire spelling, like any other host
  (v1.2; v1.1 gave no such host any credit). A homograph is never compared with the ASCII name it
  imitates: it is a registered domain of its own, which is not on the list, and when it reads as a
  brand the brand features cancel any credit;
* a user-content platform or link shortener (``hosting.py``): the popularity of the platform is not
  counted;
* a brand name on a foreign domain, as found by the brand features: no credit;
* an address carried inside the URL (redirectors such as ``/url?q=https://...``) must itself be
  vouched for;
* the popularity counts only on the site's main host (``example.com``, ``www.example.com``) and on
  its sign-in hosts (``login.``, ``accounts.``, ...). Any other subdomain may be the site's own or a
  tenant of a platform that nobody has listed, and a URL cannot tell which: it earns no credit, and
  its sign-in words are not held against it either (decision D-059).

Nothing is looked up online. This module and ``features.py`` import each other; both only use the
other inside functions.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import urllib.parse
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from phishguard import config, crawlindex, features, hosting, idn
from phishguard.integrity import sha256_file

_EMBEDDED_URL = re.compile(r"(?i)https?://([^/?#&\s]+)")


class ReputationIntegrityError(RuntimeError):
    """The reference list does not have the SHA-256 that is expected for it."""


class PopularDomains:
    """Registered domains in rank order (rank 1 first)."""

    def __init__(self, domains: Sequence[str], sha256: str | None = None, name: str | None = None) -> None:
        self._ranks = {domain: position for position, domain in enumerate(domains, start=1)}
        self.sha256 = sha256
        self.name = name  # file name, for a list that was loaded from a file
        self._imitable: frozenset[str] | None = None

    def __len__(self) -> int:
        return len(self._ranks)

    @property
    def fingerprint(self) -> str:
        """SHA-256 that identifies the list: the file's hash, or a hash of the names for a list made in code."""
        if self.sha256 is None:
            self.sha256 = hashlib.sha256("\n".join(self._ranks).encode("utf-8")).hexdigest()
        return self.sha256

    def rank(self, domain: str) -> int | None:
        """Rank of a registered domain, or None when it is not on the list."""
        return self._ranks.get(domain)

    @property
    def imitable_names(self) -> frozenset[str]:
        """Names that a look-alike can imitate (v1.3): the name of every listed domain, without its
        ending, that has at least ``config.LOOKALIKE_MIN_LENGTH`` letters, consists of plain letters
        only and is not a brand of the brand list (the brand features have those). Built once."""
        if self._imitable is None:
            listed = set(config.BRANDS) | set().union(*config.BRANDS.values())
            names = set()
            for domain in self._ranks:
                name = features.split_host(domain)[1]
                if len(name) >= config.LOOKALIKE_MIN_LENGTH and name.isascii() and name.isalpha() and name not in listed:
                    names.add(name)
            self._imitable = frozenset(names)
        return self._imitable

    @classmethod
    def from_file(cls, path: Path, expected_sha256: str) -> PopularDomains:
        """Load a reference file (one domain per line, rank order) after checking its SHA-256."""
        actual = sha256_file(path)
        if not hmac.compare_digest(actual, expected_sha256):
            raise ReputationIntegrityError(
                f"{Path(path).name} has SHA-256 {actual}, expected {expected_sha256}. "
                "Rebuild it with `phishguard data`."
            )
        with open(path, encoding="utf-8", newline="\n") as handle:
            return cls([line.rstrip("\n") for line in handle if line.strip()], sha256=actual, name=Path(path).name)


def build_reference(tranco_zip: Path, path: Path, top: int = config.REFERENCE_TOP) -> str:
    """Write the first ``top`` domains of a Tranco archive to ``path`` and return the file's SHA-256."""
    with zipfile.ZipFile(tranco_zip) as archive:
        members = archive.namelist()
        if len(members) != 1:
            raise ValueError(f"{Path(tranco_zip).name}: expected one file in the archive, found {len(members)}")
        with archive.open(members[0]) as handle:
            domains = []
            for line in handle:
                if len(domains) >= top:
                    break
                domains.append(line.decode("utf-8").strip().split(",", 1)[1].lower())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{domain}\n" for domain in domains), encoding="utf-8", newline="\n")
    return sha256_file(path)


def load_reference(path: Path | None = None, expected_sha256: str | None = None) -> PopularDomains:
    """The project's reference list, verified against the SHA-256 pinned in ``config.py``."""
    return PopularDomains.from_file(path or config.REFERENCE_PATH, expected_sha256 or config.REFERENCE_SHA256)


def tier_of(rank: int | None) -> str | None:
    """``1k``, ``10k`` or ``100k`` for a rank inside that tier, None beyond it or without a rank."""
    if rank is None:
        return None
    return next((name for limit, name in config.POPULARITY_TIERS if rank <= limit), None)


@dataclass(frozen=True)
class Vouch:
    """What the reference list says about one URL, and whether that may be counted."""

    domain: str | None  # registered domain that was looked up
    rank: int | None  # its rank, also when the rank is not counted
    tier: str | None  # "1k", "10k", "100k" when nothing speaks against the address, otherwise None
    kind: str | None  # "main" (the site's own host or a sign-in host) or "sub" (any other subdomain)
    reason: str | None  # why the URL is not vouched for
    platform: str | None = None  # user-content platform, when that is the reason

    @property
    def credit(self) -> str | None:
        """The tier that counts in the URL's favour: only a main or sign-in host earns it."""
        return self.tier if self.kind == "main" else None


def _host_is_vouched(host: str, popular: PopularDomains) -> bool:
    """Would an address on ``host`` itself qualify? Used for addresses carried inside a URL."""
    host = idn.to_wire(host.lower().split("@")[-1].split(":")[0].strip("."))
    if not host or features.is_ip_host(host):
        return False
    if hosting.is_user_content(host):
        return False
    return tier_of(popular.rank(features.site_domain(features.strip_www(host)))) is not None


def vouch(parsed: features.ParsedURL, popular: PopularDomains | None, *, brand_mismatch: bool = False) -> Vouch:
    """Decide whether the popularity of the registered domain may count for this URL.

    ``brand_mismatch`` is what the brand features found in the host (a brand name or a typosquat of
    one on a domain that is not the brand's own).
    """
    host = parsed.host
    if not host:
        return Vouch(None, None, None, None, "not popular")
    if features.is_ip_host(host):
        return Vouch(None, None, None, None, "IP address")
    host = idn.to_wire(host)  # a name typed in its own alphabet is looked up by its wire spelling
    domain = features.site_domain(features.strip_www(host))  # firm.uk.com, not uk.com (v1.5)
    rank = popular.rank(domain) if popular is not None else None
    if parsed.userinfo:
        return Vouch(domain, rank, None, None, "user part before @")
    platform = hosting.user_content_platform(host)
    if platform is not None:
        return Vouch(domain, rank, None, None, "user content", platform)
    tier = tier_of(rank)
    if tier is None:
        return Vouch(domain, rank, None, None, "not popular")
    if brand_mismatch:
        return Vouch(domain, rank, None, None, "brand name on a foreign domain")
    carried = urllib.parse.unquote(f"{parsed.path}?{parsed.query}#{parsed.fragment}")
    for embedded in _EMBEDDED_URL.findall(carried):
        if not _host_is_vouched(embedded, popular):
            return Vouch(domain, rank, None, None, "leads to another site")
    bare = features.strip_www(host)
    kind = "main" if bare == domain or bare.split(".")[0] in crawlindex.HOST_LABELS else "sub"
    return Vouch(domain, rank, tier, kind, None)
