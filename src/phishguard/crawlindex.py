"""Offline reading of the Common Crawl URL index (CDXJ files in "zipnum" layout).

The index of one crawl is about 300 gzip files of sorted lines ``<key> <timestamp> <json>``, cut into
blocks of 3,000 lines. ``cluster.idx`` (the block table) lists the first key of every block with the
file, byte offset and length of that block, so one block can be read with a single range request.

This module parses the two formats and decides which blocks are worth reading. It downloads nothing:
range requests are made by :func:`phishguard.data.fetch_range`. Index lines describe pages that
Common Crawl fetched; nothing here (or anywhere else in the project) visits those pages.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import random
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from phishguard import features

# --------------------------------------------------------------------------------------------------
# Sign-in-style URLs
# --------------------------------------------------------------------------------------------------

#: Words that make a path segment sign-in-style, by style. Checked most specific first.
STYLE_WORDS: dict[str, frozenset[str]] = {
    "password": frozenset(
        "password passwd pwd reset forgot forgotten recover recovery lostpassword forgotpassword "
        "resetpassword changepassword passwordreset".split()
    ),
    "verify": frozenset("verify verification confirm confirmation 2fa mfa otp twofactor verifyemail".split()),
    "signin": frozenset(
        "login logon signin signon sso auth oauth oauth2 authenticate authorize idp saml openid".split()
    ),
    "account": frozenset("account accounts myaccount".split()),
}
STYLE_ORDER: tuple[str, ...] = ("password", "verify", "signin", "account")

#: Two neighbouring words that together are a style word: ``sign_in``, ``log-in``, ``two-factor``.
_WORD_PAIRS: dict[tuple[str, str], str] = {
    ("sign", "in"): "signin",
    ("log", "in"): "signin",
    ("sign", "on"): "signin",
    ("log", "on"): "signin",
    ("two", "factor"): "verify",
}

#: Words allowed next to a style word in the same segment. Anything else (``account-executive``,
#: ``login-page-design-ideas``) is taken for an article or product name, not a sign-in page.
_COMPANIONS: frozenset[str] = frozenset(
    "my your user users customer customers member members client clients admin the to of for a new "
    "create edit change update manage management settings setting security secure overview home "
    "index main default page form portal center centre online web app mobile email mail phone sms "
    "code identity id access start step service services redirect callback return success help info "
    "details profile dashboard wp lost send request check token link view area zone panel v1 v2 v3 "
    "1 2 3 up in on sign log two factor e".split()
)

#: Subdomain labels that mark a sign-in host (``login.example.com``) or an account host. ``id`` is
#: left out on purpose: in the crawl it is mostly the Indonesian edition of a site.
HOST_LABELS: dict[str, str] = {
    **dict.fromkeys(("login", "signin", "logon", "sso", "auth", "idp", "passport", "identity"), "signin"),
    **dict.fromkeys(("accounts", "account", "myaccount", "my-account"), "account"),
}

_ALL_STYLE_WORDS: frozenset[str] = frozenset().union(*STYLE_WORDS.values())
_EXTENSION = re.compile(r"\.(?:php\d?|aspx?|x?html?|shtml|jspa?|do|action|cgi|pl|cfm)$")
_WORD = re.compile(r"[a-z0-9]+")
_MAX_SEGMENTS = 4
_MAX_WORDS = 3


def _segment_styles(segment: str) -> set[str]:
    """Styles named by one path segment, or nothing when the segment reads like a title."""
    words = _WORD.findall(_EXTENSION.sub("", segment.lower()))
    if not 1 <= len(words) <= _MAX_WORDS:
        return set()
    if any(word not in _ALL_STYLE_WORDS and word not in _COMPANIONS for word in words):
        return set()
    found = {style for style, vocabulary in STYLE_WORDS.items() if any(word in vocabulary for word in words)}
    found.update(_WORD_PAIRS[pair] for pair in zip(words, words[1:]) if pair in _WORD_PAIRS)
    return found


def style_of(host: str, path: str) -> str | None:
    """Sign-in style of a host and path: ``signin``, ``account``, ``password``, ``verify`` or None.

    The first four path segments are read; the most specific style wins (``/account/password/reset``
    is ``password``). Without a path match, a sign-in or account label in the subdomain decides.
    """
    found: set[str] = set()
    segments = [segment for segment in path.split("?", 1)[0].split("/") if segment][:_MAX_SEGMENTS]
    for segment in segments:
        found |= _segment_styles(segment)
    for style in STYLE_ORDER:
        if style in found:
            return style
    subdomain = features.split_host(host)[0]
    for label in subdomain.split("."):
        if label in HOST_LABELS:
            return HOST_LABELS[label]
    return None


def signin_style(url: str) -> str | None:
    """:func:`style_of` for a URL as written; None when the text is not an analysable URL."""
    check = features.validate_url(url)
    if not check.ok:
        return None
    parsed = features.parse_url(check.url)
    return style_of(parsed.host, parsed.path)


# --------------------------------------------------------------------------------------------------
# Index keys ("SURT": reversed host, then the path)
# --------------------------------------------------------------------------------------------------

_WWW = re.compile(r"^www\d*\.")


def host_key(host: str) -> str:
    """``www.example.co.uk`` -> ``uk,co,example`` (the index drops a leading ``www.``)."""
    return ",".join(reversed(_WWW.sub("", host.lower()).split(".")))


def key_host(key: str) -> str:
    """Host of an index key: ``com,example,login)/x`` -> ``login.example.com`` (a port is ignored)."""
    head = key.split(")", 1)[0].split(":", 1)[0]
    return ".".join(reversed(head.split(",")))


def lookup_key(url: str) -> str:
    """Approximate index key of a URL, good enough to find the block that would hold it."""
    parsed = features.parse_url(url)
    key = f"{host_key(parsed.host)}){(parsed.path or '/').lower()}"
    return f"{key}?{parsed.query.lower()}" if parsed.query else key


# --------------------------------------------------------------------------------------------------
# Block table (cluster.idx)
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class BlockTable:
    """The sorted first lines of every block, with where each block lives."""

    keys: list[str]  # "<key> <timestamp>", in file order (sorted)
    files: list[str]
    offsets: list[int]
    lengths: list[int]

    def __len__(self) -> int:
        return len(self.keys)

    def location(self, index: int) -> tuple[str, int, int]:
        """(file name, byte offset, byte length) of one block."""
        return self.files[index], self.offsets[index], self.lengths[index]

    def first_key(self, index: int) -> str:
        """Index key of the first line of one block, without its timestamp."""
        return self.keys[index].rsplit(" ", 1)[0]

    def blocks_for_prefix(self, prefix: str) -> range:
        """Every block that can hold a key starting with ``prefix``.

        The block before the first matching one is included: its first key sorts below the prefix,
        but its last lines may already match.
        """
        start = max(bisect.bisect_left(self.keys, prefix) - 1, 0)
        stop = bisect.bisect_left(self.keys, prefix + chr(0x10FFFF))
        return range(start, max(stop, start + 1))


def load_block_table(path: Path) -> BlockTable:
    """Read ``cluster.idx``: ``<key> <timestamp>\\t<file>\\t<offset>\\t<length>\\t<number>`` per line."""
    keys: list[str] = []
    files: list[str] = []
    offsets: list[int] = []
    lengths: list[int] = []
    with open(path, encoding="utf-8", errors="replace", newline="\n") as handle:
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            keys.append(parts[0])
            files.append(parts[1])
            offsets.append(int(parts[2]))
            lengths.append(int(parts[3]))
    return BlockTable(keys, files, offsets, lengths)


def pick_random_blocks(n_blocks: int, n: int, *, seed: int) -> list[int]:
    """``n`` different block numbers below ``n_blocks``, chosen with ``seed``, in ascending order."""
    return sorted(random.Random(seed).sample(range(n_blocks), n))


def guided_blocks(table: BlockTable, ranks: Mapping[str, int], *, per_domain: int, seed: int) -> list[int]:
    """Blocks whose first line is a sign-in-style URL on a ranked registered domain.

    Such a block is certain to hold at least one sign-in-style page of a well-known site, which makes
    it far more productive than a random block. At most ``per_domain`` blocks are kept per registered
    domain (a seeded choice), so a site with thousands of login URLs cannot dominate.
    """
    by_domain: dict[str, list[int]] = defaultdict(list)
    for index in range(len(table)):
        key = table.first_key(index)
        if ")" not in key:
            continue
        host = key_host(key)
        domain = features.host_registered_domain(host)
        if domain not in ranks:
            continue
        if style_of(host, key.split(")", 1)[1]) is not None:
            by_domain[domain].append(index)
    picked: list[int] = []
    for domain in sorted(by_domain):
        indices = by_domain[domain]
        if len(indices) > per_domain:
            indices = random.Random(f"{seed}:{domain}").sample(indices, per_domain)
        picked.extend(indices)
    return sorted(picked)


def is_idn_site(host: str) -> bool:
    """True when the registered domain of ``host`` is an internationalised name.

    That is the case when its own label or a label of its public suffix is written in punycode
    (``xn--``). A plain site with an internationalised subdomain does not count: the site is what
    a page is published under.
    """
    host = host.lower()
    if "xn--" not in host or features.is_ip_host(host):
        return False
    _, domain, suffix = features.split_host(host)
    # without a known public suffix the whole host comes back as the name, dots included
    return any(label.startswith("xn--") for label in (*domain.split("."), *suffix.split(".")))


def idn_blocks(table: BlockTable, *, per_suffix: int, seed: int) -> list[int]:
    """Blocks whose first line is a page of a site with an internationalised name (v1.2).

    The index is sorted by reversed host, so the internationalised names of one ending lie next to
    each other (``com,xn--...``), and a block that starts on one holds many. A random block almost
    never does: about two home pages in a thousand have such a name. At most ``per_suffix`` blocks
    are kept per public suffix (a seeded choice), so that one large ending cannot dominate.
    """
    by_suffix: dict[str, list[int]] = defaultdict(list)
    for index in range(len(table)):
        key = table.first_key(index)
        if "xn--" not in key or ")" not in key:
            continue
        host = key_host(key)
        if is_idn_site(host):
            by_suffix[features.split_host(host)[2]].append(index)
    picked: list[int] = []
    for suffix in sorted(by_suffix):
        indices = by_suffix[suffix]
        if len(indices) > per_suffix:
            indices = random.Random(f"{seed}:{suffix}").sample(indices, per_suffix)
        picked.extend(indices)
    return sorted(picked)


# --------------------------------------------------------------------------------------------------
# Index lines
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class IndexLine:
    """One capture: the URL as fetched by the crawler, the HTTP status and the capture time."""

    url: str
    status: int
    timestamp: str
    html: bool


def parse_index_lines(text: str) -> Iterator[IndexLine]:
    """Yield the captures of one decompressed block; lines that cannot be read are skipped."""
    for line in text.splitlines():
        parts = line.split(" ", 2)
        if len(parts) != 3:
            continue
        try:
            record = json.loads(parts[2])
            url = record["url"]
            status = int(record["status"])
        except (ValueError, KeyError, TypeError):
            continue
        if not isinstance(url, str):
            continue
        mime = str(record.get("mime-detected") or record.get("mime") or "")
        yield IndexLine(url=url, status=status, timestamp=parts[1], html="html" in mime)


# --------------------------------------------------------------------------------------------------
# What is kept from the blocks
# --------------------------------------------------------------------------------------------------

_REDIRECTS = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class SampledPage:
    """A successfully fetched HTML page of a random block."""

    url: str
    kind: str  # "root" (home page of its host) or "deep"
    timestamp: str
    domain_pages: int  # HTML pages of the same registered domain seen in the block


@dataclass(frozen=True)
class SigninPage:
    """A sign-in-style page of a ranked registered domain."""

    url: str
    style: str
    status: int
    timestamp: str
    rank: int


def _located(line: IndexLine) -> tuple[str, features.ParsedURL, str] | None:
    """(clean URL, its parts, registered domain) of a capture, or None for unusable hosts."""
    check = features.validate_url(line.url)
    if not check.ok:
        return None
    parsed = features.parse_url(check.url)
    if features.is_ip_host(parsed.host):
        return None
    domain = features.host_registered_domain(parsed.host)
    return (check.url, parsed, domain) if domain else None


def _spread(url: str) -> str:
    """Sort key that orders URLs pseudo-randomly but reproducibly (not alphabetically)."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def sample_block_pages(lines: Iterable[IndexLine], *, deep_per_domain: int) -> list[SampledPage]:
    """Home pages and up to ``deep_per_domain`` other pages per registered domain of one block.

    Only successful HTML captures count. Every row carries the number of such pages its registered
    domain has in the block, a rough sign of a real site with content. The result is sorted by URL.
    """
    by_domain: dict[str, dict[str, tuple[str, bool]]] = defaultdict(dict)
    for line in lines:
        if line.status != 200 or not line.html:
            continue
        located = _located(line)
        if located is None:
            continue
        url, parsed, domain = located
        is_root = parsed.path in ("", "/") and not parsed.query
        by_domain[domain].setdefault(url, (line.timestamp, is_root))
    rows: list[SampledPage] = []
    for pages in by_domain.values():
        deep = sorted((url for url, (_, is_root) in pages.items() if not is_root), key=_spread)[:deep_per_domain]
        keep = {url for url, (_, is_root) in pages.items() if is_root} | set(deep)
        rows.extend(
            SampledPage(url, "root" if pages[url][1] else "deep", pages[url][0], len(pages)) for url in keep
        )
    return sorted(rows, key=lambda row: row.url)


def collect_signin_pages(
    lines: Iterable[IndexLine],
    ranks: Mapping[str, int],
    *,
    plain_per_domain: int,
    query_per_domain: int,
    redirect_per_domain: int,
) -> list[SigninPage]:
    """Sign-in-style captures on ranked registered domains, a few per domain, sorted by URL.

    Per registered domain the shortest URLs are kept, separately for successful HTML pages without a
    query string, successful HTML pages with one, and redirects (a redirecting ``/account`` is still
    evidence that the address exists). ``lines`` may be a very long stream: only the best few rows
    per domain are held in memory.
    """
    caps = {"plain": plain_per_domain, "query": query_per_domain, "redirect": redirect_per_domain}
    kept: dict[tuple[str, str], dict[str, SigninPage]] = defaultdict(dict)

    def trim(group: dict[str, SigninPage], cap: int) -> None:
        for url in sorted(group, key=lambda value: (len(value), value))[cap:]:
            del group[url]

    for line in lines:
        if line.status == 200 and line.html:
            kind = None  # decided below, once the query is known
        elif line.status in _REDIRECTS:
            kind = "redirect"
        else:
            continue
        located = _located(line)
        if located is None:
            continue
        url, parsed, domain = located
        rank = ranks.get(domain)
        if rank is None:
            continue
        style = style_of(parsed.host, parsed.path)
        if style is None:
            continue
        kind = kind or ("query" if parsed.query else "plain")
        group = kept[(domain, kind)]
        if url not in group:
            group[url] = SigninPage(url, style, line.status, line.timestamp, rank)
            if len(group) > 4 * caps[kind] + 16:
                trim(group, caps[kind])
    rows: list[SigninPage] = []
    for (_, kind), group in kept.items():
        trim(group, caps[kind])
        rows.extend(group.values())
    return sorted(rows, key=lambda row: row.url)
