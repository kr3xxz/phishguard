"""Dataset download, verification, loading, cleaning, de-duplication and domain-grouped splits.

The only network access in the whole project is :func:`fetch_url`, which refuses every URL that is
not one of the dataset files listed in ``config.DATA_SOURCES``, and :func:`fetch_range`, which reads
index files of one pinned Common Crawl crawl and nothing else (used only by the one-time snapshot
builder). URLs *inside* the datasets are text to be analysed: they are never opened, resolved or
pinged.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import re
import shutil
import time
import urllib.request
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from phishguard import config, crawlindex, features, hosting, idn, reporting, reputation
from phishguard.audit import audit, feature_summary, url_structure_table  # noqa: F401  (re-exported)
from phishguard.integrity import sha256_file
from phishguard.features import (
    FEATURE_NAMES,
    ParsedURL,
    build_feature_frame,
    host_registered_domain,
    normalise_url,
    parse_url,
    registered_domain,
    validate_url,
)


class HashMismatchError(RuntimeError):
    """A downloaded file does not have the SHA-256 that is pinned for it."""


def frozen_sha256(processed_dir: Path, expected: str | None, pinned: str) -> str:
    """The SHA-256 that a table built into ``processed_dir`` has to have, or ``""`` for none.

    ``pinned`` is the hash of the project's own table (``config.py``). It applies to the project's
    data folder only: a test builds tiny tables in a folder of its own. A caller can ask for a hash
    of its choice (``expected``) or switch the check off (``expected=""``).
    """
    if expected is not None:
        return expected
    return pinned if Path(processed_dir).resolve() == Path(config.PROCESSED_DIR).resolve() else ""


def check_frozen(path: Path, expected: str, what: str) -> str:
    """SHA-256 of the table at ``path``; an error when it is not the frozen one (v1.3).

    Training data that a released model was fitted on must come out of every later build byte for
    byte. If it does not, something that its selection reads has changed (a list, a feature value),
    and a model trained on the new rows would not be the released one.
    """
    actual = sha256_file(path)
    if expected and actual != expected:
        raise HashMismatchError(
            f"{Path(path).name} has SHA-256 {actual}, but the frozen table is {expected}. These rows are {what}: training data "
            "that released models were fitted on. Something its selection reads has changed since it was frozen; find and undo "
            "that, or give the new release a table of its own."
        )
    return actual


@dataclass(frozen=True)
class Source:
    """One downloadable dataset file and its provenance."""

    key: str
    kind: str  # which loader reads it: "phiusiil", "mendeley" or "gdelt_events"
    title: str
    url: str
    filename: str
    sha256: str | None  # pinned hash; None means "record whatever arrives"
    licence: str
    licence_url: str
    page_url: str
    citation: str


@dataclass(frozen=True)
class DownloadRecord:
    """What is known about a raw file after :func:`download_source`."""

    key: str
    url: str
    filename: str
    size_bytes: int
    sha256: str
    downloaded_at: str  # ISO date
    skipped: bool  # True when a verified copy was already present


SOURCES: tuple[Source, ...] = tuple(Source(**entry) for entry in config.DATA_SOURCES)

Fetcher = Callable[[str, Path], None]


# --------------------------------------------------------------------------------------------------
# Download and verification
# --------------------------------------------------------------------------------------------------


def fetch_url(url: str, target: Path) -> None:
    """Download one configured dataset file to ``target``.

    Any URL that is not listed in ``config.DATA_SOURCES`` is refused, so this function cannot be used
    to visit a URL taken from a dataset or from user input.
    """
    allowed = {source.url for source in SOURCES}
    if url not in allowed or not url.startswith("https://"):
        raise ValueError(f"refusing to download a URL that is not a configured dataset source: {url!r}")
    request = urllib.request.Request(url, headers={"User-Agent": config.USER_AGENT})
    with urllib.request.urlopen(request, timeout=config.DOWNLOAD_TIMEOUT_S) as response, open(target, "wb") as out:
        shutil.copyfileobj(response, out, length=1 << 20)


_INDEX_FILE = re.compile(r"cdx-\d{5}\.gz|cluster\.idx")

RangeFetcher = Callable[[str, int, int], bytes]


def fetch_range(url: str, start: int, length: int) -> bytes:
    """Read ``length`` bytes at ``start`` of one index file of a pinned Common Crawl crawl.

    Only ``cdx-NNNNN.gz`` and ``cluster.idx`` directly under the index address of a crawl listed in
    ``config.CRAWL_BLOCK_TABLES`` are accepted: those files list URLs that the crawler fetched. Page
    content (WARC files), other crawls and any other address are refused, so this cannot be used to
    visit a URL either.
    """
    prefixes = [config.crawl_index_url(crawl) for crawl in config.CRAWL_BLOCK_TABLES]
    name = next((url[len(prefix) :] for prefix in prefixes if url.startswith(prefix)), "")
    if not url.startswith("https://") or not _INDEX_FILE.fullmatch(name):
        pinned = ", ".join(config.CRAWL_BLOCK_TABLES)
        raise ValueError(f"refusing to download a URL that is not an index file of a pinned crawl ({pinned}): {url!r}")
    headers = {"User-Agent": config.USER_AGENT, "Range": f"bytes={start}-{start + length - 1}"}
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=config.DOWNLOAD_TIMEOUT_S) as response:
        return response.read()


#: v1.7: the one file of Common Crawl's web graph that may be fetched, the domain list of May to July 2026
#: (``known_names.py``).
GRAPH_VERTICES_URL = "https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2026-may-jun-jul/domain/cc-main-2026-may-jun-jul-domain-vertices.txt.gz"
_CONTENT_RANGE = re.compile(r"bytes \d+-\d+/(\d+)")


def fetch_graph_range(url: str, start: int, length: int) -> tuple[bytes, int]:
    """``length`` bytes at ``start`` of the one web graph file, and the size of the whole file.

    Any other address is refused, so this cannot be used to visit a URL taken from data or input.
    """
    if url != GRAPH_VERTICES_URL:
        raise ValueError(f"refusing to download a URL that is not the pinned web graph file: {url!r}")
    headers = {"User-Agent": config.USER_AGENT, "Range": f"bytes={start}-{start + length - 1}"}
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=config.DOWNLOAD_TIMEOUT_S) as response:
        found = _CONTENT_RANGE.fullmatch(response.headers.get("Content-Range") or "")
        if not found:
            raise ValueError("the answer does not give the size of the graph file")
        return response.read(), int(found.group(1))


def _decode_block(blob: bytes, length: int) -> str:
    """Text of one index block; anything that is not exactly the requested gzip member is refused."""
    if len(blob) != length:
        raise ValueError(f"index block has {len(blob)} bytes, expected {length}")
    try:
        return gzip.decompress(blob).decode("utf-8", errors="replace")
    except (OSError, EOFError, zlib.error) as error:
        raise ValueError(f"index block is not valid gzip data: {error}") from error


def read_block(
    file: str,
    offset: int,
    length: int,
    *,
    cache_dir: Path | None = None,
    fetch: RangeFetcher = fetch_range,
    crawl_id: str = config.CRAWL_ID,
) -> str:
    """Decompressed text of one block of the index of a pinned crawl, downloaded once and cached on disk.

    Every crawl has a cache folder of its own: the same file name and offset mean other pages in
    another crawl.
    """
    index_url = config.crawl_index_url(crawl_id)  # refuses a crawl that is not pinned
    cache_dir = cache_dir if cache_dir is not None else config.crawl_dir(crawl_id) / "blocks"
    path = cache_dir / f"{file.removesuffix('.gz')}_{offset}_{length}.gz"
    if path.is_file():
        return _decode_block(path.read_bytes(), length)
    blob = fetch(index_url + file, offset, length)
    text = _decode_block(blob, length)
    cache_dir.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")
    partial.write_bytes(blob)
    partial.replace(path)
    return text


def _record(source: Source, path: Path, digest: str, skipped: bool) -> DownloadRecord:
    stat = path.stat()
    return DownloadRecord(
        key=source.key,
        url=source.url,
        filename=source.filename,
        size_bytes=stat.st_size,
        sha256=digest,
        downloaded_at=date.fromtimestamp(stat.st_mtime).isoformat(),
        skipped=skipped,
    )


def download_source(source: Source, raw_dir: Path = config.RAW_DIR, fetch: Fetcher = fetch_url) -> DownloadRecord:
    """Make sure the raw file of ``source`` is present and verified; download it only if needed.

    * An existing file whose hash matches the pin (or any existing file when nothing is pinned) is kept
      and the network is not used.
    * Otherwise the file is downloaded to ``<name>.part``, hashed, and moved into place only if the
      hash matches. A mismatch raises :class:`HashMismatchError` and leaves no unverified file behind.
    """
    raw_dir.mkdir(parents=True, exist_ok=True)
    target = raw_dir / source.filename
    if target.is_file():
        digest = sha256_file(target)
        if source.sha256 is None or digest == source.sha256:
            return _record(source, target, digest, skipped=True)

    partial = target.with_name(target.name + ".part")
    fetch(source.url, partial)
    digest = sha256_file(partial)
    if source.sha256 is not None and digest != source.sha256:
        partial.unlink()
        raise HashMismatchError(
            f"{source.filename}: downloaded file has SHA-256 {digest}, expected {source.sha256}. "
            "The upstream file changed or the download is corrupt. Inspect the new file before "
            "updating the pinned hash in src/phishguard/config.py."
        )
    partial.replace(target)
    return _record(source, target, digest, skipped=False)


def _v17_lines() -> list[str]:
    """The section of ``SOURCES.md`` on the Common Crawl material of v1.7."""
    from phishguard import known_names  # it imports this module

    return [
        "## Common Crawl, v1.7 (read on 2026-12-22)",
        "",
        f"- Crawl {config.KNOWN_V17_CRAWL_ID} (July 2026): its block table and the 30,614 index blocks that can hold a name under the 143 distrusted endings were read once "
        "by `scripts/build_known_names_v17.py july`; the blocks are not kept. Kept: every registered domain under these endings with at least one capture answered 200, "
        f"`bundled/{known_names.FETCHED_FILENAME}`, SHA-256 `{known_names.FETCHED_SHA256}`. No address is ever looked up: the list is part of the build. Terms as above.",
        f"- Web graph `{known_names.GRAPH_RELEASE}` (domain level, crawls {', '.join(known_names.GRAPH_CRAWLS)}): its list of domains, {known_names.GRAPH_URL}, SHA-256 "
        f"`{known_names.GRAPH_SHA256}`, was read once for a rule that was not taken (D-145); `bundled/{known_names.BUNDLED_FILENAME}` keeps its names under the endings, "
        f"SHA-256 `{known_names.BUNDLED_SHA256}`. Terms as above.",
        f"- Crawl {config.HOLDOUT_DECEMBER_CRAWL_ID}: 800 random index blocks drawn from all blocks, and 300 blocks with names under the endings that no version had read, "
        "for set G of v1.7 (evaluation data only). Read once by `scripts/build_crawl_snapshot_v17.py`; every block is listed in `bundled/commoncrawl_v17_blocks.csv`.",
        *(f"- `bundled/{name}`: SHA-256 `{digest}`" for name, digest in config.BUNDLED_FILES_V17.items()),
        "",
    ]


def _derived_lines(derived: dict[str, dict]) -> list[str]:
    """The section of ``SOURCES.md`` that counts the files built from the sources for v1.1 and v1.2."""
    lines = ["## Files derived from these sources for v1.1 to v1.8", ""]
    if "listed_names_v18" in derived:
        report = derived["listed_names_v18"]
        lines.append(
            f"- `data/processed/listed_names_v18.txt.gz`: {report['names']:,} registered domains under the 143 distrusted endings that the phishing lists above name "
            f"(not CERT Polska's), SHA-256 `{report['sha256']}`. A model that names this file in its metadata never spares such a name (v1.8, candidate 1)."
        )
    if "holdout_v17" in derived:
        report = derived["holdout_v17"]
        parts, under = report["parts"], report["under_the_143_endings"]
        lines.append(
            f"- `data/processed/holdout_v17.csv`: {report['rows']:,} rows, SHA-256 `{report['sha256']}`. Set G: {parts['phishing']:,} hosts of every registered domain that CERT "
            f"Polska's warning list first named from {report['phishing_listed_from']} on and that no table, set or other list has; {parts['pages']:,} root pages of random December "
            f"blocks; {parts['endings']:,} home pages of sites under the distrusted endings ({under['phishing']:,} of the phishing hosts are under them too). The ordinary pages are "
            "on no phishing list, taken as legitimate. Evaluation only, and the set that judges v1.7."
        )
    if "holdout_v16" in derived:
        report = derived["holdout_v16"]
        files, parts, lures = report["files"], report["n"], report["l"]
        lines += [
            f"- `data/processed/holdout_v16.csv`: {files['holdout_v16.csv']['rows']:,} rows, SHA-256 `{files['holdout_v16.csv']['sha256']}`. Hosts on registered domains that CERT "
            f"Polska's warning list first named from {report['phishing_first_listed_from']} on and that `holdout_v15.csv` did not take ({report['f']['phishing_domains_available']:,} were left), "
            "and pages of December index blocks that no earlier set has read, taken as legitimate. Evaluation only, and the set that judges v1.6.",
            f"- `data/processed/distrusted_endings_v16.csv`: {files['distrusted_endings_v16.csv']['rows']:,} rows, SHA-256 `{files['distrusted_endings_v16.csv']['sha256']}`. Sites under endings "
            f"that phishing uses a lot, seen by the October and the December crawl and on no phishing list: {parts['frozen']['sites']:,} to judge v1.6, {parts['development']['sites']:,} to develop it. "
            "Evaluation only.",
            f"- `data/processed/lure_names_v16.csv`: {files['lure_names_v16.csv']['rows']:,} rows, SHA-256 `{files['lure_names_v16.csv']['sha256']}`. {sum(part['hosts'] for part in lures.values()):,} "
            "invented lure names, each alone and with the paths of ordinary December pages behind it. Evaluation only; no such address was ever looked up.",
        ]
    if "holdout_v15" in derived:
        report = derived["holdout_v15"]
        files, half = report["files"], report["s"]
        lines += [
            f"- `data/processed/holdout_v15.csv`: {files['holdout_v15.csv']['rows']:,} rows, SHA-256 `{files['holdout_v15.csv']['sha256']}`. "
            f"{files['holdout_v15.csv']['phishing']:,} hosts on registered domains that CERT Polska's warning list first named from {report['phishing_first_listed_from']} "
            f"on (the list as it was read reaches back to {report['cert_polska_list_from']}), and pages of December index blocks that no earlier set has read, taken as "
            "legitimate. Evaluation only, and the set that judges v1.5: it shares neither its phishing list nor its crawl month with any training row.",
            f"- `data/processed/sold_endings_v15.csv`: {files['sold_endings_v15.csv']['rows']:,} rows, SHA-256 `{files['sold_endings_v15.csv']['sha256']}`. Names under endings "
            f"that are sold as domain names: {half['development_legitimate'] + half['frozen_legitimate']:,} sites of the December crawl and "
            f"{half['development_phishing'] + half['frozen_phishing']:,} names from the phishing lists above. Evaluation only.",
            f"- `data/processed/metamask_december_v15.csv`: {files['metamask_december_v15.csv']['rows']:,} rows, SHA-256 `{files['metamask_december_v15.csv']['sha256']}`. Domains "
            "that MetaMask's list added after 30 November 2026. Evaluation only, and a second opinion: it shares its list with the training additions of v1.5.",
        ]
    if "train_additions_v15" in derived:
        report = derived["train_additions_v15"]
        lines += [
            f"- `data/processed/train_additions_v15.csv`: {report['rows']:,} rows, SHA-256 `{report['sha256']}`. Phishing hosts of MetaMask's list, state of 30 November 2026 "
            f"(commit {report['commit'][:8]}), one for each registered domain, on domains that no table, no evaluation set and not the list of CERT Polska has.",
        ]
    if "holdout_v14_december" in derived:
        report = derived["holdout_v14_december"]
        targets = report["targets"]
        lines += [
            f"- `data/processed/holdout_v14_december.csv`: {report['rows']:,} rows, SHA-256 `{report['sha256']}`. "
            f"{targets['legitimate_bare'] + targets['legitimate_mixed']:,} pages from the December crawl snapshot, taken as legitimate, and "
            f"{targets['phishing_bare'] + targets['phishing_deep']:,} phishing links of the December state of the newer Phishing.Database file, all on "
            f"registered domains that the older file does not list; {report['phishing_rows_first_listed_after_october']:,} of them stand on domains that "
            "the October state did not list either. Evaluation only: later than everything the models learned from, and the set that judges v1.4.",
        ]
    if "holdout_v14" in derived:
        report = derived["holdout_v14"]
        targets = report["targets"]
        lines += [
            f"- `data/processed/holdout_v14.csv`: {report['rows']:,} rows, SHA-256 `{report['sha256']}`. "
            f"{targets['phishing_bare'] + targets['phishing_deep']:,} phishing links of both Phishing.Database files, "
            f"{targets['legitimate_bare'] + targets['legitimate_mixed']:,} pages from the November crawl snapshot of v1.3 and "
            f"{targets['legitimate_news']:,} news articles from the GDELT files above, on registered domains that no table before it has. Evaluation only, "
            "and a second opinion: it has the same crawl month and mostly the same phishing list as the training additions.",
        ]
    if "longtail_august" in derived:
        report = derived["longtail_august"]
        lines += [
            f"- `data/processed/longtail_august.csv`: {report['rows']:,} rows, SHA-256 `{report['sha256']}`. Pages from the August crawl snapshot of v1.3, taken as "
            "legitimate, on registered domains that no other table and neither phishing list has. Long-tail validation table of v1.4: its rows limit the two "
            "thresholds together with those of `holdout_v13.csv`, and it is never fitted on.",
        ]
    if "holdout_v13" in derived:
        report = derived["holdout_v13"]
        targets = report["targets"]
        days = " and ".join(f"{day[:4]}-{day[4:6]}-{day[6:]}" for day in config.GDELT_HOLDOUT_V13_DAYS)
        lines += [
            f"- `data/processed/holdout_v13.csv`: {report['rows']:,} rows, SHA-256 `{report['sha256']}`. "
            f"{targets['phishing_bare'] + targets['phishing_deep']:,} phishing links of the newer Phishing.Database "
            "file, all on registered domains that the older file does not list and that no other table uses; "
            f"{targets['legitimate_bare'] + targets['legitimate_mixed']:,} pages from the September crawl snapshot and "
            f"{targets['legitimate_news']:,} news articles from GDELT of {days}, taken as "
            "legitimate. Evaluation only in v1.3, whose fresh hold-out it was and which scored it once. It limits the two thresholds since v1.4 "
            "together with `longtail_august.csv`, and it is never fitted on.",
        ]
    if "holdout_v12" in derived:
        report = derived["holdout_v12"]
        targets = report["targets"]
        lines += [
            f"- `data/processed/holdout_v12.csv`: {report['rows']:,} rows, SHA-256 `{report['sha256']}`. "
            f"{targets['phishing_bare'] + targets['phishing_deep']:,} phishing links of the newer Phishing.Database "
            "file, all on registered domains that the older file does not list; "
            f"{targets['legitimate_bare'] + targets['legitimate_mixed']:,} pages from the October crawl snapshot and "
            f"{targets['legitimate_news']:,} news articles from GDELT of 14 July and 10 November 2026, taken as "
            "legitimate. The fresh hold-out of v1.2, which scored it once and read its errors; the second long-tail validation set of v1.3. It is "
            "training data since v1.4: no model may be judged on it any more.",
        ]
    if "holdout" in derived:
        report = derived["holdout"]
        targets = report["targets"]
        lines += [
            f"- `data/processed/holdout.csv`: {report['rows']:,} rows, SHA-256 `{report['sha256']}`. "
            f"{targets['phishing_bare'] + targets['phishing_deep']:,} phishing links from the Phishing.Database "
            f"snapshot; {targets['legitimate_bare'] + targets['legitimate_mixed']:,} pages from the Common Crawl "
            f"snapshot and {targets['legitimate_news']:,} news articles from the two GDELT days of 2026, taken as "
            "legitimate. The fresh hold-out of v1.1, which scored it once and read its errors; the long-tail validation set of v1.2 and v1.3. It is "
            "training data since v1.4: no model may be judged on it any more.",
        ]
    if "train_additions" in derived:
        report = derived["train_additions"]
        by_source = report["by_source"]
        lines += [
            f"- `data/processed/train_additions.csv`: {report['rows']:,} rows on {report['domains']:,} registered "
            f"domains, SHA-256 `{report['sha256']}`. Legitimate sign-in-style URLs added to the training split: "
            f"{by_source.get('signin_crawl', 0):,} pages that Common Crawl fetched with HTTP 200 (bundled snapshot) "
            f"and {by_source.get('signin_curated', 0):,} entries of Apple's change-password list, all on domains of "
            f"the Tranco top {config.ADDITIONS_MAX_RANK:,}.",
        ]
    if "train_additions_v12" in derived:
        report = derived["train_additions_v12"]
        sizes = report["sizes"]
        lines += [
            f"- `data/processed/train_additions_v12.csv`: {report['rows']:,} rows on {report['distinct_domains']:,} "
            f"registered domains, SHA-256 `{report['sha256']}`. Long-tail additions to the training split: "
            f"{sizes['legitimate_bare']:,} home pages and {sizes['legitimate_deep']:,} other pages of sites that "
            f"Common Crawl fetched with HTTP 200 in November 2026 (bundled snapshot of v1.2), "
            f"{report['subdomain_pages']['added']:,} home pages on other hosts of the same sites (at most "
            f"{report['subdomain_pages']['per_site']} per site), "
            f"{report['internationalised']['added']:,} home pages of sites with internationalised names from the "
            f"same crawl, taken as legitimate, and {sizes['phishing_bare'] + sizes['phishing_deep']:,} phishing links "
            "of the older Phishing.Database file. Training only; no registered domain of a split, a hold-out, a "
            "targeted set or the challenge set.",
        ]
    return lines + [""]


def write_sources_md(
    records: list[DownloadRecord], path: Path = config.SOURCES_MD, derived: dict[str, dict] | None = None
) -> None:
    """Write ``data/SOURCES.md``: URL, download date, size, SHA-256 and licence of every raw file.

    ``derived`` (reports of the hold-out and of the training additions) adds the counts of the
    files that v1.1 builds from these sources.
    """
    by_key = {record.key: record for record in records}
    lines = [
        "# Data sources",
        "",
        "Generated by `phishguard data`. Raw files live in `data/raw/` and are never edited.",
        "URLs inside the datasets are analysed as text only; they are never visited.",
        "",
    ]
    for source in SOURCES:
        record = by_key[source.key]
        lines += [
            f"## {source.title}",
            "",
            f"- Dataset page: {source.page_url}",
            f"- Download URL: {source.url}",
            f"- Raw file: `data/raw/{source.filename}`",
            f"- Downloaded: {record.downloaded_at}",
            f"- Size: {record.size_bytes:,} bytes",
            f"- SHA-256: `{record.sha256}`",
            f"- Pinned SHA-256 in `config.py`: {'yes, verified on every run' if source.sha256 else 'not pinned yet'}",
            f"- Licence: {source.licence} ({source.licence_url})",
            f"- Citation: {source.citation}",
            "",
        ]
    lines += [
        f"## Common Crawl URL index, crawl {config.CRAWL_ID} (bundled snapshot)",
        "",
        f"- Source: static index files under {config.CRAWL_INDEX_URL}",
        "- How: the block table `cluster.idx` and single blocks of the `cdx-*.gz` files were read with HTTP "
        "range requests. The rate-limited CDX API was not used. Index lines list pages that Common Crawl "
        "fetched; no page was fetched by this project.",
        f"- Read once on {config.CRAWL_SNAPSHOT_DATE} by `scripts/build_crawl_snapshot.py`; every block that was "
        f"read is listed in `bundled/commoncrawl_{config.CRAWL_ID}_blocks.csv`. A normal build uses the bundled "
        "files and does not contact Common Crawl.",
        f"- Terms: Common Crawl Terms of Use ({config.CRAWL_TERMS_URL})",
        f"- Block table SHA-256 (needed only to rebuild the snapshot): `{config.CRAWL_BLOCK_TABLE_SHA256}`",
        "- Bundled files, each checked against its SHA-256 before use:",
    ]
    for name, digest in config.BUNDLED_FILES.items():
        bundled = config.BUNDLED_DIR / name
        size = f"{bundled.stat().st_size:,} bytes" if bundled.is_file() else "missing"
        lines.append(f"  - `bundled/{name}`: {size}, SHA-256 `{digest}`")
    lines.append("")
    october = config.HOLDOUT_V12_CRAWL_ID
    lines += [
        f"## Common Crawl URL index, v1.2: crawls {october} and {config.CRAWL_ID} (bundled snapshot)",
        "",
        f"- Sources: static index files under {config.crawl_index_url(october)} (October 2026, read for "
        f"evaluation data only) and under {config.CRAWL_INDEX_URL} (November 2026, read for training data only: "
        "index blocks that v1.1 had not read).",
        "- How: as above. Block tables and single blocks were read with HTTP range requests; no page was fetched "
        "by this project.",
        f"- Read once on {config.CRAWL_SNAPSHOT_DATE_V12} by `scripts/build_crawl_snapshot_v12.py`; every block that "
        "was read is listed in `bundled/commoncrawl_v12_blocks.csv`. A normal build uses the bundled files and does "
        "not contact Common Crawl.",
        f"- Terms: Common Crawl Terms of Use ({config.CRAWL_TERMS_URL})",
        f"- Block table SHA-256 of {october} (needed only to rebuild the snapshot): `{config.CRAWL_BLOCK_TABLES[october]}`",
        "- Bundled files, each checked against its SHA-256 before use:",
    ]
    for name, digest in config.BUNDLED_FILES_V12.items():
        bundled = config.BUNDLED_DIR / name
        size = f"{bundled.stat().st_size:,} bytes" if bundled.is_file() else "missing"
        lines.append(f"  - `bundled/{name}`: {size}, SHA-256 `{digest}`")
    lines.append("")
    september, august = config.HOLDOUT_V13_CRAWL_ID, config.TRAINING_V13_CRAWL_ID
    lines += [
        f"## Common Crawl URL index, v1.3: crawls {september}, {config.CRAWL_ID} and {august} (bundled snapshot)",
        "",
        f"- Sources: static index files under {config.crawl_index_url(september)} (September 2026, read for "
        f"evaluation data only: the legitimate pool of the hold-out of v1.3), under {config.CRAWL_INDEX_URL} (November "
        f"2026, index blocks that neither v1.1 nor v1.2 had read) and under {config.crawl_index_url(august)} (August "
        "2026). The November and August blocks were read as pools for more training data. v1.3 measured them on "
        "validation data and added nothing: no row of any table comes from "
        f"`bundled/{config.BUNDLED_RANDOM_PAGES_V13}` or `bundled/{config.BUNDLED_RANDOM_PAGES_AUGUST}`. Both files "
        "are kept as the record of what was tried (`docs/PROGRESS.md`, v1.3, Phase B).",
        "- How: as above. Block tables and single blocks were read with HTTP range requests; no page was fetched "
        "by this project.",
        f"- Read once on {config.CRAWL_SNAPSHOT_DATE_V13} by `scripts/build_crawl_snapshot_v13.py`; every block that "
        "was read is listed in `bundled/commoncrawl_v13_blocks.csv`. A normal build uses the bundled files and does "
        "not contact Common Crawl.",
        f"- Terms: Common Crawl Terms of Use ({config.CRAWL_TERMS_URL})",
        f"- Block table SHA-256 of {september} (needed only to rebuild the snapshot): `{config.CRAWL_BLOCK_TABLES[september]}`",
        f"- Block table SHA-256 of {august} (likewise): `{config.CRAWL_BLOCK_TABLES[august]}`",
        "- Bundled files, each checked against its SHA-256 before use:",
    ]
    for name, digest in config.BUNDLED_FILES_V13.items():
        bundled = config.BUNDLED_DIR / name
        size = f"{bundled.stat().st_size:,} bytes" if bundled.is_file() else "missing"
        lines.append(f"  - `bundled/{name}`: {size}, SHA-256 `{digest}`")
    december = config.HOLDOUT_DECEMBER_CRAWL_ID
    lines += [
        "",
        f"## Common Crawl URL index, v1.4: crawl {december} (bundled snapshot)",
        "",
        f"- Source: static index files under {config.crawl_index_url(december)} (December 2026, read for evaluation data only: the legitimate pool of the "
        "December set)",
        f"- Read once on {config.CRAWL_SNAPSHOT_DATE_V14} by `scripts/build_crawl_snapshot_v14.py`; every block that was read is listed in "
        "`bundled/commoncrawl_v14_blocks.csv`. A normal build uses the bundled snapshot and never repeats the queries.",
        f"- Terms: Common Crawl Terms of Use ({config.CRAWL_TERMS_URL})",
        f"- Block table SHA-256 (needed only to rebuild the snapshot): `{config.CRAWL_BLOCK_TABLES[december]}`",
        *(f"- `bundled/{name}`: SHA-256 `{digest}`" for name, digest in config.BUNDLED_FILES_V14.items()),
        "",
        f"## Common Crawl URL index and CERT Polska, v1.5 (bundled snapshots of {config.CRAWL_SNAPSHOT_DATE_V15})",
        "",
        f"- Crawl {december} again, evaluation data only: 800 random index blocks that v1.4 did not read, and blocks with names under endings that are sold as domain "
        "names. Read once by `scripts/build_crawl_snapshot_v15.py`; every block is listed in `bundled/commoncrawl_v15_blocks.csv`. Terms as above.",
        "- Warning list of CERT Polska, https://hole.cert.pl/domains/v2/domains.json (https://cert.pl/en/warning-list/): hosts and day of listing, written once by "
        "`scripts/build_certpl_snapshot.py`. CERT Polska publishes the list for anyone to use as a block list and names no licence for the data; the list has no address "
        "for a past state, so it is kept here. Evaluation data only. Not to be published again with this project.",
        *(f"- `bundled/{name}`: SHA-256 `{digest}`" for name, digest in config.BUNDLED_FILES_V15.items()),
        "",
        f"## Common Crawl URL index, v1.6 (bundled snapshots of {config.CRAWL_SNAPSHOT_DATE_V16})",
        "",
        f"- Crawl {december}, 800 random index blocks that no version had read (evaluation data only), and 540 blocks with names under endings that phishing uses a lot; crawl "
        f"{config.HOLDOUT_V12_CRAWL_ID}, the blocks that hold the same names. A site under such an ending is kept only when both crawls have it. Read once by "
        "`scripts/build_crawl_snapshot_v16.py`; every block is listed in `bundled/commoncrawl_v16_blocks.csv`. Terms as above.",
        *(f"- `bundled/{name}`: SHA-256 `{digest}`" for name, digest in config.BUNDLED_FILES_V16.items()),
        "",
        *_v17_lines(),
    ]
    if derived:
        lines += _derived_lines(derived)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


# --------------------------------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------------------------------


def normalise_labels(raw: pd.Series, *, legitimate_value: int | str, phishing_value: int | str) -> pd.Series:
    """Map a dataset's own label values to ours: 1 = phishing, 0 = legitimate."""
    values = raw.astype(str).str.strip()
    legitimate, phishing = str(legitimate_value), str(phishing_value)
    unknown = ~values.isin([legitimate, phishing])
    if unknown.any():
        examples = sorted(set(values[unknown].head(5)))
        raise ValueError(f"unexpected label value(s) {examples}; expected {legitimate!r} or {phishing!r}")
    return (values == phishing).astype("int8")


def _read_table(handle, columns: list[str]) -> pd.DataFrame:
    """Read the named columns as plain text: nothing is converted to NaN, bad bytes are replaced."""
    return pd.read_csv(
        handle,
        usecols=columns,
        dtype=str,
        keep_default_na=False,
        na_filter=False,
        encoding="utf-8-sig",
        encoding_errors="replace",
    )


def load_phiusiil(zip_path: Path) -> pd.DataFrame:
    """Read the ``URL`` and ``label`` columns of PhiUSIIL straight from the zip (nothing is extracted).

    Every other column of that dataset is derived from the page content and would leak information
    that a detector working on the URL text alone never has.
    """
    with zipfile.ZipFile(zip_path) as archive, archive.open(config.PHIUSIIL_CSV_MEMBER) as handle:
        raw = _read_table(handle, ["URL", "label"])
    labels = normalise_labels(
        raw["label"],
        legitimate_value=config.PHIUSIIL_LEGITIMATE_VALUE,
        phishing_value=config.PHIUSIIL_PHISHING_VALUE,
    )
    return pd.DataFrame({"url": raw["URL"], "label": labels, "source": "phiusiil"})


def load_mendeley(csv_path: Path) -> pd.DataFrame:
    """Read the ``url`` and ``status`` columns of the Mendeley table (its 87 feature columns are ignored)."""
    with open(csv_path, "rb") as handle:
        raw = _read_table(handle, ["url", "status"])
    labels = normalise_labels(
        raw["status"],
        legitimate_value=config.MENDELEY_LEGITIMATE_VALUE,
        phishing_value=config.MENDELEY_PHISHING_VALUE,
    )
    return pd.DataFrame({"url": raw["url"], "label": labels, "source": "mendeley"})


def load_gdelt_urls(zip_path: Path) -> list[str]:
    """Return the SOURCEURL column (news article URLs) of one GDELT 1.0 daily event file."""
    with zipfile.ZipFile(zip_path) as archive:
        members = archive.namelist()
        if len(members) != 1:
            raise ValueError(f"{zip_path.name}: expected one file in the archive, found {len(members)}")
        with archive.open(members[0]) as handle:
            n_columns = handle.readline().count(b"\t") + 1
        if n_columns != config.GDELT_N_COLUMNS:
            raise ValueError(
                f"{zip_path.name}: expected {config.GDELT_N_COLUMNS} columns (GDELT 1.0 event format), found {n_columns}"
            )
        with archive.open(members[0]) as handle:
            table = pd.read_csv(
                handle,
                sep="\t",
                header=None,
                usecols=[config.GDELT_SOURCEURL_COLUMN],
                dtype=str,
                keep_default_na=False,
                na_filter=False,
                quoting=csv.QUOTE_NONE,
                encoding="utf-8",
                encoding_errors="replace",
            )
    return table.iloc[:, 0].tolist()


def load_tranco(zip_path: Path) -> dict[str, int]:
    """Read a Tranco list (``rank,domain`` per line, one CSV in a zip) as ``{domain: rank}``."""
    with zipfile.ZipFile(zip_path) as archive:
        members = archive.namelist()
        if len(members) != 1:
            raise ValueError(f"{zip_path.name}: expected one file in the archive, found {len(members)}")
        with archive.open(members[0]) as handle:
            table = pd.read_csv(
                handle, header=None, names=["rank", "domain"], dtype={"rank": "int64", "domain": str},
                keep_default_na=False, na_filter=False, encoding="utf-8",
            )
    return dict(zip(table["domain"].str.lower().tolist(), table["rank"].tolist()))


# --------------------------------------------------------------------------------------------------
# Cleaning
# --------------------------------------------------------------------------------------------------


def clean(frame: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Validate, strip and de-duplicate ``frame`` (columns ``url``, ``label``, ``source``).

    Duplicates and label conflicts are judged on the normalised URL (:func:`normalise_url`), because
    that is the text the model sees: ``http://x.com/`` and ``https://www.x.com`` are one example.

    Returns the cleaned frame and the counts of everything that was dropped: empty rows, invalid rows
    (by reason), URLs seen with both labels (all their rows are dropped), exact duplicates and
    duplicates after normalisation (the first occurrence is kept).
    """
    stats: dict = {"rows_in": int(len(frame))}
    checks = [validate_url(value) for value in frame["url"].tolist()]
    reasons = Counter(check.code for check in checks if not check.ok)
    stats["dropped_empty"] = int(reasons.pop("empty", 0))
    stats["dropped_invalid"] = int(sum(reasons.values()))
    stats["invalid_reasons"] = dict(reasons)

    keep = np.fromiter((check.ok for check in checks), dtype=bool, count=len(checks))
    urls = [check.url for check in checks if check.ok]
    kept = pd.DataFrame(
        {
            "url": urls,
            "label": frame["label"].to_numpy()[keep].astype("int8"),
            "source": frame["source"].to_numpy()[keep],
            "key": [normalise_url(url) for url in urls],
        }
    )

    labels_per_key = kept.groupby("key", sort=False)["label"].nunique()
    conflicting = set(labels_per_key[labels_per_key > 1].index)
    in_conflict = kept["key"].isin(conflicting)
    stats["conflicting_urls"] = len(conflicting)
    stats["dropped_conflicting_rows"] = int(in_conflict.sum())
    kept = kept[~in_conflict]

    exact = kept.duplicated(subset="url", keep="first")
    stats["dropped_exact_duplicates"] = int(exact.sum())
    kept = kept[~exact]
    near = kept.duplicated(subset="key", keep="first")
    stats["dropped_normalised_duplicates"] = int(near.sum())
    kept = kept[~near].reset_index(drop=True)
    stats["rows_out"] = int(len(kept))
    return kept[["url", "label", "source"]], stats


def _is_deep(parsed: ParsedURL) -> bool:
    """True when something follows the host in the canonical form (a path beyond ``/`` or a query)."""
    return parsed.path not in ("", "/") or bool(parsed.query)


def build_deep_url_supplement(
    candidates: Iterable[str],
    *,
    n_target: int,
    per_domain_cap: int,
    n_query_target: int | None = None,
    seed: int = config.SEED,
) -> pd.DataFrame:
    """Sample legitimate *deep* URLs (something after the host) from a pool of candidate URLs.

    The pool is de-duplicated on the normalised URL, shuffled with ``seed`` (after sorting, so the
    result does not depend on the input order), capped at ``per_domain_cap`` URLs per registered
    domain to keep the sample diverse, and cut to ``n_target`` rows.

    With ``n_query_target`` the sample is stratified: URLs with a query string are taken first, up to
    that many (or as many as the pool has), and the rest of the sample is URLs without a query.
    """
    rows: list[tuple[str, str, bool]] = []
    seen: set[str] = set()
    for candidate in sorted(set(candidates)):
        check = validate_url(candidate)
        if not check.ok:
            continue
        parsed = parse_url(check.url)
        if not _is_deep(parsed):
            continue
        key = normalise_url(check.url)
        if key in seen:
            continue
        seen.add(key)
        rows.append((check.url, host_registered_domain(parsed.host), bool(parsed.query)))

    pool = pd.DataFrame(rows, columns=["url", "domain", "query"])
    pool = pool.iloc[np.random.default_rng(seed).permutation(len(pool))]
    if n_query_target is None:
        chosen = pool[pool.groupby("domain", sort=False).cumcount() < per_domain_cap].head(n_target)
    else:
        with_query = pool[pool["query"]]
        with_query = with_query[with_query.groupby("domain", sort=False).cumcount() < per_domain_cap]
        with_query = with_query.head(min(n_query_target, n_target))
        rest = pool[~pool["query"]]
        allowance = per_domain_cap - rest["domain"].map(with_query["domain"].value_counts()).fillna(0)
        rest = rest[rest.groupby("domain", sort=False).cumcount() < allowance].head(n_target - len(with_query))
        chosen = pd.concat([with_query, rest])
    return pd.DataFrame({"url": chosen["url"].to_numpy(), "label": np.int8(0), "source": "gdelt"})


# --------------------------------------------------------------------------------------------------
# Domain-grouped split
# --------------------------------------------------------------------------------------------------


def _split_deviation(assignment: np.ndarray, strata: np.ndarray, fractions: dict[str, float]) -> float:
    """How far a candidate split is from the target sizes and from the overall strata mix."""
    overall = np.bincount(strata) / len(strata)
    deviation = 0.0
    for index, name in enumerate(config.SPLIT_NAMES):
        part = assignment == index
        deviation += abs(float(part.mean()) - fractions[name])
        if part.any():
            mix = np.bincount(strata[part], minlength=len(overall)) / part.sum()
            deviation += float(np.abs(mix - overall).sum())
        else:
            deviation += 10.0
    return float(deviation)


def split_strata(frame: pd.DataFrame) -> np.ndarray:
    """Integer code per row for class x source x (deep URL or bare homepage)."""
    deep = np.array(["deep" if _is_deep(parse_url(url)) else "bare" for url in frame["url"].tolist()], dtype=object)
    keys = frame["label"].astype(str).to_numpy() + "|" + frame["source"].astype(str).to_numpy() + "|" + deep
    return pd.factorize(keys, sort=True)[0]


def split_by_domain(
    frame: pd.DataFrame,
    *,
    seed: int = config.SEED,
    fractions: dict[str, float] | None = None,
    n_candidates: int = config.SPLIT_CANDIDATES,
) -> pd.Series:
    """Assign every row to train / validation / test so that no registered domain spans two parts.

    ``GroupShuffleSplit`` cannot stratify, so ``n_candidates`` seeded candidate splits are drawn and
    the one closest to the target sizes and to the overall mix of class, source and URL structure
    (:func:`split_strata`) is kept. The result is a deterministic function of the data and the seed.
    """
    fractions = fractions or config.SPLIT_FRACTIONS
    if "domain" in frame.columns:
        groups = frame["domain"].to_numpy()
    else:
        groups = frame["url"].map(registered_domain).to_numpy()
    labels = frame["label"].to_numpy()
    strata = split_strata(frame)
    positions = np.arange(len(frame))

    holdout_share = fractions["validation"] + fractions["test"]
    outer = GroupShuffleSplit(n_splits=n_candidates, test_size=holdout_share, random_state=seed)
    best_assignment: np.ndarray | None = None
    best_deviation = float("inf")
    for candidate, (_, holdout) in enumerate(outer.split(positions, labels, groups)):
        inner = GroupShuffleSplit(
            n_splits=1, test_size=fractions["test"] / holdout_share, random_state=seed + 1000 + candidate
        )
        _, test_relative = next(inner.split(holdout, labels[holdout], groups[holdout]))
        assignment = np.zeros(len(frame), dtype=np.int8)
        assignment[holdout] = 1
        assignment[holdout[test_relative]] = 2
        deviation = _split_deviation(assignment, strata, fractions)
        if deviation < best_deviation:
            best_assignment, best_deviation = assignment, deviation

    if best_assignment is None:
        raise ValueError("cannot split an empty frame")
    names = np.array(config.SPLIT_NAMES, dtype=object)
    return pd.Series(names[best_assignment], index=frame.index, name="split")


def save_splits(frame: pd.DataFrame, processed_dir: Path = config.PROCESSED_DIR) -> None:
    """Write one CSV per split (columns ``url``, ``label``, ``source``, ``domain``)."""
    processed_dir.mkdir(parents=True, exist_ok=True)
    for name in config.SPLIT_NAMES:
        part = frame.loc[frame["split"] == name, ["url", "label", "source", "domain"]]
        part.to_csv(processed_dir / f"{name}.csv", index=False, encoding="utf-8", lineterminator="\n")


def load_split(name: str, processed_dir: Path = config.PROCESSED_DIR) -> pd.DataFrame:
    """Load one saved split. ``name`` is ``train``, ``validation`` or ``test``."""
    if name not in config.SPLIT_NAMES:
        raise ValueError(f"unknown split {name!r}; expected one of {config.SPLIT_NAMES}")
    frame = pd.read_csv(
        processed_dir / f"{name}.csv",
        dtype={"url": str, "source": str, "domain": str},
        keep_default_na=False,
        na_filter=False,
        encoding="utf-8",
    )
    frame["label"] = frame["label"].astype("int8")
    return frame


# --------------------------------------------------------------------------------------------------
# Feature tables (cached next to the split files)
# --------------------------------------------------------------------------------------------------


#: Tables that can be loaded with their features: the three splits, the two files of v1.1, the
#: hold-out and the long-tail training additions of v1.2, the fresh hold-out of v1.3, and the two
#: evaluation sets of v1.4 and its August table. The last three are never part of training.
FEATURE_TABLES: tuple[str, ...] = (
    *config.SPLIT_NAMES,
    "train_additions",
    "holdout",
    "holdout_v12",
    "train_additions_v12",
    "holdout_v13",
    "holdout_v14",
    "holdout_v14_december",
    "longtail_august",
    # v1.5: training additions, and three evaluation sets that no model is ever fitted on
    "train_additions_v15",
    "holdout_v15",
    "sold_endings_v15",
    "metamask_december_v15",
    # v1.6: additions that were tried and dropped (scripts/compare_additions_v16.py builds them), and three evaluation
    # sets that no model is ever fitted on
    "train_additions_v16",
    "holdout_v16",
    "distrusted_endings_v16",
    "lure_names_v16",
    # v1.7: set G, evaluation only
    "holdout_v17",
)
#: Default of ``popular``: the project's own reference list for the project's own data folder.
PROJECT_LIST = "project"
#: The modules that decide a feature value. A cached feature table is only served while none of
#: them has changed (idn.py since v1.2: how a name in another alphabet is read).
FEATURE_CODE = (features, config, hosting, reputation, crawlindex, idn)


@lru_cache(maxsize=1)
def project_popular() -> reputation.PopularDomains | None:
    """The verified reference list of this project, or None before ``phishguard data`` has built it."""
    return reputation.load_reference() if config.REFERENCE_PATH.is_file() else None


def _resolve_popular(popular, processed_dir: Path) -> reputation.PopularDomains | None:
    if isinstance(popular, str):
        return project_popular() if Path(processed_dir) == config.PROCESSED_DIR else None
    return popular


def load_table(name: str, processed_dir: Path = config.PROCESSED_DIR) -> pd.DataFrame:
    """Load a saved table of URLs (``url``, ``label``, ``source``, ``domain``): a split or a v1.1 file."""
    if name not in FEATURE_TABLES:
        raise ValueError(f"unknown table {name!r}; expected one of {FEATURE_TABLES}")
    frame = pd.read_csv(
        processed_dir / f"{name}.csv",
        dtype={"url": str, "source": str, "domain": str},
        keep_default_na=False,
        na_filter=False,
        encoding="utf-8",
    )
    frame["label"] = frame["label"].astype("int8")
    return frame


def _feature_cache_paths(
    name: str, processed_dir: Path, popular: reputation.PopularDomains | None = None
) -> tuple[Path, Path]:
    """Cache files of one table. The key changes with the table, the feature code and the reference list."""
    digest = hashlib.sha256()
    code = [Path(module.__file__) for module in FEATURE_CODE]
    for path in (processed_dir / f"{name}.csv", *code):
        digest.update(path.read_bytes())
    digest.update((popular.fingerprint if popular is not None else "no list").encode("ascii"))
    stem = f"features_{name}_{digest.hexdigest()[:16]}"
    return processed_dir / f"{stem}.npy", processed_dir / f"{stem}.csv"


def load_feature_frame(
    name: str,
    processed_dir: Path = config.PROCESSED_DIR,
    *,
    force: bool = False,
    popular: reputation.PopularDomains | str | None = PROJECT_LIST,
) -> pd.DataFrame:
    """One table joined with its features: ``url, label, source, domain, url_norm, tld, <features>``.

    Features come from :func:`build_feature_frame` and are cached as a numeric matrix plus a small
    CSV of the two text columns. The cache is skipped when the table, the feature code, ``config.py``
    or the reference list changed (its name is a hash of them all) or when ``force`` is set.
    ``popular`` is the list of widely used domains; by default the project's own list is used for
    the project's data folder and none for any other folder.
    """
    popular = _resolve_popular(popular, processed_dir)
    split = load_table(name, processed_dir)
    matrix_path, text_path = _feature_cache_paths(name, processed_dir, popular)
    table: pd.DataFrame | None = None
    if not force and matrix_path.is_file() and text_path.is_file():
        matrix = np.load(matrix_path, allow_pickle=False)
        text = pd.read_csv(text_path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")
        if matrix.shape == (len(split), len(FEATURE_NAMES)) and len(text) == len(split):
            table = pd.DataFrame(matrix, columns=list(FEATURE_NAMES))
            table.insert(0, "tld", text["tld"])
            table.insert(0, "url_norm", text["url_norm"])
    if table is None:
        table = build_feature_frame(split["url"].tolist(), popular)
        own_cache = re.compile(rf"features_{re.escape(name)}_[0-9a-f]{{16}}\.(?:npy|csv)")
        for stale in processed_dir.glob(f"features_{name}_*"):
            if own_cache.fullmatch(stale.name):  # "features_train_*" would also match the additions
                stale.unlink()
        np.save(matrix_path, table[list(FEATURE_NAMES)].to_numpy(dtype=np.float32), allow_pickle=False)
        table[["url_norm", "tld"]].to_csv(text_path, index=False, encoding="utf-8", lineterminator="\n")
    return pd.concat([split, table], axis=1)


#: What is fitted on besides the training split. Until v1.3: the sign-in additions of v1.1 and the
#: long-tail additions of v1.2. Since v1.4 also the hold-outs of v1.1 and v1.2, on which no model may
#: be judged any more (docs/BRIEF_V1_4.md, 6.4: +4.6 points of recall on a month they are not from).
TRAINING_ADDITIONS_V13: tuple[str, ...] = ("train_additions", "train_additions_v12")
TRAINING_ADDITIONS_V14: tuple[str, ...] = (*TRAINING_ADDITIONS_V13, "holdout", "holdout_v12")
#: Since v1.5 also 15,000 domains of MetaMask's list (docs/BRIEF_V1_5.md, section 4).
TRAINING_ADDITIONS_V15: tuple[str, ...] = (*TRAINING_ADDITIONS_V14, "train_additions_v15")
#: v1.6 is fitted on the same tables. What was built for it, ordinary sites and listed domains under distrusted endings,
#: taught the model that a path means a harmless page and was dropped (decision D-139, reports/v16_additions.md).
TRAINING_ADDITIONS: tuple[str, ...] = TRAINING_ADDITIONS_V15


def load_training_frame(
    processed_dir: Path = config.PROCESSED_DIR, *, popular: reputation.PopularDomains | str | None = PROJECT_LIST,
    additions: tuple[str, ...] = TRAINING_ADDITIONS,
) -> pd.DataFrame:
    """What the model is fitted on: the training split, then every table of ``additions`` that exists
    (by default those of the live release; ``TRAINING_ADDITIONS_V13``, ``_V14`` and ``_V15`` give those of 1.3 to 1.5)."""
    parts = [load_feature_frame("train", processed_dir, popular=popular)]
    for name in additions:
        if (processed_dir / f"{name}.csv").is_file():
            parts.append(load_feature_frame(name, processed_dir, popular=popular))
    return pd.concat(parts, ignore_index=True)


def build_feature_tables(
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    log: Callable[[str], None] = print,
) -> dict:
    """Recompute the feature table of every split, time it, check for NaN/inf and summarise train.

    Per-class statistics are computed on the training split only: validation and test are checked
    for bad values but not looked at.
    """
    report: dict = {"n_features": len(FEATURE_NAMES), "extraction_seconds": {}, "bad_values": {}}
    for name in config.SPLIT_NAMES:
        started = time.perf_counter()
        frame = load_feature_frame(name, processed_dir, force=True)
        seconds = time.perf_counter() - started
        numeric = frame[list(FEATURE_NAMES)].to_numpy()
        report["extraction_seconds"][name] = round(seconds, 2)
        report["bad_values"][name] = {
            "rows": int(len(frame)),
            "nan": int(np.isnan(numeric).sum()),
            "inf": int(np.isinf(numeric).sum()),
            "negative": int((numeric < 0).sum()),
        }
        log(f"[data] features for {name}: {len(frame):,} rows in {seconds:.1f} s ({1e6 * seconds / max(len(frame), 1):.0f} microseconds per URL)")
        if name == "train":
            report["train"] = feature_summary(frame)
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "feature_summary.json").write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    (reports_dir / "feature_summary.md").write_text(
        reporting.render_feature_summary_markdown(report), encoding="utf-8", newline="\n"
    )
    return report


# --------------------------------------------------------------------------------------------------
# End-to-end preparation: download -> verify -> load -> clean -> supplement -> audit -> split
# --------------------------------------------------------------------------------------------------


def _split_summary(frame: pd.DataFrame, deep: pd.Series) -> dict:
    summary = {}
    for name in config.SPLIT_NAMES:
        part = frame["split"] == name
        legitimate = part & (frame["label"] == 0)
        phishing = part & (frame["label"] == 1)
        summary[name] = {
            "rows": int(part.sum()),
            "share": float(part.mean()),
            "phishing_share": float(frame.loc[part, "label"].mean()),
            "distinct_domains": int(frame.loc[part, "domain"].nunique()),
            "by_source": {key: int(value) for key, value in frame.loc[part, "source"].value_counts().items()},
            "legitimate_deep_share": float(deep[legitimate].mean()),
            "phishing_deep_share": float(deep[phishing].mean()),
        }
    return summary


def prepare(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    fetch: Fetcher = fetch_url,
    log: Callable[[str], None] = print,
) -> dict:
    """Run the whole data pipeline and return the audit summary (also written to ``reports/``)."""
    records = []
    for source in SOURCES:
        record = download_source(source, raw_dir=raw_dir, fetch=fetch)
        log(f"[data] {source.key}: {'already verified' if record.skipped else 'downloaded'} ({record.size_bytes:,} bytes)")
        records.append(record)
    by_kind: dict[str, list[Path]] = {}
    for source in SOURCES:
        by_kind.setdefault(source.kind, []).append(raw_dir / source.filename)

    if raw_dir == config.RAW_DIR:
        write_sources_md(records)
        # The reference list of widely used domains: the top of the verified Tranco file.
        digest = reputation.build_reference(by_kind["tranco"][0], config.REFERENCE_PATH)
        if config.REFERENCE_SHA256 and digest != config.REFERENCE_SHA256:
            raise HashMismatchError(
                f"{config.REFERENCE_PATH.name} has SHA-256 {digest}, expected {config.REFERENCE_SHA256}"
            )
        project_popular.cache_clear()
        log(f"[data] reference list: top {config.REFERENCE_TOP:,} registered domains, SHA-256 {digest[:16]}...")

    phiusiil, phiusiil_stats = clean(load_phiusiil(by_kind["phiusiil"][0]))
    mendeley, mendeley_stats = clean(load_mendeley(by_kind["mendeley"][0]))
    labelled, labelled_stats = clean(pd.concat([phiusiil, mendeley], ignore_index=True))
    log(f"[data] labelled URLs after cleaning: {len(labelled):,}")

    # Size the supplement so that "has something after the host" is equally common in both classes,
    # taking URLs with a query string first because the labelled legitimate URLs have almost none.
    parsed = [parse_url(url) for url in labelled["url"].tolist()]
    deep = pd.Series([_is_deep(part) for part in parsed], index=labelled.index)
    has_query = pd.Series([bool(part.query) for part in parsed], index=labelled.index)
    is_phishing = labelled["label"] == 1
    phishing_deep, legitimate_deep = int((deep & is_phishing).sum()), int((deep & ~is_phishing).sum())
    phishing_query, legitimate_query = int((has_query & is_phishing).sum()), int((has_query & ~is_phishing).sum())
    target = max(phishing_deep - legitimate_deep, 0)
    query_target = max(phishing_query - legitimate_query, 0)
    pool: list[str] = []
    for path in by_kind.get("gdelt_events", []):
        pool.extend(load_gdelt_urls(path))
    supplement = build_deep_url_supplement(
        pool,
        n_target=target,
        n_query_target=query_target,
        per_domain_cap=config.SUPPLEMENT_PER_DOMAIN_CAP,
        seed=config.SEED,
    )
    supplement_with_query = int(supplement["url"].map(lambda url: bool(parse_url(url).query)).sum())
    log(
        f"[data] supplement of legitimate deep URLs: {len(supplement):,} selected (target {target:,}), "
        f"{supplement_with_query:,} of them with a query string (target {query_target:,})"
    )

    combined, combined_stats = clean(pd.concat([labelled, supplement], ignore_index=True))
    combined["domain"] = combined["url"].map(registered_domain)
    combined["split"] = split_by_domain(combined, seed=config.SEED)
    save_splits(combined, processed_dir)

    phiusiil = phiusiil.assign(domain=phiusiil["url"].map(registered_domain))
    combined_deep = combined["url"].map(lambda url: _is_deep(parse_url(url)))
    summary = {
        "seed": config.SEED,
        "sources": [asdict(record) for record in records],
        "cleaning": {
            "phiusiil": phiusiil_stats,
            "mendeley": mendeley_stats,
            "phiusiil_plus_mendeley": labelled_stats,
            "all_sources": combined_stats,
        },
        "supplement": {
            "pool_rows": len(pool),
            "pool_unique_urls": len(set(pool)),
            "per_domain_cap": config.SUPPLEMENT_PER_DOMAIN_CAP,
            "phishing_deep_before": phishing_deep,
            "legitimate_deep_before": legitimate_deep,
            "target": target,
            "selected": int(len(supplement)),
            "phishing_query_before": phishing_query,
            "legitimate_query_before": legitimate_query,
            "query_target": query_target,
            "selected_with_query": supplement_with_query,
            "distinct_domains": int(supplement["url"].map(registered_domain).nunique()),
        },
        "audit": {"phiusiil": audit(phiusiil), "combined": audit(combined)},
        "splits": _split_summary(combined, combined_deep),
    }
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "data_audit.json").write_text(json.dumps(summary, indent=2), encoding="utf-8", newline="\n")
    (reports_dir / "data_audit.md").write_text(reporting.render_audit_markdown(summary), encoding="utf-8", newline="\n")
    log(f"[data] splits written to {processed_dir} and audit to {reports_dir / 'data_audit.md'}")
    summary["features"] = build_feature_tables(processed_dir, reports_dir, log)
    return summary
