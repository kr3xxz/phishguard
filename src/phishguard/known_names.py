"""Names that were on the web months before (v1.7).

Common Crawl's domain-level web graph of May, June and July 2026 lists every registered domain that the
crawler fetched, or saw a link to, in those months. Its names under the distrusted endings are kept in a
bundled file. Nothing is looked up when an address is judged: the file is part of the build.

The graph was built from the crawls CC-MAIN-2026-21, -25 and -30, which no table of the project has read.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from phishguard import config, crawlindex, data, features, idn

GRAPH_RELEASE = "cc-main-2026-may-jun-jul"
GRAPH_CRAWLS = ("CC-MAIN-2026-21", "CC-MAIN-2026-25", "CC-MAIN-2026-30")
GRAPH_URL = data.GRAPH_VERTICES_URL
GRAPH_SHA256 = "e9fa481320dab635dd5d7a1c6b2f809ba06b843b824475ba659081bfd1a1a4a8"  # 878,981,361 bytes, downloaded 2026-12-22
BUNDLED_FILENAME = f"commoncrawl_{GRAPH_RELEASE}_known_names_v17.txt.gz"
BUNDLED_SHA256 = "d8edf60506af0a2772dbd856dcb3096cb2f7f6ef4bfe545cddc6cef443e72052"  # 9,784,114 names (phase A)
FETCHED_FILENAME = f"commoncrawl_{config.KNOWN_V17_CRAWL_ID}_fetched_names_v17.txt.gz"  # phase A2
FETCHED_SHA256 = "ce6c70eab08e7199c1f745bd30bdcda9136e70704f150a3f19aeec80de06e029"  # 1,520,371 names, 30,614 blocks read
#: v1.8, candidate 2 of the brief: names that any crawl from July to November 2026 fetched (scripts/build_known_names_v18.py)
UNION_FILENAME = "commoncrawl_2026-07-to-11_fetched_names_v18.txt.gz"
UNION_SHA256 = "ac15b93f7dc16150d966f07bc5dfaebe714ed46199c0487ae9bfeaf509c7997e"  # 2,994,427 names, built 2026-12-22
#: v1.8, candidate 1 of the brief: names under the distrusted endings that the phishing lists of the build name (`phishguard data`)
LISTED_FILENAME = "listed_names_v18.txt.gz"
LISTED_SHA256 = "14e5be3bcc1c590e353646a18cce307772ef9fe1bf6340da63f14acf288e036a"  # 151,686 names, built 2026-12-22
GRAPH_PATH = config.RAW_DIR / "commoncrawl" / "hyperlinkgraph" / f"{GRAPH_RELEASE}-domain-vertices.txt.gz"
CHUNK = 64 << 20
#: The columns of a feature table that are read with ``.com`` in place of the ending (D-146): the text of the
#: address and the ending as a category. Every other column is a number of the real address.
ENDING_COLUMNS = ("url_norm", "tld")

RangeFetcher = Callable[[str, int, int], tuple[bytes, int]]
fetch_graph_range = data.fetch_graph_range  # the download code lives in data.py, like every other


def download_graph(
    target: Path = GRAPH_PATH,
    *,
    fetch: RangeFetcher = fetch_graph_range,
    chunk: int = CHUNK,
    expected_sha256: str = GRAPH_SHA256,
    log: Callable[[str], None] = print,
) -> Path:
    """Download the graph file in pieces. A run that stopped goes on where it stopped; a file that differs
    from its pin is refused and stays apart, under the name of an unfinished download."""
    if target.is_file():
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    offset = partial.stat().st_size if partial.is_file() else 0
    _, total = fetch(GRAPH_URL, 0, 1)
    with open(partial, "ab") as out:
        while offset < total:
            blob, size = fetch(GRAPH_URL, offset, chunk)
            if size != total:
                raise ValueError(f"the graph file changed its size during the download ({total:,} and then {size:,} bytes)")
            if not blob or len(blob) > chunk or offset + len(blob) > total:
                raise ValueError(f"the answer at byte {offset:,} has {len(blob):,} bytes")
            out.write(blob)
            offset += len(blob)
            log(f"[known names] {offset:,} of {total:,} bytes")
    digest = hashlib.sha256()
    with open(partial, "rb") as stream:
        for piece in iter(lambda: stream.read(1 << 20), b""):
            digest.update(piece)
    if expected_sha256 and digest.hexdigest() != expected_sha256:
        raise data.HashMismatchError(f"the graph file has SHA-256 {digest.hexdigest()}, pinned is {expected_sha256}; it stays at {partial}")
    partial.replace(target)
    log(f"[known names] {target.name}: {total:,} bytes, SHA-256 {digest.hexdigest()}")
    return target


def names_under(lines: Iterable[str], endings: Iterable[str]) -> Iterator[str]:
    """Registered domains under ``endings`` from lines of the vertices file (``id<TAB>reversed domain<TAB>hosts``).

    The ending is read as the model reads a host (``features.read_host``): ``example.net.cn`` is under
    ``net.cn``, ``example.com.cn`` under ``com.cn``.
    """
    wanted = set(endings)
    last_labels = {ending.rsplit(".", 1)[-1] for ending in wanted}
    for line in lines:
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        labels = parts[1].strip().lower().split(".")
        if labels[0] not in last_labels:
            continue
        name = ".".join(reversed(labels))
        subdomain, domain, ending = features.read_host(name)
        if ending in wanted and domain and not subdomain:
            yield name


def packed_names(names: Iterable[str]) -> bytes:
    """The names sorted and unique, one per line, gzip without a date: the same names give the same bytes."""
    body = "".join(f"{name}\n" for name in sorted(set(names))).encode("utf-8")
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0, compresslevel=9) as packed:
        packed.write(body)
    return buffer.getvalue()


def write_known_names(names: Iterable[str], path: Path) -> str:
    """Write the names as :func:`packed_names` packs them. Returns the SHA-256 of the file."""
    blob = packed_names(names)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")
    partial.write_bytes(blob)
    partial.replace(path)
    return hashlib.sha256(blob).hexdigest()


def build_known_names(graph: Path, target: Path, endings: Iterable[str]) -> dict:
    """Read the graph file once and write the names under ``endings``; returns what was counted."""
    read = 0

    def lines() -> Iterator[str]:
        nonlocal read
        with gzip.open(graph, "rt", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                read += 1
                yield line.rstrip("\n")

    names = list(names_under(lines(), endings))
    by_ending = Counter(features.read_host(name)[2] for name in names)
    digest = write_known_names(names, target)
    return {"names": len(set(names)), "lines_read": read, "by_ending": dict(sorted(by_ending.items())), "sha256": digest}


# --------------------------------------------------------------------------------------------------
# Phase A2: names that the July crawl fetched (an answer 200), not only names that pages linked to
# --------------------------------------------------------------------------------------------------

_ANSWERED_200 = '"status": "200"'


def fetched_in_block(text: str, endings: Iterable[str]) -> set[str]:
    """Registered domains under ``endings`` with at least one capture answered 200 in one decompressed block."""
    wanted = endings if isinstance(endings, (set, frozenset)) else set(endings)
    found: set[str] = set()
    seen: dict[str, str | None] = {}
    for line in text.splitlines():
        if _ANSWERED_200 not in line:
            continue
        host = crawlindex.key_host(line.split(" ", 1)[0])
        if host not in seen:
            _, domain, ending = features.read_host(host)
            seen[host] = f"{domain}.{ending}" if domain and ending in wanted else None
        if seen[host]:
            found.add(seen[host])
    return found


def _runs(table: crawlindex.BlockTable, indices: list[int], chunk_blocks: int) -> list[list[int]]:
    """Neighbouring blocks of one file, at most ``chunk_blocks`` in a run: each run is one request."""
    runs: list[list[int]] = []
    for index in indices:
        last = runs[-1][-1] if runs else None
        joined = (
            last is not None
            and len(runs[-1]) < chunk_blocks
            and table.files[index] == table.files[last]
            and table.offsets[index] == table.offsets[last] + table.lengths[last]
        )
        if joined:
            runs[-1].append(index)
        else:
            runs.append([index])
    return runs


def _read_run(index_url: str, file: str, offset: int, lengths: list[int], endings: frozenset[str], fetch: data.RangeFetcher) -> set[str]:
    blob = fetch(index_url + file, offset, sum(lengths))
    if len(blob) != sum(lengths):
        raise ValueError(f"{file} at {offset:,}: {len(blob):,} bytes, expected {sum(lengths):,}")
    found: set[str] = set()
    position = 0
    for length in lengths:
        found |= fetched_in_block(gzip.decompress(blob[position : position + length]).decode("utf-8", errors="replace"), endings)
        position += length
    return found


def read_fetched_names(
    table: crawlindex.BlockTable,
    endings: Iterable[str],
    *,
    crawl_id: str,
    progress_dir: Path,
    fetch: data.RangeFetcher = data.fetch_range,
    chunk_blocks: int = 256,
    workers: int = 1,
    log: Callable[[str], None] = print,
) -> dict:
    """Read every block of the index of ``crawl_id`` that can hold a name under ``endings``, once.

    A run of neighbouring blocks is one request. Each finished run leaves its names in ``progress_dir``, so a
    read that stopped goes on where it stopped. The blocks themselves are not kept.
    """
    wanted = frozenset(endings)
    index_url = config.crawl_index_url(crawl_id)  # refuses a crawl that is not pinned
    prefixes = [",".join(reversed(ending.split("."))) + "," for ending in sorted(wanted)]
    indices = sorted(set().union(*(set(table.blocks_for_prefix(prefix)) for prefix in prefixes)))
    runs = _runs(table, indices, chunk_blocks)
    progress_dir.mkdir(parents=True, exist_ok=True)

    def done(run: list[int]) -> Path:
        return progress_dir / f"run_{run[0]}_{run[-1]}.txt"

    def keep(run: list[int], names: set[str]) -> None:
        partial = done(run).with_suffix(".part")
        partial.write_text("".join(f"{name}\n" for name in sorted(names)), encoding="utf-8", newline="\n")
        partial.replace(done(run))

    todo = [run for run in runs if not done(run).is_file()]
    started, finished = time.time(), 0
    arguments = [(index_url, table.files[run[0]], table.offsets[run[0]], [table.lengths[i] for i in run], wanted, fetch) for run in todo]
    if workers <= 1:
        for run, args in zip(todo, arguments, strict=True):
            keep(run, _read_run(*args))
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_read_run, *args): run for run, args in zip(todo, arguments, strict=True)}
            for future in as_completed(futures):
                keep(futures[future], future.result())
                finished += 1
                if finished % 10 == 0 or finished == len(todo):
                    log(f"[fetched names] {finished:,} of {len(todo):,} runs read, {time.time() - started:,.0f} s")
    names: set[str] = set()
    for run in runs:
        names.update(done(run).read_text(encoding="utf-8").split())
    return {"names": names, "blocks": len(indices), "runs": len(runs), "bytes": sum(table.lengths[i] for i in indices)}


# --------------------------------------------------------------------------------------------------
# The rule of D-146: the list as the model uses it
# --------------------------------------------------------------------------------------------------


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


class KnownNamesIntegrityError(RuntimeError):
    """The file of known names is not the one that was pinned."""


class KnownNames:
    """Registered domains that the crawl of July 2026 fetched, read from a pinned file."""

    def __init__(self, names: frozenset[str], name: str, fingerprint: str) -> None:
        self._names, self.name, self.fingerprint = names, name, fingerprint

    @classmethod
    def from_file(cls, path: Path, expected_sha256: str) -> KnownNames:
        blob = Path(path).read_bytes()
        actual = sha256_bytes(blob)
        if actual != expected_sha256:
            raise KnownNamesIntegrityError(f"the list of known names {Path(path).name} has SHA-256 {actual}, expected {expected_sha256}")
        return cls(frozenset(gzip.decompress(blob).decode("utf-8").split()), Path(path).name, actual)

    def __contains__(self, domain: object) -> bool:
        return domain in self._names

    def __len__(self) -> int:
        return len(self._names)


def load_fetched(bundled_dir: Path | None = None) -> KnownNames:
    """The bundled list of names that the July crawl fetched, after checking its pin."""
    return KnownNames.from_file((bundled_dir or config.BUNDLED_DIR) / FETCHED_FILENAME, FETCHED_SHA256)


def load_union(bundled_dir: Path | None = None) -> KnownNames:
    """v1.8, candidate 2: the bundled names that any crawl from July to November 2026 fetched, after checking their pin."""
    return KnownNames.from_file((bundled_dir or config.BUNDLED_DIR) / UNION_FILENAME, UNION_SHA256)


def as_com(url: str, known: object, listed: object | None = None) -> str | None:
    """The address with ``.com`` in place of its ending when the rule of D-146 may apply to it, else None.

    It may when the ending is one of the distrusted ones, the host is the registered domain or that domain with
    ``www.``, and ``known`` holds the registered domain (as it is sent: a name in another alphabet in punycode).
    Whether the name is a lure, holds a brand or lies on a hosting platform is for the caller to check.
    v1.8: a name that ``listed`` holds (a phishing list of the build names it) is never spared.
    """
    host = features.parse_url(url).host
    if not host:
        return None
    subdomain, domain, ending = features.read_host(idn.to_wire(host))
    if ending not in config.DISTRUSTED_ENDINGS or subdomain not in ("", "www") or not domain or f"{domain}.{ending}" not in known:
        return None
    if listed is not None and f"{domain}.{ending}" in listed:
        return None
    at = url.lower().find(host)
    if at < 0 or not host.endswith("." + ending):
        return None
    return url[:at] + host[: -len(ending)] + "com" + url[at + len(host) :]


# --------------------------------------------------------------------------------------------------
# v1.8, candidate 1: names that the phishing lists of the build name are never spared
# --------------------------------------------------------------------------------------------------


def listed_names(raw_dir: Path) -> set[str]:
    """The registered domains under the distrusted endings that a phishing list of the build names (Phishing.Database,
    MetaMask, the link lists; never CERT Polska's), as the rule reads a name: in punycode, by ``features.read_host``."""
    from phishguard import holdout_v16  # it imports more than this module needs at its own import

    names: set[str] = set()
    for listed in holdout_v16.other_lists(raw_dir):
        try:
            wire = idn.to_wire(listed)
        except (UnicodeError, ValueError):
            continue
        _, domain, ending = features.read_host(wire)
        if domain and ending in config.DISTRUSTED_ENDINGS:
            names.add(f"{domain}.{ending}")
    return names


def prepare_listed_names(raw_dir: Path = config.RAW_DIR, processed_dir: Path = config.PROCESSED_DIR, log: Callable[[str], None] = print) -> dict:
    """Write the listed names into ``processed_dir``; a list that differs from its pin is refused before a file changes."""
    names = listed_names(Path(raw_dir))
    blob = packed_names(names)
    digest = sha256_bytes(blob)
    if LISTED_SHA256 and digest != LISTED_SHA256:
        raise data.HashMismatchError(f"{LISTED_FILENAME} would have SHA-256 {digest}, but the pinned list is {LISTED_SHA256}")
    target = Path(processed_dir) / LISTED_FILENAME
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    partial.write_bytes(blob)
    partial.replace(target)
    log(f"[data] {LISTED_FILENAME}: {len(set(names)):,} names under the distrusted endings that a phishing list of the build names, SHA-256 {digest[:16]}...")
    return {"names": len(set(names)), "sha256": digest}


def load_listed(processed_dir: Path | None = None) -> KnownNames:
    """The listed names as `phishguard data` wrote them, after checking their pin."""
    return KnownNames.from_file((processed_dir or config.PROCESSED_DIR) / LISTED_FILENAME, LISTED_SHA256)
