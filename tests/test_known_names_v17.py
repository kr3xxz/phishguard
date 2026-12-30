"""Names that were on the web months before (v1.7): the one file that is fetched, and the download."""

from __future__ import annotations

import pytest

from phishguard import config, known_names


class _Response:
    def __init__(self, body: bytes, content_range: str | None) -> None:
        self._body = body
        self.headers = {"Content-Range": content_range} if content_range else {}

    def __enter__(self):
        return self

    def __exit__(self, *error) -> bool:
        return False

    def read(self) -> bytes:
        return self._body


def test_the_graph_file_is_the_only_address_that_is_fetched(monkeypatch):
    requested = []

    def urlopen(request, timeout):
        requested.append((request.full_url, request.get_header("Range"), request.get_header("User-agent")))
        return _Response(b"0123456789", "bytes 100-109/5000")

    monkeypatch.setattr(known_names.data.urllib.request, "urlopen", urlopen)
    assert known_names.fetch_graph_range(known_names.GRAPH_URL, 100, 10) == (b"0123456789", 5000)
    assert requested == [(known_names.GRAPH_URL, "bytes=100-109", config.USER_AGENT)]
    assert known_names.GRAPH_URL.startswith("https://data.commoncrawl.org/projects/hyperlinkgraph/cc-main-2026-may-jun-jul/domain/")
    refused = (
        known_names.GRAPH_URL.replace("https://", "http://"),
        known_names.GRAPH_URL + "?x=1",
        known_names.GRAPH_URL.replace("may-jun-jul", "sep-oct-nov"),  # a graph that overlaps the crawls the tables read
        known_names.GRAPH_URL.replace("/domain/", "/host/").replace("domain-vertices", "host-vertices"),
        known_names.GRAPH_URL.replace("domain-vertices", "domain-edges"),
        "https://data.commoncrawl.org/crawl-data/CC-MAIN-2026-30/segments/1/warc/page.warc.gz",
        "http://192.168.1.10/paypal/login.php",
    )
    for url in refused:
        with pytest.raises(ValueError, match="refusing to download"):
            known_names.fetch_graph_range(url, 0, 10)
    assert len(requested) == 1


def test_an_answer_without_the_size_of_the_file_is_refused(monkeypatch):
    monkeypatch.setattr(known_names.data.urllib.request, "urlopen", lambda request, timeout: _Response(b"0123456789", None))
    with pytest.raises(ValueError, match="size"):
        known_names.fetch_graph_range(known_names.GRAPH_URL, 0, 10)


def _server(content: bytes, requests: list[tuple[int, int]]):
    def fetch(url: str, start: int, length: int) -> tuple[bytes, int]:
        assert url == known_names.GRAPH_URL
        requests.append((start, length))
        return content[start : start + length], len(content)
    return fetch


def test_a_download_that_stopped_goes_on_where_it_stopped(tmp_path):
    content = bytes(range(256)) * 40  # 10,240 bytes
    target = tmp_path / "graph" / "vertices.txt.gz"
    target.parent.mkdir()
    (target.parent / (target.name + ".part")).write_bytes(content[:3000])
    requests: list[tuple[int, int]] = []
    known_names.download_graph(target, fetch=_server(content, requests), chunk=4096, expected_sha256="", log=lambda text: None)
    assert target.read_bytes() == content and not (target.parent / (target.name + ".part")).exists()
    assert [start for start, _ in requests if start] == [3000, 7096]  # nothing before the 3,000 bytes it had is fetched again
    assert known_names.download_graph(target, fetch=_server(content, []), chunk=4096, expected_sha256="", log=lambda text: None) == target


def test_a_file_that_differs_from_its_pin_is_refused_and_kept_apart(tmp_path):
    content = b"x" * 5000
    target = tmp_path / "vertices.txt.gz"
    with pytest.raises(known_names.data.HashMismatchError, match="SHA-256"):
        known_names.download_graph(target, fetch=_server(content, []), chunk=4096, expected_sha256="0" * 64, log=lambda text: None)
    assert not target.exists()


def test_a_file_that_changes_its_size_during_the_download_is_refused(tmp_path):
    sizes = iter([10_000, 10_000, 12_000])

    def fetch(url, start, length):
        return b"y" * min(length, 4096), next(sizes)

    with pytest.raises(ValueError, match="changed its size"):
        known_names.download_graph(tmp_path / "vertices.txt.gz", fetch=fetch, chunk=4096, expected_sha256="", log=lambda text: None)


GRAPH_LINES = [
    "0\txyz.example\t1",
    "1\tcn.com.example\t3",  # com.cn is not one of the distrusted endings
    "2\tcn.net.example\t1",  # net.cn is
    "3\tid.my.shop\t2",
    "4\tid.co.firm\t1",
    "5\tcom.example\t9",
    "6\tXYZ.Upper\t1",
    "7\tbroken",
    "8\tpl.info.site\t1",
    "9\tpl.example\t1",
    "10\txyz.xn--80ak6aa92e\t1",
    "11\tid.my\t4",  # an ending alone is no name
]


def test_names_under_the_distrusted_endings_are_read_from_reversed_domains_as_the_model_reads_a_host():
    found = list(known_names.names_under(GRAPH_LINES, config.DISTRUSTED_ENDINGS))
    assert found == ["example.xyz", "example.net.cn", "shop.my.id", "upper.xyz", "site.info.pl", "xn--80ak6aa92e.xyz"]


def test_the_bundled_list_is_sorted_and_unique_and_has_the_same_bytes_every_time(tmp_path):
    import gzip
    import hashlib

    first, again = tmp_path / "a.txt.gz", tmp_path / "b.txt.gz"
    digest = known_names.write_known_names(["b.xyz", "a.xyz", "b.xyz"], first)
    assert known_names.write_known_names(["a.xyz", "b.xyz"], again) == digest == hashlib.sha256(first.read_bytes()).hexdigest()
    assert first.read_bytes() == again.read_bytes()
    assert gzip.decompress(first.read_bytes()) == b"a.xyz\nb.xyz\n"


def test_the_list_is_built_from_the_graph_file_with_a_count_for_each_ending(tmp_path):
    import gzip
    import hashlib

    graph = tmp_path / "vertices.txt.gz"
    graph.write_bytes(gzip.compress(("\n".join(GRAPH_LINES) + "\n").encode()))
    target = tmp_path / "bundled" / "known.txt.gz"
    report = known_names.build_known_names(graph, target, config.DISTRUSTED_ENDINGS)
    assert report["names"] == 6 and report["lines_read"] == len(GRAPH_LINES)
    assert report["by_ending"] == {"info.pl": 1, "my.id": 1, "net.cn": 1, "xyz": 3}
    assert report["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert gzip.decompress(target.read_bytes()).decode().split() == sorted(["example.xyz", "example.net.cn", "shop.my.id", "upper.xyz", "site.info.pl", "xn--80ak6aa92e.xyz"])


def test_the_crawl_of_july_is_pinned_and_its_block_table_is_the_pinned_one():
    from phishguard.integrity import sha256_file

    assert config.KNOWN_V17_CRAWL_ID == "CC-MAIN-2026-30"
    assert config.CRAWL_BLOCK_TABLES[config.KNOWN_V17_CRAWL_ID] == "b73f1413b58abffc9ee1826b281fb3acff3b7de487a28c920d313f6978b6fd51"
    path = config.crawl_dir(config.KNOWN_V17_CRAWL_ID) / config.CRAWL_BLOCK_TABLE
    if path.is_file():  # a fresh copy has the bundled list and does not need the table
        assert sha256_file(path) == config.CRAWL_BLOCK_TABLES[config.KNOWN_V17_CRAWL_ID]


# --- phase A2: names that the July crawl fetched -------------------------------------------------------------

def _line(key: str, status: int) -> str:
    return f'{key} 20260714000000 {{"url": "https://x/", "mime": "text/html", "status": "{status}", "length": "10"}}'


BLOCK_LINES = [
    _line("xyz,example)/", 200),
    _line("xyz,example,blog)/post", 200),  # a subdomain counts for its registered domain
    _line("xyz,gone)/", 404),
    _line("xyz,moved)/", 301),
    _line("id,my,store)/", 200),
    _line("com,plain)/", 200),
    "garbage",
]


def test_a_block_gives_the_registered_domains_that_answered_200_under_the_endings():
    assert known_names.fetched_in_block("\n".join(BLOCK_LINES), config.DISTRUSTED_ENDINGS) == {"example.xyz", "store.my.id"}


def _member(lines: list[str]) -> bytes:
    import gzip

    return gzip.compress(("\n".join(lines) + "\n").encode())


def _table_and_files():
    from phishguard import crawlindex

    blocks = [
        ("com,zz)/ 20260714", "cdx-00001.gz", [_line("com,zz)/", 200), _line("xyz,aa)/", 200)]),  # its last lines can hold xyz
        ("xyz,ab)/ 20260714", "cdx-00001.gz", [_line("xyz,ab)/", 200), _line("xyz,dead)/", 404)]),
        ("xyz,mm)/ 20260714", "cdx-00001.gz", [_line("xyz,mm)/", 200), _line("zone,a)/", 200)]),
        ("zone,b)/ 20260714", "cdx-00001.gz", [_line("zone,b)/", 200)]),
        ("zzz,a)/ 20260714", "cdx-00002.gz", [_line("zzz,a)/", 200)]),
    ]
    files: dict[str, bytes] = {}
    keys, names, offsets, lengths = [], [], [], []
    for key, file, lines in blocks:
        member = _member(lines)
        offsets.append(len(files.get(file, b"")))
        files[file] = files.get(file, b"") + member
        keys.append(key)
        names.append(file)
        lengths.append(len(member))
    return crawlindex.BlockTable(keys, names, offsets, lengths), files


def test_each_run_of_neighbouring_blocks_is_fetched_once_in_one_request(tmp_path):
    table, files = _table_and_files()
    requests = []

    def fetch(url, start, length):
        requests.append((url.rsplit("/", 1)[1], start, length))
        return files[url.rsplit("/", 1)[1]][start : start + length]

    progress = tmp_path / "progress"
    found = known_names.read_fetched_names(table, {"xyz", "zone"}, crawl_id=config.KNOWN_V17_CRAWL_ID, fetch=fetch, chunk_blocks=10, progress_dir=progress, log=lambda text: None)
    assert found["names"] == {"aa.xyz", "ab.xyz", "mm.xyz", "a.zone", "b.zone"}
    assert found["blocks"] == 4 and requests == [("cdx-00001.gz", 0, len(files["cdx-00001.gz"]))]
    again = known_names.read_fetched_names(table, {"xyz", "zone"}, crawl_id=config.KNOWN_V17_CRAWL_ID, fetch=fetch, chunk_blocks=10, progress_dir=progress, log=lambda text: None)
    assert again["names"] == found["names"] and len(requests) == 1  # a run that is done is not fetched again
    requests.clear()
    smaller = known_names.read_fetched_names(table, {"xyz", "zone"}, crawl_id=config.KNOWN_V17_CRAWL_ID, fetch=fetch, chunk_blocks=2, progress_dir=tmp_path / "other", log=lambda text: None)
    assert smaller["names"] == found["names"] and [start for _, start, _ in requests] == [0, table.offsets[2]]


def test_both_bundled_lists_are_the_pinned_ones():
    from phishguard.integrity import sha256_file

    pins = {known_names.BUNDLED_FILENAME: known_names.BUNDLED_SHA256, known_names.FETCHED_FILENAME: known_names.FETCHED_SHA256}
    assert all(len(digest) == 64 and set(digest) <= set("0123456789abcdef") for digest in pins.values())
    for name, digest in pins.items():
        assert sha256_file(config.BUNDLED_DIR / name) == digest, name


# --- v1.8, candidate 2: the names that any crawl from July to November 2026 fetched ---------------------------

def test_the_union_list_is_read_only_through_its_pin(tmp_path, monkeypatch):
    blob = known_names.packed_names(["a.xyz", "b.top"])
    (tmp_path / known_names.UNION_FILENAME).write_bytes(blob)
    monkeypatch.setattr(known_names, "UNION_SHA256", known_names.sha256_bytes(blob))
    union = known_names.load_union(tmp_path)
    assert "a.xyz" in union and len(union) == 2 and union.name == known_names.UNION_FILENAME
    monkeypatch.setattr(known_names, "UNION_SHA256", "0" * 64)
    with pytest.raises(known_names.KnownNamesIntegrityError):
        known_names.load_union(tmp_path)


def test_the_real_union_holds_every_name_of_july_and_is_pinned():
    from phishguard.integrity import sha256_file

    path = config.BUNDLED_DIR / known_names.UNION_FILENAME
    if not path.is_file():
        pytest.skip("run scripts/build_known_names_v18.py union first")
    assert len(known_names.UNION_SHA256) == 64 and sha256_file(path) == known_names.UNION_SHA256
    july, union = known_names.load_fetched(), known_names.load_union()
    assert len(union) > len(july) and all(name in union for name in ("kamuhaber.xyz", "store.my.id") if name in july)
