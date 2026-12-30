"""Reading the Common Crawl URL index offline: block table, index lines, sign-in-style URLs.

Nothing here touches the network; the block table and the index lines are small invented samples in
the real file formats.
"""

from __future__ import annotations

import pytest

from phishguard import crawlindex

# --------------------------------------------------------------------------------------------------
# sign-in-style URLs
# --------------------------------------------------------------------------------------------------

SIGNIN_CASES = [
    ("https://github.com/login", "signin"),
    ("https://www.paypal.com/signin", "signin"),
    ("https://accounts.google.com/signin", "signin"),
    ("https://example.com/users/sign_in", "signin"),
    ("https://example.com/wp-login.php", "signin"),
    ("https://example.com/en/login", "signin"),
    ("https://example.com/Account/Login.aspx?ReturnUrl=%2f", "signin"),
    ("https://login.microsoftonline.com/", "signin"),
    ("https://sso.example.edu/idp/profile", "signin"),
    ("https://example.com/account/password/reset", "password"),
    ("https://example.com/forgot-password", "password"),
    ("https://example.com/login/forgot", "password"),
    ("https://example.com/verify-email?token=abc", "verify"),
    ("https://example.com/signin/verify", "verify"),
    ("https://example.com/my-account/", "account"),
    ("https://example.com/customer/account", "account"),
    ("https://accounts.example.com/", "account"),
    ("https://myaccount.example.com/security-checkup", "account"),
]


@pytest.mark.parametrize("url, style", SIGNIN_CASES)
def test_sign_in_style_urls_are_recognised(url, style):
    assert crawlindex.signin_style(url) == style


NOT_SIGNIN = [
    "https://example.com/",
    "https://www.example.com/about",
    "https://www.builtinaustin.com/job/account-executive-smb/8101955",
    "https://example.com/news/how-to-verify-your-account-after-the-breach",
    "https://example.com/products/account-books",
    "https://example.com/a/b/c/d/login",
    "https://example.com/blog/2024/password-managers-compared-in-depth",
    "https://shop.example.com/catalogue",
    "https://id.example.com/dokumen/847577500",  # "id." is usually the Indonesian edition of a site
    "not a url",
]


@pytest.mark.parametrize("url", NOT_SIGNIN)
def test_ordinary_urls_are_not_sign_in_style(url):
    assert crawlindex.signin_style(url) is None


# --------------------------------------------------------------------------------------------------
# index keys
# --------------------------------------------------------------------------------------------------


def test_host_key_reverses_the_labels_and_drops_www():
    assert crawlindex.host_key("www.example.co.uk") == "uk,co,example"
    assert crawlindex.host_key("login.example.com") == "com,example,login"
    assert crawlindex.host_key("EXAMPLE.com") == "com,example"


def test_key_host_is_the_inverse_and_ignores_a_port():
    assert crawlindex.key_host("com,example,login)/x") == "login.example.com"
    assert crawlindex.key_host("com,example:8080)/") == "example.com"
    assert crawlindex.key_host("uk,co,example)/a/b?c=1") == "example.co.uk"


def test_lookup_key_of_a_url_is_lower_case_host_key_plus_path():
    assert crawlindex.lookup_key("https://www.GitHub.com/Login?x=1") == "com,github)/login?x=1"
    assert crawlindex.lookup_key("https://accounts.google.com/signin") == "com,google,accounts)/signin"
    assert crawlindex.lookup_key("http://example.com") == "com,example)/"


# --------------------------------------------------------------------------------------------------
# block table
# --------------------------------------------------------------------------------------------------

TABLE_TEXT = "\n".join(
    [
        "com,aaa)/ 20261108000000\tcdx-00001.gz\t0\t100\t1",
        "com,example)/ 20261108000001\tcdx-00001.gz\t100\t110\t2",
        "com,example)/login?next=a 20261108000002\tcdx-00001.gz\t210\t120\t3",
        "com,example)/zebra 20261108000003\tcdx-00001.gz\t330\t130\t4",
        "com,example,accounts)/signin 20261108000004\tcdx-00002.gz\t0\t140\t5",
        "com,famous)/account/login 20261108000005\tcdx-00002.gz\t140\t150\t6",
        "com,famous)/account/login?r=2 20261108000006\tcdx-00002.gz\t290\t160\t7",
        "com,unranked)/login 20261108000007\tcdx-00002.gz\t450\t170\t8",
        "org,zzz)/ 20261108000008\tcdx-00003.gz\t0\t180\t9",
    ]
)


@pytest.fixture()
def table(tmp_path):
    path = tmp_path / "cluster.idx"
    path.write_text(TABLE_TEXT + "\n", encoding="utf-8", newline="\n")
    return crawlindex.load_block_table(path)


def test_block_table_keeps_every_line_with_its_file_offset_and_length(table):
    assert len(table) == 9
    assert table.location(2) == ("cdx-00001.gz", 210, 120)
    assert table.first_key(4) == "com,example,accounts)/signin"


def test_blocks_for_a_prefix_start_one_block_early_because_matches_can_sit_at_its_end(table):
    # keys starting with "com,example)/login" can sit at the end of block 1 and in block 2
    assert list(table.blocks_for_prefix("com,example)/login")) == [1, 2]
    # a whole small site: its own blocks plus the one before
    assert list(table.blocks_for_prefix("com,example)")) == [0, 1, 2, 3]
    # nothing sorts before the first block
    assert list(table.blocks_for_prefix("com,aaa)/")) == [0]
    # a key after the last line is looked for in the last block
    assert list(table.blocks_for_prefix("org,zzzz)/")) == [8]


def test_random_blocks_are_a_sorted_seeded_sample_without_repeats():
    first = crawlindex.pick_random_blocks(1000, 25, seed=42)
    assert first == crawlindex.pick_random_blocks(1000, 25, seed=42)
    assert first == sorted(set(first)) and len(first) == 25
    assert first != crawlindex.pick_random_blocks(1000, 25, seed=43)
    assert all(0 <= index < 1000 for index in first)


def test_guided_blocks_are_those_that_start_with_a_sign_in_url_on_a_ranked_domain(table):
    ranks = {"example.com": 50, "famous.com": 7}
    assert crawlindex.guided_blocks(table, ranks, per_domain=5, seed=42) == [2, 4, 5, 6]


def test_guided_blocks_are_capped_per_registered_domain(table):
    ranks = {"example.com": 50, "famous.com": 7}
    picked = crawlindex.guided_blocks(table, ranks, per_domain=1, seed=42)
    assert len(picked) == 2
    assert len({crawlindex.key_host(table.first_key(index)).split(".")[-2] for index in picked}) == 2
    assert picked == crawlindex.guided_blocks(table, ranks, per_domain=1, seed=42)


# --------------------------------------------------------------------------------------------------
# index lines
# --------------------------------------------------------------------------------------------------

LINES = "\n".join(
    [
        'com,example)/ 20261108173339 {"url": "https://www.example.com/", "mime": "text/html", "mime-detected": "text/html", "status": "200", "digest": "A", "length": "1", "offset": "2", "filename": "x.warc.gz"}',
        'com,example)/login 20261109010101 {"url": "https://www.example.com/login", "mime": "text/html", "mime-detected": "text/html", "status": "200"}',
        'com,example)/old 20261109010102 {"url": "http://example.com/old", "mime": "unk", "status": "301", "redirect": "https://www.example.com/"}',
        'com,example)/logo.png 20261109010103 {"url": "https://www.example.com/logo.png", "mime": "image/png", "mime-detected": "image/png", "status": "200"}',
        "this line is broken",
        'com,example)/bad 20261109010104 {"url": "https://www.example.com/bad", "status": "abc"}',
        'com,example)/nojson 20261109010105 {not json}',
    ]
)


def test_index_lines_give_url_status_timestamp_and_whether_the_page_is_html():
    rows = list(crawlindex.parse_index_lines(LINES))
    assert [(row.url, row.status, row.timestamp, row.html) for row in rows] == [
        ("https://www.example.com/", 200, "20261108173339", True),
        ("https://www.example.com/login", 200, "20261109010101", True),
        ("http://example.com/old", 301, "20261109010102", False),
        ("https://www.example.com/logo.png", 200, "20261109010103", False),
    ]


def test_broken_index_lines_are_skipped_not_fatal():
    assert list(crawlindex.parse_index_lines("garbage\n\n{}\n")) == []


# --------------------------------------------------------------------------------------------------
# what is kept from the blocks
# --------------------------------------------------------------------------------------------------


def _page(url, status=200, html=True, timestamp="20261110000000"):
    return crawlindex.IndexLine(url=url, status=status, timestamp=timestamp, html=html)


def test_block_sample_keeps_home_pages_and_a_few_other_pages_per_registered_domain():
    lines = [
        _page("https://www.alpha.com/"),
        _page("https://blog.alpha.com/"),
        *[_page(f"https://www.alpha.com/page-{n}") for n in range(5)],
        _page("https://www.alpha.com/?ref=1"),
        _page("https://www.alpha.com/logo.png", html=False),
        _page("https://www.alpha.com/gone", status=404),
        _page("https://beta.org/only-page"),
        _page("http://203.0.113.9/"),
    ]
    rows = crawlindex.sample_block_pages(lines, deep_per_domain=2)
    alpha = [row for row in rows if "alpha.com" in row.url]
    assert sorted(row.url for row in alpha if row.kind == "root") == ["https://blog.alpha.com/", "https://www.alpha.com/"]
    deep = [row.url for row in alpha if row.kind == "deep"]
    assert len(deep) == 2 and all("logo" not in url and "gone" not in url for url in deep)
    assert {row.domain_pages for row in alpha} == {8}  # two home pages + five pages + one with a query
    assert [(row.url, row.kind, row.domain_pages) for row in rows if "beta" in row.url] == [
        ("https://beta.org/only-page", "deep", 1)
    ]
    assert not any("203.0.113.9" in row.url for row in rows)
    assert rows == crawlindex.sample_block_pages(list(reversed(lines)), deep_per_domain=2)


def test_sign_in_pages_come_from_ranked_domains_only_and_are_capped_per_domain():
    lines = [
        _page("https://www.alpha.com/login"),
        _page("https://www.alpha.com/login/"),
        _page("https://www.alpha.com/customer/account/login"),
        _page("https://www.alpha.com/users/sign_in"),
        _page("https://www.alpha.com/login?next=%2Fa"),
        _page("https://www.alpha.com/login?next=%2Fbb"),
        _page("https://www.alpha.com/about"),
        _page("https://accounts.alpha.com/signin", status=302, html=False),
        _page("https://www.alpha.com/reset", status=404),
        _page("https://www.alpha.com/login.pdf", html=False),
        _page("https://unranked.net/login"),
    ]
    rows = crawlindex.collect_signin_pages(
        lines, {"alpha.com": 12}, plain_per_domain=3, query_per_domain=1, redirect_per_domain=1
    )
    # the three shortest pages without a query, the shortest with one, and one redirect
    assert [(row.url, row.style, row.status, row.rank) for row in rows] == [
        ("https://accounts.alpha.com/signin", "signin", 302, 12),
        ("https://www.alpha.com/login", "signin", 200, 12),
        ("https://www.alpha.com/login/", "signin", 200, 12),
        ("https://www.alpha.com/login?next=%2Fa", "signin", 200, 12),
        ("https://www.alpha.com/users/sign_in", "signin", 200, 12),
    ]


def test_sign_in_pages_can_be_collected_from_a_long_stream_without_keeping_every_line():
    lines = (_page(f"https://www.alpha.com/login?next=%2Fpage{n:05d}") for n in range(5000))
    rows = crawlindex.collect_signin_pages(
        lines, {"alpha.com": 12}, plain_per_domain=3, query_per_domain=2, redirect_per_domain=1
    )
    assert [row.url for row in rows] == [
        "https://www.alpha.com/login?next=%2Fpage00000",
        "https://www.alpha.com/login?next=%2Fpage00001",
    ]
