"""Central configuration: the single source of truth for paths, seeds, thresholds and word lists."""

from __future__ import annotations

import os
from pathlib import Path

# One global random seed for splits, models and any sampling.
SEED: int = 42


def _project_root() -> Path:
    """Return the project root (the folder holding ``pyproject.toml``).

    The package is meant to be installed in editable mode (``pip install -e .``), so the root is two
    levels above ``src/phishguard``. ``PHISHGUARD_HOME`` overrides it for unusual layouts.
    """
    override = os.environ.get("PHISHGUARD_HOME")
    if override:
        return Path(override).resolve()
    return Path(__file__).resolve().parents[2]


# --------------------------------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------------------------------
PROJECT_ROOT: Path = _project_root()

DATA_DIR: Path = PROJECT_ROOT / "data"
RAW_DIR: Path = DATA_DIR / "raw"
PROCESSED_DIR: Path = DATA_DIR / "processed"
SOURCES_MD: Path = DATA_DIR / "SOURCES.md"

MODELS_DIR: Path = PROJECT_ROOT / "models"
MODEL_FILENAME: str = "phishguard_model.joblib"
METADATA_FILENAME: str = "metadata.json"

REPORTS_DIR: Path = PROJECT_ROOT / "reports"
FIGURES_DIR: Path = REPORTS_DIR / "figures"
DOCS_DIR: Path = PROJECT_ROOT / "docs"

# --------------------------------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------------------------------
# Longest URL the detector analyses. Longer input is rejected with a clear error instead of analysed.
MAX_URL_LENGTH: int = 8192

# URI schemes that are not web addresses. They are rejected: only http(s) URLs, or a host/path typed
# without a scheme, can be analysed.
NON_WEB_SCHEMES: frozenset[str] = frozenset(
    {
        "about", "android-app", "bitcoin", "blob", "callto", "chrome", "chrome-extension", "cid", "data",
        "edge", "file", "ftp", "geo", "git", "gopher", "intent", "irc", "javascript", "ldap", "magnet",
        "mailto", "market", "mid", "moz-extension", "news", "resource", "sftp", "skype", "smb", "sms",
        "ssh", "tel", "telnet", "urn", "vbscript", "view-source", "whatsapp", "ws", "wss",
    }
)

# --------------------------------------------------------------------------------------------------
# Data sources (the only URLs this project ever downloads)
# --------------------------------------------------------------------------------------------------
USER_AGENT: str = "dataset-downloader/1.1"  # generic on purpose: no project or user name leaves this PC
DOWNLOAD_TIMEOUT_S: int = 180

# Sources added in v1.1, each pinned to one immutable snapshot (list ID or commit).
TRANCO_LIST_ID: str = "JZYLY"  # top 1M pay-level domains, 2 November to 1 December 2026
PHISHING_DATABASE_COMMIT: str = "12a20bf8dd2b7e78d9d38fc12b3e5c970f79d1a7"  # 2 October 2026
APPLE_PMR_COMMIT: str = "d21740609294a398b5d11f9bd607dcdc17085a9d"  # 30 November 2026

# Common Crawl URL index. Only the static index files of this one crawl can be read (range requests),
# and only by the one-time snapshot builder; a normal build uses the snapshot bundled in `bundled/`.
CRAWL_ID: str = "CC-MAIN-2026-47"  # crawl of 6 to 19 November 2026
CRAWL_INDEX_URL: str = f"https://data.commoncrawl.org/cc-index/collections/{CRAWL_ID}/indexes/"
CRAWL_BLOCK_TABLE: str = "cluster.idx"
CRAWL_BLOCK_TABLE_SHA256: str = "da44edc02f8e026a6f3a23839ab4588f97355b1eea414e3324fb6854f4219b63"
CRAWL_DIR: Path = RAW_DIR / "commoncrawl" / CRAWL_ID
CRAWL_TERMS_URL: str = "https://commoncrawl.org/terms-of-use"
CRAWL_SNAPSHOT_DATE: str = "2026-12-02"  # the day the index blocks were read
BUNDLED_DIR: Path = PROJECT_ROOT / "bundled"

# v1.2 reads a second crawl, and only for evaluation data: the fresh hold-out of v1.2 and the set of
# internationalised names come from October, so that no evaluation page is taken from the crawl
# that the training additions use (November, above). Every crawl that may be read is pinned here by
# the SHA-256 of its block table.
HOLDOUT_V12_CRAWL_ID: str = "CC-MAIN-2026-43"  # crawl of 5 to 18 October 2026
CRAWL_BLOCK_TABLES: dict[str, str] = {
    CRAWL_ID: CRAWL_BLOCK_TABLE_SHA256,
    HOLDOUT_V12_CRAWL_ID: "5be2d43599aa978d252433007bf7843aae4d241584500e7d1cd1ccff71fe33fb",
}
CRAWL_SNAPSHOT_DATE_V12: str = "2026-12-03"  # the day the v1.2 index blocks were read

# v1.3 reads a third crawl, again for evaluation data only: the fresh hold-out of v1.3 takes its
# legitimate pages from September, so that it shares no crawl with the training additions (November)
# or with the hold-out of v1.2 (October), which is validation data in v1.3.
HOLDOUT_V13_CRAWL_ID: str = "CC-MAIN-2026-39"  # crawl of 4 to 17 September 2026
CRAWL_BLOCK_TABLES[HOLDOUT_V13_CRAWL_ID] = "8c64198308c824807805fd2cf09bf3d603531044c230e32a335afa4fda94ea41"
CRAWL_SNAPSHOT_DATE_V13: str = "2026-12-03"  # the day the v1.3 index blocks were read
# A second crawl for training data (v1.3): every legitimate long-tail page came from November so far.
# Random index blocks of August give the training additions pages of another month; whether that
# helps on a third month is measured on the hold-out of v1.2 (October) in Phase B.
TRAINING_V13_CRAWL_ID: str = "CC-MAIN-2026-34"  # crawl of 7 to 20 August 2026
CRAWL_BLOCK_TABLES[TRAINING_V13_CRAWL_ID] = "f8652b677da7acc50aed750aebac3388310382240bd604799db520390932d00b"

# v1.4 reads the crawl of December 2026, for evaluation data only: it is later than everything that any
# model of this project has learned from (amendment 1 of docs/BRIEF_V1_4.md).
HOLDOUT_DECEMBER_CRAWL_ID: str = "CC-MAIN-2026-51"  # crawl of 1 to 14 December 2026
CRAWL_BLOCK_TABLES[HOLDOUT_DECEMBER_CRAWL_ID] = "6e58ab92114192adb2668d6781dc7c91f4d3180d44532ba31bc5aaab58fb4f34"
CRAWL_SNAPSHOT_DATE_V14: str = "2026-12-21"  # the day the v1.4 index blocks were read

# v1.7: the crawl of July 2026. Read only for the names it fetched under the distrusted endings (phase A2 of
# v1.7); no table takes pages of it.
KNOWN_V17_CRAWL_ID: str = "CC-MAIN-2026-30"  # crawl of July 2026
CRAWL_BLOCK_TABLES[KNOWN_V17_CRAWL_ID] = "b73f1413b58abffc9ee1826b281fb3acff3b7de487a28c920d313f6978b6fd51"


def crawl_index_url(crawl_id: str) -> str:
    """Address of the static index files of a pinned crawl. Any other crawl is refused."""
    if crawl_id not in CRAWL_BLOCK_TABLES:
        raise ValueError(f"{crawl_id!r} is not a pinned crawl (pinned: {', '.join(CRAWL_BLOCK_TABLES)})")
    return f"https://data.commoncrawl.org/cc-index/collections/{crawl_id}/indexes/"


def crawl_dir(crawl_id: str) -> Path:
    """Folder of the downloaded index files of a pinned crawl: its block table and its block cache."""
    crawl_index_url(crawl_id)  # refuses a crawl that is not pinned
    return RAW_DIR / "commoncrawl" / crawl_id


# Files written once by scripts/build_crawl_snapshot_v12.py and shipped with the project. October:
# the legitimate pool of the fresh hold-out of v1.2 and the pool of the internationalised-name set.
# November: the long-tail training pool (index blocks that v1.1 did not read) and internationalised
# names for training.
BUNDLED_RANDOM_PAGES_OCTOBER: str = f"commoncrawl_{HOLDOUT_V12_CRAWL_ID}_random_pages.csv.gz"
BUNDLED_IDN_PAGES_OCTOBER: str = f"commoncrawl_{HOLDOUT_V12_CRAWL_ID}_idn_pages.csv.gz"
BUNDLED_RANDOM_PAGES_V12: str = f"commoncrawl_{CRAWL_ID}_random_pages_v12.csv.gz"
BUNDLED_IDN_PAGES: str = f"commoncrawl_{CRAWL_ID}_idn_pages.csv.gz"
BUNDLED_FILES_V12: dict[str, str] = {
    BUNDLED_RANDOM_PAGES_OCTOBER: "243a964d2a4782a1b89c8beb164487a7692af27bc475f3d1103b7be413f14fc2",
    BUNDLED_IDN_PAGES_OCTOBER: "a18fb9e0e548a8e6d4422d7f29a30259802ef265aa179789cc95045f2d634f88",
    BUNDLED_RANDOM_PAGES_V12: "003732a63b4d89d08c2c97c0c050abebff8adc98209562bddc57bc7d23b50613",
    BUNDLED_IDN_PAGES: "393b4f9fe8567dae6b1b91f0c656a819d0dd0879d43fc2e5e31d2f9c838a5cff",
}

# Files written once by scripts/build_crawl_snapshot_v13.py and shipped with the project. September:
# the legitimate pool of the fresh hold-out of v1.3. November: more random index blocks, which
# neither v1.1 nor v1.2 read, for the training additions of v1.3. August: random index blocks of a
# second month, for the same additions.
BUNDLED_RANDOM_PAGES_SEPTEMBER: str = f"commoncrawl_{HOLDOUT_V13_CRAWL_ID}_random_pages.csv.gz"
BUNDLED_RANDOM_PAGES_V13: str = f"commoncrawl_{CRAWL_ID}_random_pages_v13.csv.gz"
BUNDLED_RANDOM_PAGES_AUGUST: str = f"commoncrawl_{TRAINING_V13_CRAWL_ID}_random_pages.csv.gz"
BUNDLED_FILES_V13: dict[str, str] = {
    BUNDLED_RANDOM_PAGES_SEPTEMBER: "175036926445b442074d0e8c6b4a425cb42530d8cf37e07fc00f4928b705b73a",
    BUNDLED_RANDOM_PAGES_V13: "e05b3e13c6bbdcb7712cdc858fe8267cf150f2223469e7b0971d6543cf3d8e4f",
    BUNDLED_RANDOM_PAGES_AUGUST: "ecb29602b20849727534731b5b948c9cf7d815dc72f13f3f049d7cd3e07079b4",
}

# File written once by scripts/build_crawl_snapshot_v14.py and shipped with the project: the legitimate
# pool of the December set of v1.4.
BUNDLED_RANDOM_PAGES_DECEMBER: str = f"commoncrawl_{HOLDOUT_DECEMBER_CRAWL_ID}_random_pages.csv.gz"
BUNDLED_FILES_V14: dict[str, str] = {
    BUNDLED_RANDOM_PAGES_DECEMBER: "ea16fd7be4a64a1f86f15431006fb95bb7a84c23c1adaddebf70e49e8da8c597",
}

# Files written once for v1.5 and shipped with the project. December: 800 more random index blocks, which
# v1.4 did not read (the legitimate pool of E), and home pages under sold endings (S), both by
# scripts/build_crawl_snapshot_v15.py. The warning list of CERT Polska has no address for a past state, so
# its hosts with the day of listing are kept here (scripts/build_certpl_snapshot.py): evaluation data only.
CRAWL_SNAPSHOT_DATE_V15: str = "2026-12-22"
BUNDLED_RANDOM_PAGES_V15: str = f"commoncrawl_{HOLDOUT_DECEMBER_CRAWL_ID}_random_pages_v15.csv.gz"
BUNDLED_SOLD_ENDINGS_V15: str = f"commoncrawl_{HOLDOUT_DECEMBER_CRAWL_ID}_sold_endings.csv.gz"
BUNDLED_CERT_POLSKA: str = "cert_polska_warning_list_2026-12-22.csv.gz"
BUNDLED_FILES_V15: dict[str, str] = {
    BUNDLED_RANDOM_PAGES_V15: "18d9a5444bb3b92f04ab757de07ff4e438873f584b66bf240ab89681c4b4b278",
    BUNDLED_SOLD_ENDINGS_V15: "72a2432d0b52a4cd422ff3203d0a75f038f391cb3ac0097519cea4f04b55a092",
    BUNDLED_CERT_POLSKA: "58e85139b9b8a03297b1e1c791410e3fe3829bc024bc7e48c445bec45b22c110",
}

# Files written once for v1.6 by scripts/build_crawl_snapshot_v16.py and shipped with the project: 800 more random
# December blocks that no version has read, and sites under config.DISTRUSTED_ENDINGS that both the October and
# the December crawl have seen. By scripts/build_crawl_training_v16.py: more such sites under the endings that phishing
# uses most, meant for training only (no released model was trained on them, decision D-139).
CRAWL_SNAPSHOT_DATE_V16: str = "2026-12-22"
BUNDLED_RANDOM_PAGES_V16: str = f"commoncrawl_{HOLDOUT_DECEMBER_CRAWL_ID}_random_pages_v16.csv.gz"
BUNDLED_DISTRUSTED_V16: str = "commoncrawl_distrusted_endings_v16.csv.gz"
BUNDLED_DISTRUSTED_MORE_V16: str = "commoncrawl_distrusted_endings_more_v16.csv.gz"
BUNDLED_FILES_V16: dict[str, str] = {
    BUNDLED_RANDOM_PAGES_V16: "7f0411770f61c9368cfdd832c95c440a47fedc20f07634e1caa9e44ee25a4b9f",
    BUNDLED_DISTRUSTED_V16: "ae34390205236a49f4b982b0f572441ebf655eea60bbdac2afbe53a3ad95d098",
    BUNDLED_DISTRUSTED_MORE_V16: "b458d2c1327ad3602f88c2bb34a3a677d53c642b331234f7dd9bbc2f6aa49eb5",
}

# v1.7: the December material of set G (scripts/build_crawl_snapshot_v17.py), read on 2026-12-22
BUNDLED_RANDOM_PAGES_V17: str = f"commoncrawl_{HOLDOUT_DECEMBER_CRAWL_ID}_random_pages_v17.csv.gz"
BUNDLED_DISTRUSTED_V17: str = "commoncrawl_distrusted_endings_v17.csv.gz"
BUNDLED_FILES_V17: dict[str, str] = {
    BUNDLED_RANDOM_PAGES_V17: "7ca82e52dd4c0106ac4eb6420ff15fd94db194066e32054f8265de47d126882d",
    BUNDLED_DISTRUSTED_V17: "f6c62b41083cfa4749d60c40cb18abb5d2e14cc637e5503c754263de9dcf001d",
}

# Files written once by scripts/build_crawl_snapshot.py and shipped with the project, so that a
# rebuild never repeats the index queries. Each is checked against its SHA-256 before use.
BUNDLED_RANDOM_PAGES: str = f"commoncrawl_{CRAWL_ID}_random_pages.csv.gz"
BUNDLED_SIGNIN_PAGES: str = f"commoncrawl_{CRAWL_ID}_signin_pages.csv.gz"
BUNDLED_FILES: dict[str, str] = {
    BUNDLED_RANDOM_PAGES: "68d345b00a1a6e9761a4cf70fa73d4589089d903e041428cabdf130acd6c2c79",
    BUNDLED_SIGNIN_PAGES: "e9fca777fceb8aa9a029c9de78d7e1d80a5891b84e318ef7179d96b3d5428f72",
}

# Domain reputation (reputation.py): the top of the pinned Tranco list, written to data/reference/ by
# `phishguard data` and checked against this SHA-256 whenever it is loaded. Beyond the top 100,000
# v1.0 has no false-alarm problem (docs/EVALUATION.md 10.1), and a credit there would only cost recall.
REFERENCE_TOP: int = 100_000
REFERENCE_DIR: Path = DATA_DIR / "reference"
REFERENCE_PATH: Path = REFERENCE_DIR / f"popular_domains_tranco_{TRANCO_LIST_ID}_top{REFERENCE_TOP}.txt"
REFERENCE_SHA256: str = "29bce3b2a542a55c2391ac08d28bdad1553ff712f23f545731cc8b863da0840e"
POPULARITY_TIERS: tuple[tuple[int, str], ...] = ((1_000, "1k"), (10_000, "10k"), (100_000, "100k"))

# The three splits of v1.0. v1.1 adds rows next to train.csv, never inside it; a test compares.
V10_SPLIT_SHA256: dict[str, str] = {
    "train": "0dcb42c6d31b941b259d331d8a94b102aadebe757cc86f8234028af0b59308e8",
    "validation": "814409bf3fc81e58844e7e1ad926d21d7d2e831c2e5490cbd440cc1d8f3eda99",
    "test": "5b1b0f369bd20c0d15b46354143e8233fb4cdbc4ab63e59fe2b47106ec7fdf42",
}

# Training additions of v1.1 (additions.py): legitimate sign-in-style URLs of well-known sites.
ADDITIONS_MAX_RANK: int = 100_000  # "well-known" = registered domain in the Tranco top 100,000
ADDITIONS_PER_DOMAIN: int = 4
ADDITIONS_MAX_PATH_SHARE: float = 0.10  # no single path (such as /login) above this share of the rows
ADDITIONS_MAX_URL_LENGTH: int = 200

# Long-tail training additions of v1.2 (longtail.py): crawled pages of small sites and recent phishing.
# A legitimate page counts only if its site shows at least this many crawled pages in its index block
# (the rule of the hold-outs); None = as many home pages as the pool gives.
LONGTAIL_MIN_PAGES: int = 5
LONGTAIL_MAX_HOME_PAGES: int | None = None
# The home-page rule takes one page per site and prefers the main host, so hosts such as
# shop.example.de are rare among the legitimate rows and common among phishing. Up to this many
# further home pages per chosen site come from its other hosts (decision D-073); 0 = none.
LONGTAIL_SUBDOMAIN_PAGES_PER_SITE: int = 3

# Fresh hold-out set of v1.1 (holdout.py). Frozen: once HOLDOUT_SHA256 is set, a rebuild that gives a
# different file stops with an error instead of silently changing the evaluation data.
HOLDOUT_ROWS: int = 12_000
HOLDOUT_PHISHING_PER_SITE: int = 3  # a site = registered domain, or one customer of a hosting platform
HOLDOUT_NEWS_PER_DOMAIN: int = 3
HOLDOUT_MIN_SITE_PAGES: int = 5  # a crawled home page counts only if its site shows this many pages
HOLDOUT_SHA256: str = "cebde1c5572b7fae86a64ccb407e52dff668307058ff4dedaed3643f156bda6b"  # frozen 2026-12-02

# Fresh hold-out set of v1.2 (holdout.prepare_holdout_v12), built by the same rules from sources that
# play no part in training v1.2. The hold-out above was scored and analysed in v1.1; in v1.2 it is
# validation data (the "long-tail validation set") and this one is the first look.
HOLDOUT_V12_ROWS: int = 12_000
HOLDOUT_V12_SHA256: str = "add55e9cc2d715f849655fbf59f8a36550d7bb596e6ed6a48914ccbb6ceac493"  # frozen 2026-12-03

# Fresh hold-out set of v1.3 (holdout.prepare_holdout_v13), the same rules once more, from material
# that nothing else uses. The hold-out of v1.2 was scored and analysed in v1.2; in v1.3 it is the
# second long-tail validation set and this one is the first look.
HOLDOUT_V13_ROWS: int = 12_000
HOLDOUT_V13_SHA256: str = "804facb053485ca8db24548390b5966b4f5740c4c502009989afeb607078b6c7"  # frozen 2026-12-03

# The first hold-out of v1.4 (holdout_v14.py).
HOLDOUT_V14_SHA256: str = "d68c06c286fdf5fae4f2503787f8b68179e272ea2f490d0f560861f16bf7ab3e"  # frozen 2026-12-20

# The December set of v1.4 (holdout_december.py): crawled pages in the numbers of the hold-outs above, no
# news, and as much phishing as the unused domains of the December list allow. The first hold-out of v1.4
# (holdout_v14.py) shares its crawl month and most of its phishing list with the training additions.
HOLDOUT_DECEMBER_HOME_PAGES: int = 6_111
HOLDOUT_DECEMBER_OTHER_PAGES: int = 180
HOLDOUT_DECEMBER_MAX_PHISHING: int = 4_432  # what a hold-out of 12,000 rows has
HOLDOUT_DECEMBER_SHA256: str = "c6d5e45ff9af9a38d01b0716df78fafb3e4dd89148f9a0a9cef9c9e18b84677c"  # frozen 2026-12-22

# Legitimate pages of August for the thresholds of v1.4 (months.py): validation data, never fitted on.
LONGTAIL_AUGUST_HOME_PAGES: int = 6_111
LONGTAIL_AUGUST_OTHER_PAGES: int = 180
LONGTAIL_AUGUST_SHA256: str = "46da9268655afd9f8eb344c2c3927508d161b11c35a2a2063a1be38e12c365bd"  # frozen 2026-12-22

# The evaluation sets of v1.5 (holdout_v15.py), docs/BRIEF_V1_5.md, section 3. E: phishing that CERT Polska
# first listed from HOLDOUT_V15_FROM on, and pages of December blocks that no set has read. S: sites and
# phishing under endings that are sold as domain names. M: domains that MetaMask added after 30 November.
HOLDOUT_V15_FROM: str = "2026-12-01"
HOLDOUT_V15_PHISHING: int = 4_432
HOLDOUT_V15_HOME_PAGES: int = 6_111
HOLDOUT_V15_OTHER_PAGES: int = 180
HOLDOUT_V15_SHA256: str = "1f9e5b26435c4c9a8ece1f30f7f079674051e2c438437b2a875d22021b1cad66"  # frozen 2026-12-22
SOLD_ENDINGS_V15_SHA256: str = "8182cbb41a41d25789634acc7b18fe8c1a1e17c30a8e5442c3199802b7a6a7db"  # frozen 2026-12-22
METAMASK_DECEMBER_V15_ROWS: int = 2_000
METAMASK_DECEMBER_V15_SHA256: str = "b2e2d5c6e9a530f0ec97a52f647af4c64dd86fe3cb34fbd43bc34e42234b815e"  # frozen 2026-12-22

# Training additions of v1.5 (additions_v15.py): phishing domains of MetaMask's list, state of 30 November.
ADDITIONS_V15_ROWS: int = 15_000
ADDITIONS_V15_SHA256: str = "6fed486eb9d71772191a6c14fc3adbce8c75a2e5a63849544790dd2d8c1c9061"  # frozen 2026-12-22

# The evaluation sets of v1.6 (holdout_v16.py), docs/BRIEF_V1_6.md, section 3. F: December domains of CERT Polska that
# set E of v1.5 did not take, in the numbers of E, so that the two compare; the domains that are left over stay unread,
# a reserve for a later release. N: ordinary sites under DISTRUSTED_ENDINGS that two crawls have seen. L: invented
# lure names made from names among the LURE_NAMES_V16_TOP most visited domains, bare and with real ordinary pages.
# F's pages come from random blocks that leave out the blocks read for N, so it holds too few ordinary pages under those
# endings (2.5%, E 4.4%): its rate of false alarms is not that of the crawl (decision D-138).
HOLDOUT_V16_PHISHING: int = 4_432
HOLDOUT_V16_HOME_PAGES: int = 6_111
HOLDOUT_V16_OTHER_PAGES: int = 180
HOLDOUT_V16_SHA256: str = "3836dfc5552e1591d927814956db968a7d8c424c9ef284bf905e07b2cb08e126"  # frozen 2026-12-22
DISTRUSTED_SITES_V16_SHA256: str = "8c02aa2b1ea44fe4c548873100852cc36b1cb27be033a2c540d2cd5fce4fba91"  # frozen 2026-12-22
LURE_NAMES_V16_TOP: int = 10_000
LURE_NAMES_V16_PER_KIND: int = 60
LURE_NAMES_V16_SHA256: str = "36a803e61e7040f96db82ed23003647bd12fe7205c6c845cbb9c54f3aa488d15"  # frozen 2026-12-22

# Training additions that were built for v1.6 and dropped (additions_v16.py, decision D-139; no released model has seen
# them, scripts/compare_additions_v16.py repeats the trials), all under DISTRUSTED_ENDINGS. An ending gets as many ordinary sites as
# its share among crawled sites calls for, and at least SITES_AT_LEAST; listed phishing domains until there are as many
# for an ordinary one as in v1.5, and at most LISTED_AT_MOST; and OTHER_ALPHABETS sites named in other alphabets. "cn"
# gets no listed domains: it is the commonest of these endings (0.6% of all crawled sites), 1.5 treated its ordinary
# sites well, and in a trial with listed domains 19% of them came out High instead of 3%.
ADDITIONS_V16_SITES_AT_LEAST: int = 50
ADDITIONS_V16_LISTED_AT_MOST: int = 1_000
ADDITIONS_V16_NOT_LISTED: tuple[str, ...] = ("cn",)
ADDITIONS_V16_OTHER_ALPHABETS: int = 5
ADDITIONS_V16_SHA256: str = "51c8837c0c1dd634103a910e617cfce781245664f8ffc5b9c987143a1936c986"  # frozen 2026-12-22

# The training additions of v1.1 (additions.py) and v1.2 (longtail.py) are frozen as well since v1.3
# (decision D-096): a build that gives other rows stops with an error. Their selection reads lists
# and, until v1.3, live feature values; the fresh-copy check of v1.3 found that a change in what a
# feature means had silently changed 70 training rows of v1.2 in a rebuilt copy. A release that
# wants other additions adds a table of its own next to these.
ADDITIONS_SHA256: str = "4a23d10aa15640da0f0233d4d36de55a9c891cdfc6444b7c331839a9abcc3965"  # as trained on since v1.1
ADDITIONS_V12_SHA256: str = "73d04cbcc7a76e80a59b9a7f3308e9f749d54fa17fde3aaf888f4824033627b3"  # as trained on since v1.2

# GDELT daily event files used as a pool of legitimate deep URLs (news articles), spread over 2023.
GDELT_DAYS: tuple[str, ...] = ("20230214", "20230418", "20230620", "20230817", "20231010", "20231212")
GDELT_SHA256: dict[str, str | None] = {
    "20230214": "554b0c2b9f6400e29a5c8cc370b5220ab89379d8bc157f82278ac7c7bf4de229",
    "20230418": "f2897e80db518eacd223a58ae24de31945481e336408c267890aab29ff24733e",
    "20230620": "ba6b977bd5bc5fba09de59bfa8af7bd717c2f4e2028277b4828b61ea477591c8",
    "20230817": "3977b4b9083231c7f2c8a172de7ccbff064cc87162d014228440111264527a83",
    "20231010": "8b1325a7b5384bdd95e170b2da94800c9b692cf4c87da12235935c94e626b0c2",
    "20231212": "7b10e1fd7c200f32a18aa1ba2e837a9cb38fc41dab6bce0fafb72998f194e455",
}

# Two GDELT days of 2026: legitimate news URLs for the fresh hold-out set of v1.1, three years after
# the training pool above.
GDELT_HOLDOUT_DAYS: tuple[str, ...] = ("20260512", "20260915")
GDELT_HOLDOUT_SHA256: dict[str, str] = {
    "20260512": "7cf500c2cd89ae33cdc9c68df2dbba51ff9fd75e63586b85a5f8a2e678d1a2e2",
    "20260915": "5d482557a4fbc49a7e8baa224eaac7a5a233d8b4e5294f7e7726838a9f768866",
}

# Sources added in v1.2, all three for the fresh hold-out of v1.2 only.
# Two more GDELT days of 2026 that nothing else uses.
GDELT_HOLDOUT_V12_DAYS: tuple[str, ...] = ("20260714", "20261110")
GDELT_HOLDOUT_V12_SHA256: dict[str, str] = {
    "20260714": "972e26078b0c760df9f545665403cee1def8a39ef21ee1b1e44a8a1295434092",
    "20261110": "d33a4e5d29b1c150a365d4def42c67dec9106a9a44b8d5d92fff3eded2613ac7",
}
# Phishing.Database holds two lists of active links at the pinned commit. `phishing-links-ACTIVE.txt`
# (the file v1.1 used, "phishing_database" below) was last changed on 22 December 2025. After that
# the project updated this file, until its last commit of 2 October 2026. The hold-out of v1.2 takes
# phishing only from registered domains that this file lists and the older one does not.
PHISHING_DATABASE_NEWER_PATH: str = "phishing-links-ACTIVE/phishing-links-ACTIVE1.txt"
# The same list at its state of 21 December 2026 (its file last changed on 19 December): v1.4 takes the
# phishing of its December set from it, and nothing else.
PHISHING_DATABASE_DECEMBER_COMMIT: str = "93ad4b2b2be2b8fac03428b7734c422b2c1ae331"
# Sources added in v1.3, for the fresh hold-out of v1.3 only: GDELT days of 2026 that nothing else uses.
# Two days gave 610 news articles on unused domains where the set needs 1,277 (most news domains are
# in an earlier table by now), so four more Tuesdays of 2026 were added before the set was frozen.
GDELT_HOLDOUT_V13_DAYS: tuple[str, ...] = ("20260421", "20260616", "20260818", "20260922", "20261013", "20261124")
GDELT_HOLDOUT_V13_SHA256: dict[str, str] = {
    "20260421": "437cae1834ec9e695bad5d2abec0ea302c84a8efbf0b7e826623b5b6e39656a8",
    "20260616": "f59ba911e2424a1ab27d99562d58574358145ccc75d9048ccd769cf1aad83574",
    "20260818": "05fcda4e24996bde0bba7e53e692be2f3fbffc35051dfbf3ecb16105e5240e57",
    "20260922": "0e665b737741e68079249d322cf49629ebd3a80117c06f1723db9d7c3707b663",
    "20261013": "c9bf9b477e131748fa5be3d61a251a119de0c2edf00c43f301306c7918014d13",
    "20261124": "2da6b26e15e848bd820879b26dda28c2017197cc749f41980eeb4821034d9998",
}

# Sources added in v1.5: the block list of MetaMask at two states. The first is a pool of training
# additions; of the second only the domains that it added are read, as evaluation data.
METAMASK_COMMIT: str = "50556366f8a8024b6b70acb14bca91f3be8c151b"  # 30 November 2026
METAMASK_DECEMBER_COMMIT: str = "6bfc7ff50226838053d068465c57e59d012e8a40"  # 22 December 2026

DATA_SOURCES: tuple[dict[str, str | None], ...] = (
    {
        "key": "phiusiil",
        "kind": "phiusiil",
        "title": "PhiUSIIL Phishing URL Dataset (UCI Machine Learning Repository, id 967)",
        "url": "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        "filename": "phiusiil_phishing_url_dataset.zip",
        "sha256": "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a",
        "licence": "CC BY 4.0",
        "licence_url": "https://creativecommons.org/licenses/by/4.0/legalcode",
        "page_url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        "citation": (
            "Prasad, A. & Chandra, S. (2024). PhiUSIIL: A diverse security profile empowered phishing URL "
            "detection framework based on similarity index and incremental learning. Computers & Security, "
            "103545. https://doi.org/10.1016/j.cose.2023.103545"
        ),
    },
    {
        "key": "mendeley",
        "kind": "mendeley",
        "title": "Web page phishing detection, dataset_B_05_2020 (Mendeley Data, version 3)",
        "url": (
            "https://data.mendeley.com/public-files/datasets/c2gw7fy2j4/files/"
            "575316f4-ee1d-453e-a04f-7b950915b61b/file_downloaded"
        ),
        "filename": "mendeley_web_page_phishing_dataset_B_05_2020.csv",
        "sha256": "21093e2902e5441c86a6daf95e86e7c332046e477fdf109a579d7bd81e586d6c",
        "licence": "CC BY 4.0",
        "licence_url": "https://creativecommons.org/licenses/by/4.0",
        "page_url": "https://data.mendeley.com/datasets/c2gw7fy2j4/3",
        "citation": (
            "Hannousse, A. & Yahiouche, S. (2021). Web page phishing detection. Mendeley Data, V3. "
            "https://doi.org/10.17632/c2gw7fy2j4.3 (article: https://doi.org/10.1016/j.engappai.2021.104347)"
        ),
    },
    *(
        {
            "key": f"gdelt_{day}",
            "kind": "gdelt_events",
            "title": f"GDELT 1.0 Event Database, daily export {day[:4]}-{day[4:6]}-{day[6:]}",
            "url": f"https://data.gdeltproject.org/events/{day}.export.CSV.zip",
            "filename": f"gdelt_{day}.export.CSV.zip",
            "sha256": GDELT_SHA256[day],
            "licence": "GDELT Terms of Use: unlimited and unrestricted use, citation required",
            "licence_url": "https://www.gdeltproject.org/about.html#termsofuse",
            "page_url": "https://www.gdeltproject.org/data.html#rawdatafiles",
            "citation": "The GDELT Project, https://www.gdeltproject.org/",
        }
        for day in GDELT_DAYS
    ),
    *(
        {
            "key": f"gdelt_{day}",
            "kind": "gdelt_holdout",  # never part of the training pool: read only for the fresh hold-out
            "title": f"GDELT 1.0 Event Database, daily export {day[:4]}-{day[4:6]}-{day[6:]} (hold-out only)",
            "url": f"https://data.gdeltproject.org/events/{day}.export.CSV.zip",
            "filename": f"gdelt_{day}.export.CSV.zip",
            "sha256": GDELT_HOLDOUT_SHA256[day],
            "licence": "GDELT Terms of Use: unlimited and unrestricted use, citation required",
            "licence_url": "https://www.gdeltproject.org/about.html#termsofuse",
            "page_url": "https://www.gdeltproject.org/data.html#rawdatafiles",
            "citation": "The GDELT Project, https://www.gdeltproject.org/",
        }
        for day in GDELT_HOLDOUT_DAYS
    ),
    {
        "key": "tranco",
        "kind": "tranco",
        "title": f"Tranco top-sites list {TRANCO_LIST_ID} (top 1M pay-level domains, 2026-11-02 to 2026-12-01)",
        "url": f"https://tranco-list.eu/download_daily/{TRANCO_LIST_ID}",
        "filename": f"tranco_{TRANCO_LIST_ID}.zip",
        "sha256": "d84f48ff56b914b7029f5d5031ba9c6bce9f7d4593ed4836df6f2d47a7552680",
        "licence": (
            "Tranco: free of charge, citation requested; aggregates Cisco Umbrella (free of charge), Majestic "
            "(CC BY 3.0), Chrome UX Report (CC BY-SA 4.0), Cloudflare Radar (CC BY-NC 4.0) and Farsight"
        ),
        "licence_url": "https://tranco-list.eu/",
        "page_url": f"https://tranco-list.eu/list/{TRANCO_LIST_ID}/1000000",
        "citation": (
            "Le Pochat, V., Van Goethem, T., Tajalizadehkhoob, S., Korczynski, M. & Joosen, W. (2019). Tranco: "
            "A Research-Oriented Top Sites Ranking Hardened Against Manipulation. NDSS 2019. "
            "https://doi.org/10.14722/ndss.2019.23386"
        ),
    },
    {
        "key": "phishing_database",
        "kind": "phishing_links",
        "title": "Phishing.Database, active phishing links, the older file (commit of 2026-10-02; file last changed 2025-12-22)",
        "url": (
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
            f"{PHISHING_DATABASE_COMMIT}/phishing-links-ACTIVE.txt"
        ),
        "filename": f"phishing_database_links_active_{PHISHING_DATABASE_COMMIT[:8]}.txt",
        "sha256": "be4a179b3ac92b7135595b459c2c9867fe681c12209489dd99517db8407a67c6",
        "licence": "MIT",
        "licence_url": (
            f"https://github.com/Phishing-Database/Phishing.Database/blob/{PHISHING_DATABASE_COMMIT}/LICENSE"
        ),
        "page_url": "https://github.com/Phishing-Database/Phishing.Database",
        "citation": (
            "Phishing.Database, Mitchell Krog and Nissar Chababy, "
            f"https://github.com/Phishing-Database/Phishing.Database (commit {PHISHING_DATABASE_COMMIT[:8]})"
        ),
    },
    {
        "key": "apple_change_password",
        "kind": "change_password_urls",
        "title": "Apple password-manager-resources, change-password URLs (snapshot of 2026-11-30)",
        "url": (
            "https://raw.githubusercontent.com/apple/password-manager-resources/"
            f"{APPLE_PMR_COMMIT}/quirks/change-password-URLs.json"
        ),
        "filename": f"apple_change_password_urls_{APPLE_PMR_COMMIT[:8]}.json",
        "sha256": "e567fecad12efe17363f7e32e18b9b7a53990a6d811c132c36f800e4084681fc",
        "licence": "MIT",
        "licence_url": f"https://github.com/apple/password-manager-resources/blob/{APPLE_PMR_COMMIT}/LICENSE.md",
        "page_url": "https://github.com/apple/password-manager-resources",
        "citation": (
            "Apple Inc. and contributors, password-manager-resources, "
            f"https://github.com/apple/password-manager-resources (commit {APPLE_PMR_COMMIT[:8]})"
        ),
    },
    {
        "key": "phishing_database_newer",
        "kind": "phishing_links_newer",  # never part of a training pool: read only for the hold-out of v1.2
        "title": "Phishing.Database, active phishing links, the list kept up to date until 2026-10-02",
        "url": (
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
            f"{PHISHING_DATABASE_COMMIT}/{PHISHING_DATABASE_NEWER_PATH}"
        ),
        "filename": f"phishing_database_links_active1_{PHISHING_DATABASE_COMMIT[:8]}.txt",
        "sha256": "19d67cf60f53fa07906dd7c193bd8b1da970cec104631f5e1e91503340ca5367",
        "licence": "MIT",
        "licence_url": (
            f"https://github.com/Phishing-Database/Phishing.Database/blob/{PHISHING_DATABASE_COMMIT}/LICENSE"
        ),
        "page_url": "https://github.com/Phishing-Database/Phishing.Database",
        "citation": (
            "Phishing.Database, Mitchell Krog and Nissar Chababy, "
            f"https://github.com/Phishing-Database/Phishing.Database (commit {PHISHING_DATABASE_COMMIT[:8]})"
        ),
    },
    *(
        {
            "key": f"gdelt_{day}",
            "kind": "gdelt_holdout_v12",  # never part of a training pool: read only for the hold-out of v1.2
            "title": f"GDELT 1.0 Event Database, daily export {day[:4]}-{day[4:6]}-{day[6:]} (hold-out of v1.2 only)",
            "url": f"https://data.gdeltproject.org/events/{day}.export.CSV.zip",
            "filename": f"gdelt_{day}.export.CSV.zip",
            "sha256": GDELT_HOLDOUT_V12_SHA256[day],
            "licence": "GDELT Terms of Use: unlimited and unrestricted use, citation required",
            "licence_url": "https://www.gdeltproject.org/about.html#termsofuse",
            "page_url": "https://www.gdeltproject.org/data.html#rawdatafiles",
            "citation": "The GDELT Project, https://www.gdeltproject.org/",
        }
        for day in GDELT_HOLDOUT_V12_DAYS
    ),
    *(
        {
            "key": f"gdelt_{day}",
            "kind": "gdelt_holdout_v13",  # never part of a training pool: read only for the hold-out of v1.3
            "title": f"GDELT 1.0 Event Database, daily export {day[:4]}-{day[4:6]}-{day[6:]} (hold-out of v1.3 only)",
            "url": f"https://data.gdeltproject.org/events/{day}.export.CSV.zip",
            "filename": f"gdelt_{day}.export.CSV.zip",
            "sha256": GDELT_HOLDOUT_V13_SHA256[day],
            "licence": "GDELT Terms of Use: unlimited and unrestricted use, citation required",
            "licence_url": "https://www.gdeltproject.org/about.html#termsofuse",
            "page_url": "https://www.gdeltproject.org/data.html#rawdatafiles",
            "citation": "The GDELT Project, https://www.gdeltproject.org/",
        }
        for day in GDELT_HOLDOUT_V13_DAYS
    ),
    {
        "key": "phishing_database_december",
        "kind": "phishing_links_december",  # never part of a training pool: read only for the December set of v1.4
        "title": "Phishing.Database, active phishing links, the list kept up to date, state of 2026-12-21",
        "url": (
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
            f"{PHISHING_DATABASE_DECEMBER_COMMIT}/{PHISHING_DATABASE_NEWER_PATH}"
        ),
        "filename": f"phishing_database_links_active1_{PHISHING_DATABASE_DECEMBER_COMMIT[:8]}.txt",
        "sha256": "64249a38021da429380e1e09ed95bdca3a22a204c5561813bfc6068c5438a273",
        "licence": "MIT",
        "licence_url": (
            f"https://github.com/Phishing-Database/Phishing.Database/blob/{PHISHING_DATABASE_DECEMBER_COMMIT}/LICENSE"
        ),
        "page_url": "https://github.com/Phishing-Database/Phishing.Database",
        "citation": (
            "Phishing.Database, Mitchell Krog and Nissar Chababy, "
            f"https://github.com/Phishing-Database/Phishing.Database (commit {PHISHING_DATABASE_DECEMBER_COMMIT[:8]})"
        ),
    },
    *(
        {
            "key": f"metamask_{commit[:8]}",
            "kind": kind,
            "title": f"MetaMask eth-phishing-detect, block list, state of {day}",
            "url": f"https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/{commit}/src/config.json",
            "filename": f"metamask_eth_phishing_detect_{commit[:8]}.json",
            "sha256": digest,
            "licence": "DBAD 1.2 (free use, copying and change; no outright resale or plagiarism)",
            "licence_url": f"https://github.com/MetaMask/eth-phishing-detect/blob/{commit}/LICENSE",
            "page_url": "https://github.com/MetaMask/eth-phishing-detect",
            "citation": f"MetaMask and contributors, eth-phishing-detect, https://github.com/MetaMask/eth-phishing-detect (commit {commit[:8]})",
        }
        for kind, commit, day, digest in (
            ("metamask", METAMASK_COMMIT, "2026-11-30", "78ea74a58fdba05ea58397d8f570c8ea5cd03f77faf1d7dc857e38723a8a5427"),
            ("metamask_december", METAMASK_DECEMBER_COMMIT, "2026-12-22 (evaluation only)", "46e87d4c2e9f1b9205b0da8ca7db96c04f6dfe3a323bd0c75d0bbfe76a7a8245"),
        )
    ),
    {
        "key": "phishing_database_domains",
        "kind": "phishing_domains",  # read since v1.6: hosts without a page; its domains stay out of the evaluation sets
        "title": "Phishing.Database, active phishing domains, state of 2026-10-02",
        "url": f"https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/{PHISHING_DATABASE_COMMIT}/phishing-domains-ACTIVE.txt",
        "filename": f"phishing_database_domains_active_{PHISHING_DATABASE_COMMIT[:8]}.txt",
        "sha256": "70c6c2e24e6b3484e7ace27b079723e55937bc1f4cbd98bea38a472ec8e37326",
        "licence": "MIT",
        "licence_url": f"https://github.com/Phishing-Database/Phishing.Database/blob/{PHISHING_DATABASE_COMMIT}/LICENSE",
        "page_url": "https://github.com/Phishing-Database/Phishing.Database",
        "citation": (
            "Phishing.Database, Mitchell Krog and Nissar Chababy, "
            f"https://github.com/Phishing-Database/Phishing.Database (commit {PHISHING_DATABASE_COMMIT[:8]})"
        ),
    },
)

# PhiUSIIL: member of the zip that holds the table, and the meaning of its raw `label` column.
# Direction proven in Phase 1 from the class counts and from examples (docs/DATA_CARD.md).
PHIUSIIL_CSV_MEMBER: str = "PhiUSIIL_Phishing_URL_Dataset.csv"
PHIUSIIL_LEGITIMATE_VALUE: int = 1
PHIUSIIL_PHISHING_VALUE: int = 0

# Mendeley table: text labels in the `status` column.
MENDELEY_LEGITIMATE_VALUE: str = "legitimate"
MENDELEY_PHISHING_VALUE: str = "phishing"

# GDELT 1.0 daily event files have 58 tab-separated columns; the last one is SOURCEURL.
GDELT_N_COLUMNS: int = 58
GDELT_SOURCEURL_COLUMN: int = 57

# Supplement of legitimate deep URLs sampled from the GDELT pool: at most this many per registered
# domain. The sample size is not a constant: it is the number needed to make "has something after
# the host" equally common in both classes (see data.prepare).
SUPPLEMENT_PER_DOMAIN_CAP: int = 10

# --------------------------------------------------------------------------------------------------
# Splits (by registered domain)
# --------------------------------------------------------------------------------------------------
SPLIT_NAMES: tuple[str, str, str] = ("train", "validation", "test")
SPLIT_FRACTIONS: dict[str, float] = {"train": 0.70, "validation": 0.15, "test": 0.15}
# Number of seeded GroupShuffleSplit candidates; the one closest to the target sizes and to the
# overall mix of class, source and URL structure is kept ("stratified as closely as grouping allows").
SPLIT_CANDIDATES: int = 100

# --------------------------------------------------------------------------------------------------
# Feature word lists (written by hand from general knowledge, never derived from the datasets)
# --------------------------------------------------------------------------------------------------
_MICROSOFT = frozenset(
    {"microsoft", "microsoftonline", "live", "office", "office365", "outlook", "sharepoint", "windows",
     "azure", "msn", "bing", "skype", "xbox", "onedrive", "linkedin", "github"}
)
_GOOGLE = frozenset(
    {"google", "gmail", "youtube", "googleapis", "googleusercontent", "gstatic", "withgoogle", "goo",
     "blogger", "blogspot", "android", "googleblog"}
)
_APPLE = frozenset({"apple", "icloud", "itunes"})
_META = frozenset({"facebook", "fb", "fbcdn", "messenger", "meta", "instagram", "cdninstagram", "whatsapp"})
_AMEX = frozenset({"americanexpress", "amex", "aexp"})

# Brand token -> registered-domain labels that genuinely belong to that brand (any public suffix).
# A brand name found in a URL whose registered domain is not one of these labels counts as an
# impostor. Tokens shorter than BRAND_SUBSTRING_MIN_LENGTH must match a whole word ("apple" does not
# match "pineapple"); longer ones also match inside a word ("paypal" matches "mypaypallogin").
BRANDS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal"}),
    "apple": _APPLE,
    "appleid": _APPLE,
    "icloud": _APPLE,
    "itunes": _APPLE,
    "microsoft": _MICROSOFT,
    "office365": _MICROSOFT,
    "outlook": _MICROSOFT,
    "onedrive": _MICROSOFT,
    "sharepoint": _MICROSOFT,
    "linkedin": _MICROSOFT,
    "amazon": frozenset({"amazon", "amazonaws", "aws", "primevideo", "audible"}),
    "netflix": frozenset({"netflix"}),
    "google": _GOOGLE,
    "gmail": _GOOGLE,
    "facebook": _META,
    "instagram": _META,
    "whatsapp": _META,
    "twitter": frozenset({"twitter", "x", "t"}),
    "dropbox": frozenset({"dropbox", "dropboxusercontent"}),
    "adobe": frozenset({"adobe"}),
    "docusign": frozenset({"docusign"}),
    "ebay": frozenset({"ebay"}),
    "yahoo": frozenset({"yahoo", "ymail"}),
    "steam": frozenset({"steampowered", "steamcommunity"}),
    "steamcommunity": frozenset({"steamcommunity", "steampowered"}),
    "discord": frozenset({"discord", "discordapp"}),
    "telegram": frozenset({"telegram", "t"}),
    "spotify": frozenset({"spotify"}),
    "tiktok": frozenset({"tiktok"}),
    "roblox": frozenset({"roblox"}),
    "binance": frozenset({"binance"}),
    "coinbase": frozenset({"coinbase"}),
    "metamask": frozenset({"metamask"}),
    "blockchain": frozenset({"blockchain"}),
    "trustwallet": frozenset({"trustwallet"}),
    "chase": frozenset({"chase"}),
    "wellsfargo": frozenset({"wellsfargo", "wf"}),
    "bankofamerica": frozenset({"bankofamerica", "bofa"}),
    "citibank": frozenset({"citi", "citibank"}),
    "hsbc": frozenset({"hsbc"}),
    "barclays": frozenset({"barclays"}),
    "santander": frozenset({"santander"}),
    "lloyds": frozenset({"lloyds", "lloydsbank"}),
    "natwest": frozenset({"natwest"}),
    "halifax": frozenset({"halifax"}),
    "capitalone": frozenset({"capitalone"}),
    "americanexpress": _AMEX,
    "amex": _AMEX,
    "usbank": frozenset({"usbank"}),
    "visa": frozenset({"visa"}),
    "mastercard": frozenset({"mastercard"}),
    "dhl": frozenset({"dhl"}),
    "fedex": frozenset({"fedex"}),
    "usps": frozenset({"usps"}),
    "att": frozenset({"att"}),
    "verizon": frozenset({"verizon"}),
    # added in v1.1: distinctive names of services that are phished often and were missing
    "github": frozenset({"github", "githubusercontent", "githubassets"}),
    "gitlab": frozenset({"gitlab"}),
    "bitbucket": frozenset({"bitbucket", "atlassian"}),
    "atlassian": frozenset({"atlassian", "bitbucket", "trello"}),
    "shopify": frozenset({"shopify", "myshopify"}),
    "salesforce": frozenset({"salesforce", "force"}),
    "airbnb": frozenset({"airbnb"}),
    "playstation": frozenset({"playstation", "sony", "sonyentertainmentnetwork"}),
    "epicgames": frozenset({"epicgames", "unrealengine"}),
    "revolut": frozenset({"revolut"}),
    "venmo": frozenset({"venmo", "paypal"}),
    "robinhood": frozenset({"robinhood"}),
    "wetransfer": frozenset({"wetransfer"}),
    "godaddy": frozenset({"godaddy", "secureserver"}),
    "namecheap": frozenset({"namecheap"}),
    "protonmail": frozenset({"protonmail", "proton"}),
    "usaa": frozenset({"usaa"}),
    # added in v1.5 (decision D-118): crypto wallets, exchanges and services. Measured as whole words, names
    # of this kind stand in 5.8% of the phishing first listed in December 2026 and in 0.01% of ordinary
    # addresses. Too common to be used: crypto, gate, gemini.
    "ledger": frozenset({"ledger", "ledgerwallet"}),
    "trezor": frozenset({"trezor", "satoshilabs"}),
    "exodus": frozenset({"exodus"}),
    "phantom": frozenset({"phantom"}),
    "rabby": frozenset({"rabby", "debank"}),
    "keplr": frozenset({"keplr"}),
    "solflare": frozenset({"solflare"}),
    "electrum": frozenset({"electrum"}),
    "myetherwallet": frozenset({"myetherwallet", "mewwallet"}),
    "atomicwallet": frozenset({"atomicwallet"}),
    "safepal": frozenset({"safepal"}),
    "tangem": frozenset({"tangem"}),
    "tronlink": frozenset({"tronlink"}),
    "walletconnect": frozenset({"walletconnect", "reown"}),
    "uniswap": frozenset({"uniswap"}),
    "pancakeswap": frozenset({"pancakeswap"}),
    "opensea": frozenset({"opensea"}),
    "aave": frozenset({"aave"}),
    "raydium": frozenset({"raydium"}),
    "hyperliquid": frozenset({"hyperliquid"}),
    "polymarket": frozenset({"polymarket"}),
    "pendle": frozenset({"pendle"}),
    "ethena": frozenset({"ethena"}),
    "etherscan": frozenset({"etherscan"}),
    "debank": frozenset({"debank"}),
    "kucoin": frozenset({"kucoin"}),
    "okx": frozenset({"okx", "okex"}),
    "bybit": frozenset({"bybit", "bybitglobal"}),
    "bitget": frozenset({"bitget", "bitgetapp", "bitgetapps"}),
    "huobi": frozenset({"huobi", "htx"}),
    "kraken": frozenset({"kraken"}),
    "bitstamp": frozenset({"bitstamp"}),
    "bitfinex": frozenset({"bitfinex"}),
    "bitpanda": frozenset({"bitpanda"}),
    "bitvavo": frozenset({"bitvavo"}),
    "nexo": frozenset({"nexo"}),
}
BRAND_SUBSTRING_MIN_LENGTH: int = 6
# Brands of v1.5 that are ordinary words or parts of ordinary names (clarionledger.com, phantombuster.com,
# opensearch.org): they count only as a whole word, and only in the host.
ORDINARY_WORD_BRANDS: frozenset[str] = frozenset({"ledger", "exodus", "phantom", "kraken", "opensea", "pendle", "tangem", "electrum", "ethena", "debank"})

# Typosquats (v1.1): a word of the host name that is one edit away from a brand name (one letter
# added, dropped or replaced, or two neighbours swapped) counts for brands of at least this length.
# For shorter brands only a doubled letter counts ("chasse", "ebaay"): one free edit of a short
# name hits too many ordinary words ("apply", "steal").
BRAND_TYPO_MIN_LENGTH: int = 6
BRAND_TYPO_MIN_SHORT_LENGTH: int = 4
# Ordinary words and unrelated names that are one edit away from a brand (binance, icloud, appleid,
# discord, revolut, itunes, paypal). Measured on training and validation: without this list the rule
# fires on legitimate names such as finance-watch.org or clever-cloud.com.
BRAND_TYPO_STOPLIST: frozenset[str] = frozenset(
    {
        "finance", "cloud", "applied", "discard", "revolt", "tunes", "paypay",
        # v1.5: one letter away from trezor, raydium, ledger, tangem, ethena, debank, kucoin, pendle
        "tresor", "trevor", "radium", "ledge", "leger", "leuger", "pledger", "hedger", "tandem", "athena", "debunk", "dzbank", "ucoin", "penale", "pendler",
    }
)

# Words that phishing pages put in their address. Matched as substrings of the host and of the path.
SUSPICIOUS_WORDS: tuple[str, ...] = (
    "login", "signin", "verify", "update", "secure", "account", "confirm", "password", "wallet",
    "invoice", "suspended", "banking", "billing", "recover", "unlock", "webscr", "credential",
    "authenticate",
    "logon", "signon", "sign-in", "log-in",  # added in v1.1: spellings of "sign in" the list lacked
)

# Link shorteners (host or registered domain).
SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd", "buff.ly",
        "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in", "t.ly", "s.id", "u.to",
        "bl.ink", "soo.gd", "adf.ly", "x.co", "shorte.st", "short.io", "amzn.to", "wp.me", "dlvr.it",
        "trib.al", "hubs.ly", "mcaf.ee", "1drv.ms", "clck.ru", "vk.cc", "qrco.de", "kutt.it", "urlz.fr",
        "lnk.to", "forms.gle", "g.co", "shorturl.asia", "zpr.io", "qr.ae", "t2m.io", "tr.im",
    }
)

# --------------------------------------------------------------------------------------------------
# Endings that are sold (v1.5, decision D-117)
# --------------------------------------------------------------------------------------------------
# The private section of the public suffix list holds two different things: platforms where anyone can
# publish a page (workers.dev), and endings whose owner sells the names under them as domain names
# (uk.com). A name under the second kind is a site of its own, not a page on a platform. Taken from the
# suffix list by its own notes: the operator is a registry of domain names. Not taken: eu.org and pp.ua,
# which give names away, and any ending whose operator the list does not describe as a registry.
SOLD_ENDING_GROUPS: dict[str, frozenset[str]] = {
    "CentralNic": frozenset({
        "ae.org", "br.com", "cn.com", "com.de", "com.se", "de.com", "eu.com", "gb.net", "hu.net", "jp.net",
        "jpn.com", "mex.com", "ru.com", "sa.com", "se.net", "uk.com", "uk.net", "us.com", "za.bz", "za.com",
    }),
    "BRS Media": frozenset({
        "radio.am", "radio.fm",
    }),
    "co.com Registry": frozenset({
        "co.com",
    }),
    "Radix": frozenset({
        "in.net",
    }),
    "UK Intis Telecom": frozenset({
        "it.com",
    }),
    "US REGISTRY": frozenset({
        "us.org",
    }),
    "Michau Enterprises": frozenset({
        "co.pl",
    }),
    "MSK-IX": frozenset({
        "net.ru", "org.ru", "pp.ru",
    }),
    "FAITID": frozenset({
        "abkhazia.su", "adygeya.ru", "adygeya.su", "aktyubinsk.su", "arkhangelsk.su", "armenia.su", "ashgabad.su",
        "azerbaijan.su", "balashov.su", "bashkiria.ru", "bashkiria.su", "bir.ru", "bryansk.su", "bukhara.su",
        "cbg.ru", "chimkent.su", "com.ru", "dagestan.ru", "dagestan.su", "east-kazakhstan.su", "exnet.su",
        "georgia.su", "grozny.ru", "grozny.su", "ivanovo.su", "jambyl.su", "kalmykia.ru", "kalmykia.su", "kaluga.su",
        "karacol.su", "karaganda.su", "karelia.su", "khakassia.su", "krasnodar.su", "kurgan.su", "kustanai.ru",
        "kustanai.su", "lenug.su", "mangyshlak.su", "marine.ru", "mordovia.ru", "mordovia.su", "msk.ru", "msk.su",
        "murmansk.su", "mytis.ru", "nalchik.ru", "nalchik.su", "navoi.su", "north-kazakhstan.su", "nov.ru", "nov.su",
        "obninsk.su", "penza.su", "pokrovsk.su", "pyatigorsk.ru", "sochi.su", "spb.ru", "spb.su", "tashkent.su",
        "termez.su", "togliatti.su", "troitsk.su", "tselinograd.su", "tula.su", "tuva.su", "vladikavkaz.ru",
        "vladikavkaz.su", "vladimir.ru", "vladimir.su", "vologda.su",
    }),
    "Dansk.net": frozenset({
        "biz.dk", "co.dk", "firm.dk", "reg.dk", "store.dk",
    }),
    "i-registry": frozenset({
        "co.cz",
    }),
    "co.ca registry": frozenset({
        "co.ca",
    }),
    "CoDNS": frozenset({
        "co.nl", "co.no",
    }),
    "ZaNiC": frozenset({
        "za.net", "za.org",
    }),
    "Service Online": frozenset({
        "biz.ua", "co.ua",
    }),
    "Smallregistry": frozenset({
        "aeroport.fr", "avocat.fr", "chambagri.fr", "chirurgiens-dentistes.fr", "experts-comptables.fr",
        "medecin.fr", "notaires.fr", "pharmacien.fr", "port.fr", "veterinaire.fr",
    }),
}
SOLD_ENDINGS: frozenset[str] = frozenset().union(*SOLD_ENDING_GROUPS.values())

# Distrusted endings (v1.6): under these an ending alone was enough for model 1.5 to call a site phishing. The names of
# 400 ordinary .com sites were given each of 597 endings; under these 143 at least 5% of the names came out High
# (scripts/analyze_endings_v16.py, reports/v16_endings.md; under .top, .ml and .cf all of them). The training data
# held hardly an ordinary site there: 24 under .xyz against 3,165 phishing domains. The list says where to collect
# ordinary sites (scripts/build_crawl_snapshot_v16.py) and where to measure. No feature reads it.
DISTRUSTED_ENDINGS: frozenset[str] = frozenset("""
    app autos bar beer best bet bid bio biz biz.id black blue boats bond business buzz bz cam capital casa cash
    cc cf cfd claims click cloud club cm cn com.bo com.cm com.kz com.pk com.ve community company cr cx cyou date
    delivery dev digital download email events exchange finance fit forum fun fund ga gp gq group help homes
    host ht icu info.pl ink io.vn kg la lat lc life link live lol love ltd luxe ly markets me ml mom money
    monster ms mu my.id net.cn net.pl network nf one online page pe pics pink pm pro pw qpon quest rest run sale
    sbs sch.id sh shop site skin solutions st store stream study su support surf systems tc team tk tl tn to top
    trade ug vg video vip vu web.id website wiki win work world ws wtf xin xyz zone
""".split())

# --------------------------------------------------------------------------------------------------
# User-content hosting (v1.1): places where anyone can publish a page under a well-known name
# --------------------------------------------------------------------------------------------------
# The popularity of a registered domain says nothing about a page that one of its users put there.
# A URL on one of these platforms never gets a popularity credit (hosting.py). Platforms that are in
# the private section of the public suffix list (workers.dev, s3.amazonaws.com, ...) need no entry.
# Origin of every entry: named in the v1.1 brief, or seen carrying phishing in the training or
# validation split and, by its nature, a place where anyone can publish (families of at least 15
# such rows; counts in docs/DATA_CARD.md). Nothing here was taken from the test split or the hold-out.
USER_CONTENT_GROUPS: dict[str, frozenset[str]] = {
    "named in the brief": frozenset(
        {
            "github.io", "firebaseapp.com", "web.app", "netlify.app", "vercel.app", "pages.dev", "blogspot.com",
            "wordpress.com", "weebly.com", "wixsite.com", "000webhostapp.com", "glitch.me", "repl.co",
            "herokuapp.com", "ngrok.io", "ngrok-free.app", "ngrok.app", "ngrok.dev", "dropbox.com", "1drv.ms",
            "notion.site", "sites.google.com", "docs.google.com", "drive.google.com", "onedrive.live.com",
            "forms.office.com",
        }
    ),
    "site builders and blog hosts": frozenset(
        {
            "weeblysite.com", "godaddysites.com", "jimdosite.com", "jimdofree.com", "webnode.page", "webnode.com",
            "webnode.es", "webcindario.com", "webwave.dev", "start.page", "boxmode.io", "flazio.com",
            "filesusr.com", "tumblr.com", "my-free.website", "creatorlink.net", "myclickfunnels.com",
            "thinkific.com", "blogspot.co.uk", "blogspot.de", "indd.adobe.com", "express.adobe.com",
        }
    ),
    "free hosting and test domains": frozenset(
        {
            "xsph.ru", "tw1.ru", "tmweb.ru", "timeweb.ru", "regruhosting.ru", "swtest.ru", "1gb.ru", "beget.tech",
            "rf.gd", "unaux.com", "liveblog365.com", "hyperphp.com", "zzz.com.ua", "temp-site.link",
            "codeanyapp.com", "cloudwaysapps.com", "myftpupload.com", "secureserver.net", "publicvm.com",
            "builderallwppro.com", "cloudclusters.net", "vastserve.com", "crazydomains.com",
        }
    ),
    "dynamic DNS": frozenset(
        {
            "longmusic.com", "itemdb.com", "zzux.com", "onedumb.com", "justdied.com", "x24hr.com", "linkpc.net",
            "dynamic-dns.net",
        }
    ),
    "storage, gateways and code sandboxes": frozenset(
        {
            "aliyuncs.com", "myqcloud.com", "oraclecloud.com", "backblazeb2.com", "selcdn.ru", "windows.net",
            "sharepoint.com", "googleusercontent.com", "pinata.cloud", "ipfs.io", "fleek.co", "arweave.net",
            "ic0.app", "free.fr", "codesandbox.io", "storage.cloud.google.com", "script.google.com",
            "storage.googleapis.com", "firebasestorage.googleapis.com", "cloudapp.azure.com",
        }
    ),
    "forms, mail tracking, link pages and guides": frozenset(
        {
            "typeform.com", "sibforms.com", "hsforms.com", "formaloo.net", "sendgrid.net", "sendibt2.com",
            "awstrack.me", "mjt.lu", "app.link", "page.link", "linkr.bio", "bio.site", "bio.link", "linktr.ee",
            "linklist.bio", "gitbook.io",
        }
    ),
    "link shorteners": SHORTENER_DOMAINS | frozenset({"bitly.ws", "href.li", "cutt.us", "reurl.cc", "gg.gg", "ht.ly", "bit.do"}),
    # v1.3: found by the candidate rule of platforms.py in the older phishing file (or, for the first
    # two, seen on the hold-out of v1.2 once it had become validation data). The pages of many authors
    # lie under the main host itself, so the whole registered domain counts.
    "pages of many authors under one host": frozenset(
        {"graph.org", "telegra.ph", "taplink.cc", "telegram.dog", "fanlink.to", "infura-ipfs.io"}
    ),
}
# Single hosts of a company whose other hosts are official (google.com, live.com, office.com, adobe.com).
USER_CONTENT_HOSTS: frozenset[str] = frozenset(
    {
        "sites.google.com", "docs.google.com", "drive.google.com", "storage.cloud.google.com", "script.google.com",
        "storage.googleapis.com", "firebasestorage.googleapis.com", "onedrive.live.com", "forms.office.com",
        "indd.adobe.com", "express.adobe.com",
        "cloudapp.azure.com",  # v1.3: virtual machines of Azure customers (23 phishing hosts in the older file)
    }
)
# Whole registered domains: everything else in the groups above.
USER_CONTENT_DOMAINS: frozenset[str] = frozenset().union(*USER_CONTENT_GROUPS.values()) - USER_CONTENT_HOSTS
# Names that are a user-content platform under every public suffix, each with the main domain of the
# platform (v1.2). A blog under blogspot.<country ending> is the same blog as under blogspot.com;
# the list above named three of those domains, and model 1.1 missed 14 phishing URLs of its hold-out
# on others. A host under such a name is user content, and the model reads it under the main
# domain: some-blog.blogspot.cz as some-blog.blogspot.com (decision D-075).
USER_CONTENT_NAMES: dict[str, str] = {"blogspot": "blogspot.com"}

# Platforms found by the candidate rule (v1.3, platforms.py): a registered domain of the reference
# list under which a list of phishing URLs shows at least this many different hosts, or fewer hosts
# but at least this many URLs, and which the hosting list does not recognise, is a candidate.
PLATFORM_CANDIDATE_MIN_HOSTS: int = 5
PLATFORM_CANDIDATE_MIN_URLS: int = 30
# Candidates of the older phishing file whose tenants live on subdomains: site builders, free and
# shared hosting, dynamic DNS, storage, mail tracking. Any host under such a domain other than its
# main host (example.com, www.example.com) and its sign-in hosts (login., account., ...) is read as
# user content; those stay the company's own, with its popularity. Decided once per domain (D-086); to extend the list
# run scripts/find_platforms.py on a newer phishing file.
USER_CONTENT_TENANT_DOMAINS: frozenset[str] = frozenset(
    {
        "25u.com", "42web.io", "ac-page.com", "activehosted.com", "agilecrm.com", "almostmy.com",
        "appdomain.cloud", "atwebpages.com", "b-cdn.net", "bget.ru", "business.site", "cabanova.com",
        "changeip.co", "chickenkiller.com", "clickup-attachments.com", "constantcontactpages.com",
        "contaboserver.net", "contabostorage.com", "crabdance.com", "ct.ws", "ct8.pl", "ddns.info", "ddns.ms",
        "ddns.us", "ddnss.eu", "dns.army", "dns04.com", "dns05.com", "dnset.com", "dotster.com", "dumb1.com",
        "dvrlists.com", "dynadot.com", "dynssl.com", "e-kei.pl", "ead.me", "easterndns.com", "easy.co",
        "elasticemail.com", "emailmeform.com", "epizy.com", "esy.es", "eth.limo", "ezua.com", "fartit.com",
        "flywheelsites.com", "format.com", "formstack.com", "free.nf", "freetcp.com", "ftp1.biz", "genial.ly",
        "goserver.host", "got-game.org", "h1n.ru", "home.pl", "hostingersite.com", "hs-sites-eu1.com",
        "hs-sites.com", "hstgr.cloud", "hubspotlinks.com", "hubspotpagebuilder.com", "icp0.io",
        "ignorelist.com", "ikwb.com", "imageshack.com", "imweb.me", "inmotionhosting.com", "instanthq.com",
        "ipage.com", "ipower.com", "ispot.cc", "itsaol.com", "jetos.com", "jumpingcrab.com", "kartra.com",
        "kesug.com", "kinsta.cloud", "koyeb.app", "lemlist.com", "lhr.life", "loclx.io", "m-pages.com",
        "mefound.com", "misecure.com", "mitiendanube.com", "mixh.jp", "mncdn.com", "moonfruit.com", "mooo.com",
        "mrbasic.com", "mrbonus.com", "mssg.me", "mybigcommerce.com", "mybluehost.me", "mybluehostin.me",
        "myddns.com", "myddns.me", "mydomain.zone", "myhostpoint.ch", "myhuaweicloud.com", "myportfolio.com",
        "mystrikingly.com", "mytemp.website", "mywebsitetransfer.com", "nazwa.pl", "neocities.org",
        "netcup.net", "netlify.com", "netsons.org", "nicepage.io", "nxcli.io", "nxcli.net", "ocry.com",
        "odns.fr", "odoo.com", "onelink.me", "onepage.me", "online.pro", "onrocket.site", "otzo.com",
        "ourhobby.com", "peraichi.com", "phplist.com", "powerappsportals.com", "pro-linuxpl.com", "qpoe.com",
        "railway.app", "redirectingat.com", "run.place", "selstorage.ru", "sendibm3.com", "sendibt3.com",
        "seohost.com.pl", "serv00.net", "servconfig.com", "serveuser.com", "serveusers.com", "sg-host.com",
        "sharepoint.us", "shopifypreview.com", "shoprenter.hu", "short.gy", "sieraddns.com", "softr.app",
        "somee.com", "soundestlink.com", "squarespace.com", "stackstaging.com", "strangled.net", "studio.site",
        "surge.sh", "systeme.io", "teachable.com", "temporary.link", "temporary.site", "tftpd.net",
        "thehost.com.ua", "tiiny.site", "tripod.com", "twilightparadox.com", "ucoz.net", "uk.to", "us.to",
        "usrfiles.com", "vizvaz.com", "web-hosting.com", "webador.com", "webhostbox.net", "webmo.fr",
        "websitetestlink.com", "wikaba.com", "work.gd", "wpengine.com", "wuaze.com", "x10.mx", "x10host.com",
        "xsrv.jp", "yam.com", "ydns.eu", "your-server.de", "yourtrap.com", "z.com", "zapier.app",
        "zohopublic.com", "zyns.com"
    }
)
# Candidates that were looked at and are not platforms, each with the reason. Institutions (academic,
# school, government and military endings) need no entry: platforms.py sets them aside by rule.
PLATFORM_REVIEWED: dict[str, str] = {
    "microsoftonline.us": "sign-in host of Microsoft's US government cloud; the pages are Microsoft's own",
    "windows-ppe.net": "sign-in host of a Microsoft test environment; the pages are Microsoft's own",
    "bynder.com": "one customer's portal: 200 URLs under a single host",
    "stylemixthemes.com": "one host of a theme vendor: 38 URLs under a single host",
}
# Look-alikes without a brand list (v1.3): a word of a host that reads as the name of a widely used
# site once look-alike characters are undone fires the look-alike features. Names shorter than this
# are too easily hit by accident (measured: 75 phishing and 7 legitimate training rows at five
# letters, 51 and 3 at six; decision D-087).
LOOKALIKE_MIN_LENGTH: int = 6

# --------------------------------------------------------------------------------------------------
# Modelling and evaluation
# --------------------------------------------------------------------------------------------------
# Operating point: the threshold is the lowest score with at most this false-positive rate on validation.
TARGET_FPR: float = 0.01

# Character n-grams of the normalised URL.
NGRAM_RANGE: tuple[int, int] = (3, 5)
NGRAM_MIN_DF: int = 5

# Top-level domains seen fewer times than this in training share one "infrequent" category.
TLD_MIN_FREQUENCY: int = 10

# Final model
MODEL_VERSION: str = "1.7"
# Guard on the High threshold (v1.1): legitimate validation URLs on domains outside the Tranco top 1M
# may not be flagged more often than by v1.0, which flagged 109 of 14,202 (tests/fixtures/
# v10_baseline.json). Without it, false alarms removed on well-known sites would be re-spent on
# unknown ones by the 1% rule.
GUARD_UNRANKED_FLAGGED: int = 109
GUARD_UNRANKED_ROWS: int = 14_202
# Risk levels: High from the main threshold (FPR <= TARGET_FPR), Medium from the threshold that
# would give this false-positive rate on validation, Low below it.
MEDIUM_FPR: float = 0.05
# Long-tail guard on both thresholds (v1.2, decision D-069): of the legitimate URLs of the long-tail
# validation set (data/processed/holdout.csv: pages of small crawled sites, news articles) at most
# this share may reach High, and at most LONG_TAIL_MEDIUM_FPR may reach Medium or High. Without it
# the false-alarm rate on small sites is whatever the 1% rule on validation happens to give (4.18%
# in v1.1). A user who prefers another share changes this one number and retrains.
# v1.3 reads the limit on both long-tail validation sets together (holdout.csv and holdout_v12.csv,
# decision D-082) and moved it from 0.02 to 0.015 (decision D-094): by the rule fixed in the v1.3
# brief, a false alarm on a small site bought 2.5 phishing URLs at 2% and 4.1 at the 1% point of the
# validation split. reports/v13_long_tail_options.md shows what every option from 1% to 3% means.
LONG_TAIL_FPR: float = 0.015
LONG_TAIL_MEDIUM_FPR: float = 0.10
# Domain-grouped cross-validation on the training split.
CV_FOLDS: int = 3
FINAL_GRID: tuple[dict, ...] = ({"C": 1.0}, {"C": 3.0}, {"C": 10.0})

# Hand-made challenge set (invented phishing patterns and well-known safe URLs).
CHALLENGE_PATH: Path = PROJECT_ROOT / "tests" / "fixtures" / "challenge_urls.csv"

# Targeted sets of v1.1, hand-made and frozen before any model change (docs/PROGRESS.md, Phase A):
# real sign-in pages of well-known services, invented look-alike tricks, invented phishing on
# user-content hosting platforms. The v1.0 scores on them are frozen next to them.
FIXTURES_DIR: Path = PROJECT_ROOT / "tests" / "fixtures"
TARGETED_SETS: dict[str, Path] = {
    "legit_signin": FIXTURES_DIR / "legit_signin.csv",
    "lookalike_tricks": FIXTURES_DIR / "lookalike_tricks.csv",
    "hosted_phishing": FIXTURES_DIR / "hosted_phishing.csv",
}
BASELINE_V10_PATH: Path = FIXTURES_DIR / "v10_baseline.json"
BASELINE_V10_SHA256: str = "ea4491b577a0f6f2d1fa37a7e13610d18b86c17929824f9f993d8a8fae7b6da9"
# The slice tables of the same frozen v1.0 scorecard (validation, test, hold-out), copied out of
# reports/v10_baseline_scorecard.json so that the comparison does not depend on a generated folder.
BASELINE_V10_SLICES_PATH: Path = FIXTURES_DIR / "v10_baseline_slices.json"
BASELINE_V10_SLICES_SHA256: str = "505d3e0e6fb867d21060ec1a1587ca2848561b9250219543099a0ef0f3e115ce"
# Frozen on 2026-12-02, before any model change. A test fails if one of the files is edited.
TARGETED_SHA256: dict[str, str] = {
    "legit_signin": "321952600a1d525d25a10b69632b802462077ebb9b51d94387bf8fbd30af0705",
    "lookalike_tricks": "65bb67d7c04f0008d2366f856ab0c04d2fa135a8b90d9653a550add61381cd4c",
    "hosted_phishing": "10490e3ca0f4c65711269d395aeb31439863cfd92806d7fe4a6e0e2e9ef36271",
}

# Targeted sets added in v1.2, frozen on 2026-12-03 before any model change (docs/PROGRESS.md, v1.2
# Phase A): invented phishing-style URLs on Blogspot's country domains, and real home pages whose
# registered domain is an internationalised name (October crawl). Model 1.1 is scored on them first;
# its results are frozen in BASELINE_V11_PATH.
TARGETED_SETS_V12: dict[str, Path] = {
    "legit_idn": FIXTURES_DIR / "legit_idn.csv",
    "blogspot_country": FIXTURES_DIR / "blogspot_country.csv",
}
TARGETED_V12_SHA256: dict[str, str] = {
    "legit_idn": "a44de69b6cd4efaa2c910c2593c2645f265853e6f5508c7c1377ffa725f20316",
    "blogspot_country": "e9dd371265e1a4f059a277755ba5157223e91f69ef5b6759296e6410396a710d",
}
# Model 1.1 on every evaluation set of v1.2, frozen by scripts/freeze_baseline_v12.py before any model
# change: totals, slices and its trade-off curve on the fresh hold-out of v1.2 (never a URL of it).
BASELINE_V11_PATH: Path = FIXTURES_DIR / "v11_baseline.json"
BASELINE_V11_SHA256: str = "ac2fcd36f7ec6730a5f3f0bec3aa67e6b64483c4a6ac134912fd46563c67dc31"  # frozen 2026-12-03
# Model 1.1 on the new hold-out row by row (row number, probability, risk level; no URL), saved before
# v1.2 changed a feature value, for the comparison of the two releases (scripts/freeze_baseline_scores_v12.py).
BASELINE_V11_SCORES_PATH: Path = FIXTURES_DIR / "v11_baseline_scores.csv"
BASELINE_V11_SCORES_SHA256: str = "3833de7093c76d74e031e90553ea584d7f89bf051d9de8df61308a6dbd4fe237"  # frozen 2026-12-03

# Targeted sets added in v1.3, frozen before any model change (docs/PROGRESS.md, v1.3 Phase A), both
# invented: phishing-style addresses of tenants on user-content platforms (with a page, with
# tell-tale words in the tenant's name, and bare with a name without meaning), and look-alikes of
# well-known names that are on no brand list (foreign letters, digits, letter pairs, one typing
# error). Model 1.2 is scored on them first; its results are frozen in BASELINE_V12_PATH.
TARGETED_SETS_V13: dict[str, Path] = {
    "tenant_names": FIXTURES_DIR / "tenant_names.csv",
    "lookalike_unlisted": FIXTURES_DIR / "lookalike_unlisted.csv",
}
TARGETED_V13_SHA256: dict[str, str] = {  # frozen 2026-12-03
    "tenant_names": "4725dbb04ad55a4e1f4b1db6db8188bd93281c466ea255fabb87898b0fb0c906",
    "lookalike_unlisted": "31df6afeae7d3d2ace1cf585954fe2f0d443afef32f2cfcbdde281e7824991f6",
}
# Model 1.2 on every evaluation set of v1.3, frozen by scripts/freeze_baseline_v13.py before any model
# change: totals, slices and its trade-off curve on the fresh hold-out of v1.3 (never a URL of it).
BASELINE_V12_PATH: Path = FIXTURES_DIR / "v12_baseline.json"
BASELINE_V12_SHA256: str = "90bb40adcde3a62dca96ab93f264e33060f0690a99de73f0b874cfb6e79edd73"  # frozen 2026-12-03
# Model 1.2 on the new hold-out row by row (row number, probability, risk level; no URL), saved before
# v1.3 changed a feature value, for the comparison of the two releases (scripts/freeze_baseline_scores_v13.py).
BASELINE_V12_SCORES_PATH: Path = FIXTURES_DIR / "v12_baseline_scores.csv"
BASELINE_V12_SCORES_SHA256: str = "a7bef2a2022c8b17da11b6e52f261c57dcc99442d1f090dc5414f4a2503fbb63"  # frozen 2026-12-03

# Explanations: at most this many reasons per URL; contributions (in log-odds) smaller than the
# minimum are not worth a sentence.
MAX_REASONS: int = 5
MIN_REASON_WEIGHT: float = 0.01

# --------------------------------------------------------------------------------------------------
# Web interface (local only)
# --------------------------------------------------------------------------------------------------
WEB_HOST: str = "127.0.0.1"  # never a public interface
WEB_PORT: int = 5000
WEB_MAX_URL_LENGTH: int = 2048
WEB_MAX_BODY_BYTES: int = 16 * 1024
