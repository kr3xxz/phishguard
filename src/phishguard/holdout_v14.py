"""Build the first v1.4 hold-out without changing the frozen v1.3 recipe.

The project has no newer pinned phishing snapshot or Common Crawl month.  This module therefore
uses the unused rows of the pinned November v1.3 pool and phishing-list domains that no existing
table or targeted set uses.  The resulting set is domain-disjoint and reproducible.  Its report
states that it is a same-month evaluation set.

The SHA-256 is kept in ``reports/holdout_v14.json`` instead of ``config.py`` until the first set is
actually built.  A second invocation refuses to replace a set whose recorded bytes differ.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from phishguard import additions, config, data, holdout
from phishguard.integrity import sha256_file

HOLDOUT_V14_FILENAME = "holdout_v14.csv"
HOLDOUT_V14_REPORT = "holdout_v14.json"
HOLDOUT_V14_ROWS = 12_000
HOLDOUT_V14_BUNDLE = config.BUNDLED_RANDOM_PAGES_V13
HOLDOUT_V14_SOURCE_LIMITATION = (
    "The legitimate pool is from the November 2026 Common Crawl material bundled for v1.3. "
    "News rows come from the pinned GDELT files already present in the project. Both pinned phishing "
    "files supply candidate URLs, with registered-domain exclusion applied to every existing table "
    "and set. It is not a later-month crawl."
)


def _table_domains(processed_dir: Path) -> set[str]:
    """Return domains used by every existing table that a new hold-out must avoid."""
    names = (
        *config.SPLIT_NAMES,
        "train_additions",
        "train_additions_v12",
        "holdout",
        "holdout_v12",
        "holdout_v13",
    )
    domains: set[str] = set()
    for name in names:
        path = processed_dir / f"{name}.csv"
        if not path.is_file():
            raise FileNotFoundError(
                f"{path.name} is missing: the v1.4 hold-out must be built after every existing table"
            )
        domains.update(data.load_table(name, processed_dir)["domain"])
    return domains


def _set_domains() -> set[str]:
    """Return registered domains named by all permanent targeted and challenge sets."""
    paths = [*config.TARGETED_SETS.values(), *config.TARGETED_SETS_V12.values(), config.CHALLENGE_PATH]
    paths.extend(path for path in config.TARGETED_SETS_V13.values() if path.is_file())
    return additions._targeted_domains(paths)


def _raw_by_kind(raw_dir: Path) -> dict[str, list[Path]]:
    result: dict[str, list[Path]] = {}
    for source in data.SOURCES:
        result.setdefault(source.kind, []).append(raw_dir / source.filename)
    return result


def _read_gdelt(paths: list[Path]) -> list[str]:
    urls: list[str] = []
    for path in paths:
        urls.extend(data.load_gdelt_urls(path))
    return urls


def _frozen_report(path: Path, report_path: Path, expected_sha256: str | None) -> dict | None:
    """Check an existing frozen table and return its report, or return ``None`` for a new build."""
    if not path.exists():
        if report_path.exists() and not expected_sha256:
            raise data.HashMismatchError(f"{report_path.name} exists but {path.name} is missing")
        return None  # with a pinned hash a rebuild is safe: other bytes are refused (a fresh copy has the report only)
    if not report_path.is_file():
        raise data.HashMismatchError(f"{path.name} exists without its frozen {report_path.name}")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    actual = sha256_file(path)
    recorded = report.get("sha256")
    if recorded != actual:
        raise data.HashMismatchError(
            f"{path.name} has SHA-256 {actual}, but its frozen report records {recorded}"
        )
    if expected_sha256 and actual != expected_sha256:
        raise data.HashMismatchError(
            f"{path.name} has SHA-256 {actual}, expected the supplied frozen value {expected_sha256}"
        )
    return report


def prepare_holdout_v14(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    *,
    expected_sha256: str | None = None,
    n_rows: int = HOLDOUT_V14_ROWS,
    log: Callable[[str], None] = print,
) -> dict:
    """Build and freeze ``holdout_v14.csv`` using the v1.3 hold-out recipe.

    Existing bytes are checked and returned unchanged.  ``expected_sha256`` is useful in tests and
    lets a later release pin the first frozen set in configuration without changing this builder.
    """
    processed_dir = Path(processed_dir)
    reports_dir = Path(reports_dir)
    path = processed_dir / HOLDOUT_V14_FILENAME
    report_path = reports_dir / HOLDOUT_V14_REPORT
    frozen = _frozen_report(path, report_path, expected_sha256)
    if frozen is not None:
        log(
            f"[data] hold-out of v1.4: {frozen['rows']:,} rows, SHA-256 {frozen['sha256'][:16]}... "
            "(frozen bytes verified)"
        )
        return frozen

    by_kind = _raw_by_kind(Path(raw_dir))
    older_phishing = holdout.read_lines(by_kind["phishing_links"][0])
    phishing_urls = older_phishing + holdout.read_lines(by_kind["phishing_links_newer"][0])
    crawl_pages = holdout.load_bundled(HOLDOUT_V14_BUNDLE, bundled_dir)
    crawl_pages["domain_pages"] = crawl_pages["domain_pages"].astype(int)
    news_paths = [
        path
        for kind in ("gdelt_events", "gdelt_holdout", "gdelt_holdout_v12", "gdelt_holdout_v13")
        for path in by_kind.get(kind, [])
    ]
    news_urls = _read_gdelt(news_paths)

    known = _table_domains(processed_dir) | _set_domains()
    validation = data.load_split("validation", processed_dir)
    frame, stats = holdout.build_holdout(
        phishing_urls=phishing_urls,
        crawl_pages=crawl_pages,
        news_urls=news_urls,
        known_domains=known,
        mix=holdout.mix_of(validation),
        n_rows=n_rows,
        seed=config.SEED + 14,
    )
    processed_dir.mkdir(parents=True, exist_ok=True)
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")
    digest = sha256_file(path)
    if expected_sha256 and digest != expected_sha256:
        path.unlink()
        raise data.HashMismatchError(
            f"{HOLDOUT_V14_FILENAME} has SHA-256 {digest}, expected the supplied frozen value {expected_sha256}"
        )
    stats.update(
        {
            "filename": HOLDOUT_V14_FILENAME,
            "sha256": digest,
            "source_limitation": HOLDOUT_V14_SOURCE_LIMITATION,
            "bundle": HOLDOUT_V14_BUNDLE,
            "known_domains_excluded": len(known),
            "older_phishing_domains_in_pool": len(holdout.registered_domains_of(older_phishing)),
        }
    )
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    log(
        f"[data] hold-out of v1.4: {len(frame):,} rows, {100 * frame['label'].mean():.2f}% phishing, "
        f"{stats['distinct_domains']:,} domains, SHA-256 {digest[:16]}..."
    )
    return stats

