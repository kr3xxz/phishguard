"""Training additions of v1.1: real sign-in-style URLs of well-known sites, labelled legitimate.

v1.0 learned that ``/login`` means phishing, because its training data held 5,817 phishing but only
576 legitimate URLs with a sign-in word. This module selects legitimate ones from two sources read in
Phase A: sign-in-style pages that Common Crawl fetched successfully on Tranco-ranked domains (the
bundled snapshot) and Apple's curated change-password URLs.

Nothing is invented: every URL was either fetched by a public crawler with HTTP 200 or is listed by
the curators. Rules (``select_additions``): well-known domains only, never a domain that is used for
evaluation or that any phishing source knows, never a user-content host, no personal parameters, a
few URLs per domain that differ in style and format, no path that dominates, a cap on the total.
The rows go to ``data/processed/train_additions.csv``; ``train.csv`` itself stays as it was in v1.0.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config, crawlindex, data, hosting
from phishguard.features import build_feature_frame, host_registered_domain, normalise_url, parse_url, validate_url

ADDITIONS_FILENAME = "train_additions.csv"
STYLES: tuple[str, ...] = ("signin", "password", "verify", "account")

_PERSONAL_KEYS = re.compile(
    r"(?i)(?:^|[?&])(?:token|key|code|sid|session|sessionid|authsessionid|signature|sig|state|nonce|ticket|"
    r"invitecode|cifsec|flowid|orgurl|msockid|gclid)="
)
_EMBEDDED_URL = re.compile(r"(?i)https?://([^/?#&\s]+)")
_TIERS: tuple[tuple[int, str], ...] = ((1_000, "top 1,000"), (10_000, "top 10,000"), (100_000, "top 100,000"))


def _tier(rank: int) -> str:
    return next((name for limit, name in _TIERS if rank <= limit), "beyond the top 100,000")


def _host_class(host: str, domain: str) -> str:
    if host in (domain, f"www.{domain}"):
        return "main"
    return "sign-in host" if host.split(".")[0] in crawlindex.HOST_LABELS else "other subdomain"


def _path_key(path: str) -> str:
    return path.rstrip("/").lower() or "/"


def _url_problem(url: str, parsed, domain: str) -> str | None:
    """Reason why a URL is not fit to be a training example, or None."""
    if len(url) > config.ADDITIONS_MAX_URL_LENGTH:
        return "too long"
    decoded = urllib.parse.unquote(url)
    if _PERSONAL_KEYS.search(url) or _PERSONAL_KEYS.search(decoded):
        return "personal or session parameter"
    for host in _EMBEDDED_URL.findall(urllib.parse.unquote(parsed.query)):
        if host_registered_domain(host.lower().split(":")[0]) != domain:
            return "return address on another site"
    if "&amp;" in url:
        return "broken address"
    return None


def _pick_order(candidates: pd.DataFrame) -> list[int]:
    """Order in which the URLs of one registered domain are taken (positions in ``candidates``).

    Two rounds over the styles for URLs without a query string, then one round for URLs with one,
    then whatever is left, shortest first. Near-duplicates (``/login`` and ``/login/``) count once.
    """
    seen: set[tuple[str, str, bool]] = set()
    groups: dict[tuple[bool, str], list[int]] = {}
    ordered = candidates.sort_values(["length", "url"], kind="stable")
    for position, row in zip(ordered.index, ordered.itertuples()):
        key = (row.host, _path_key(row.path), row.has_query)
        if key in seen:
            continue
        seen.add(key)
        groups.setdefault((row.has_query, row.style), []).append(position)
    order: list[int] = []
    for has_query, rounds in ((False, 2), (True, 1)):
        for _ in range(rounds):
            for style in STYLES:
                queue = groups.get((has_query, style))
                if queue:
                    order.append(queue.pop(0))
    rest = [position for queue in groups.values() for position in queue]
    return order + sorted(rest, key=lambda position: (candidates.at[position, "length"], candidates.at[position, "url"]))


def select_additions(
    pages: pd.DataFrame,
    *,
    curated: Mapping[str, str],
    ranks: Mapping[str, int],
    excluded_domains: set[str],
    existing_keys: set[str],
    max_rank: int,
    per_domain: int,
    max_rows: int,
    max_path_share: float,
    seed: int = config.SEED,
) -> tuple[pd.DataFrame, dict]:
    """Choose the training additions and describe them.

    ``pages`` holds index lines (``url``, ``style``, ``status``, ``rank``); ``curated`` maps a site to
    its curated URL and ``ranks`` gives the popularity rank of a registered domain for those.
    Returns the rows (``url``, ``label`` 0, ``source``, ``domain``) sorted by URL, and statistics:
    what was dropped and why, and the mix of what was kept.
    """
    dropped: Counter[str] = Counter()
    rows: list[dict] = []
    keys: set[str] = set()

    def consider(url: str, style: str | None, status: int, rank: int | None, source: str) -> None:
        check = validate_url(url)
        if not check.ok:
            dropped["not an analysable URL"] += 1
            return
        parsed = parse_url(check.url)
        domain = host_registered_domain(parsed.host)
        if status != 200:
            reason = "not a successful page"
        elif rank is None or rank > max_rank:
            reason = "rank beyond the limit"
        elif domain in excluded_domains:
            reason = "domain reserved for evaluation or seen as phishing"
        elif hosting.is_user_content(parsed.host):
            reason = "user-content host"
        elif source == "signin_curated" and parsed.path in ("", "/") and not parsed.query and not parsed.fragment:
            reason = "home page, not an account page"
        else:
            reason = _url_problem(check.url, parsed, domain)
        key = normalise_url(check.url)
        if reason is None and key in existing_keys:
            reason = "already in the training split"
        if reason is None and key in keys:
            reason = "duplicate"
        if reason is not None:
            dropped[reason] += 1
            return
        keys.add(key)
        rows.append(
            {
                "url": check.url, "domain": domain, "host": parsed.host, "path": parsed.path,
                "has_query": bool(parsed.query), "length": len(check.url), "rank": int(rank),
                "style": style or crawlindex.signin_style(check.url) or "password", "source": source,
            }
        )

    for site, url in sorted(curated.items()):
        rank = ranks.get(host_registered_domain(parse_url(url).host)) if validate_url(url).ok else None
        consider(url, None, 200, rank, "signin_curated")
    ordered_pages = pages.sort_values("url", kind="stable")
    for row in ordered_pages.itertuples():
        consider(row.url, row.style, int(row.status), int(row.rank), "signin_crawl")

    candidates = pd.DataFrame(
        rows, columns=["url", "domain", "host", "path", "has_query", "length", "rank", "style", "source"]
    )
    picked: list[int] = []
    domains = sorted(candidates["domain"].unique())
    for index in np.random.default_rng(seed).permutation(len(domains)):
        own = candidates[candidates["domain"] == domains[index]]
        picked.extend(_pick_order(own)[:per_domain])
    dropped["more than the allowance of its domain"] += len(candidates) - len(picked)
    chosen = candidates.loc[picked].reset_index(drop=True)

    # No single path may dominate: rows of an over-represented path are dropped from the end.
    path_keys = chosen["path"].map(_path_key)
    while len(chosen):
        limit = max(int(max_path_share * len(chosen)), 1)
        over = path_keys.groupby(path_keys).cumcount() >= limit
        if not over.any():
            break
        dropped["path above its share"] += int(over.sum())
        chosen, path_keys = chosen[~over].reset_index(drop=True), path_keys[~over].reset_index(drop=True)
    available = len(chosen)
    if available > max_rows:
        dropped["above the cap on the total"] += available - max_rows
        chosen = chosen.head(max_rows)

    chosen = chosen.sort_values("url", kind="stable").reset_index(drop=True)
    host_classes = Counter(_host_class(host, domain) for host, domain in zip(chosen["host"], chosen["domain"]))
    first_segments = Counter(
        next((segment.lower() for segment in path.split("/") if segment), "(none)") for path in chosen["path"]
    )
    stats = {
        "rows": int(len(chosen)),
        "domains": int(chosen["domain"].nunique()),
        "available_before_the_cap": int(available),
        "candidates": int(len(candidates)),
        "dropped": {reason: int(count) for reason, count in dropped.items() if count},
        "by_source": {name: int(count) for name, count in chosen["source"].value_counts().items()},
        "by_style": {name: int(count) for name, count in chosen["style"].value_counts().items()},
        "by_host": dict(host_classes),
        "by_tier": dict(Counter(_tier(rank) for rank in chosen["rank"])),
        "with_query": int(chosen["has_query"].sum()),
        "first_segments": first_segments.most_common(15),
        "largest_path_share": float(chosen["path"].map(_path_key).value_counts(normalize=True).max()) if len(chosen) else 0.0,
        "rules": {"max_rank": max_rank, "per_domain": per_domain, "max_rows": max_rows, "max_path_share": max_path_share, "seed": seed},
    }
    frame = pd.DataFrame(
        {"url": chosen["url"], "label": np.int8(0), "source": chosen["source"], "domain": chosen["domain"]}
    )
    return frame, stats


_RETURN_PARAMETER = re.compile(
    r"(?i)[?&](?:next|continue|destination|goto|url|ref|redirect[a-z_]*|return[a-z_]*|target[a-z_]*|callback[a-z_]*)="
)
MAX_RULE_GAIN = 0.01  # a v1.0 one-line rule may not gain more than one point of accuracy
MAX_FIRST_SEGMENT_SHARE = 0.30
QUERY_SHARE_RANGE = (0.10, 0.40)
MIN_HOST_TYPE_SHARE = 0.10
MAX_SUBSET_RULE_ACCURACY = 0.90


def shortcut_check(train: pd.DataFrame, added: pd.DataFrame, stats: dict) -> dict:
    """Did the additions teach a one-line rule? Three parts, each with a verdict fixed in advance.

    ``train`` and ``added`` are feature tables with ``url`` and ``label``; ``stats`` is the report of
    :func:`select_additions`.

    * ``old_rules``: the one-line rules of the v1.0 audit, scored on train and on train + additions;
      none may gain more than one point of accuracy.
    * ``format_mix``: the additions must not be all one format.
    * ``sign_in_subset``: among URLs that contain a sign-in word, no single format rule may tell the
      classes apart with more than 90% balanced accuracy once the additions are in.
    """
    from phishguard import audit

    both = pd.concat([train, added], ignore_index=True)
    before = audit.shortcut_rules(audit.url_structure_table(train["url"]), train["label"])
    after = audit.shortcut_rules(audit.url_structure_table(both["url"]), both["label"])
    rules = [
        {"name": new["name"], "before": old["accuracy"], "after": new["accuracy"], "gain": new["accuracy"] - old["accuracy"]}
        for old, new in zip(before, after, strict=True)
    ]
    old_rules = {"rules": rules, "largest_gain": max(rule["gain"] for rule in rules)}
    old_rules["passed"] = bool(old_rules["largest_gain"] <= MAX_RULE_GAIN)

    rows = max(int(stats["rows"]), 1)
    first_share = stats["first_segments"][0][1] / rows if stats["first_segments"] else 0.0
    query_share = stats["with_query"] / rows
    host_shares = {name: stats["by_host"].get(name, 0) / rows for name in ("main", "sign-in host", "other subdomain")}
    checks = {
        "first path segment": first_share <= MAX_FIRST_SEGMENT_SHARE,
        "styles": all(stats["by_style"].get(style, 0) > 0 for style in STYLES),
        "query share": QUERY_SHARE_RANGE[0] <= query_share <= QUERY_SHARE_RANGE[1],
        "host types": min(host_shares.values()) >= MIN_HOST_TYPE_SHARE,
    }
    format_mix = {
        "largest_first_segment_share": first_share,
        "query_share": query_share,
        "host_shares": host_shares,
        "styles": dict(stats["by_style"]),
        "failed": [name for name, ok in checks.items() if not ok],
        "passed": all(checks.values()),
    }

    subset = both[(both["n_suspicious_words_host"] > 0) | (both["n_suspicious_words_path"] > 0)]
    phishing = (subset["label"] == 1).to_numpy()
    candidates = [
        ("has a query string", (subset["query_length"] > 0).to_numpy()),
        ("has a subdomain", (subset["n_subdomains"] > 0).to_numpy()),
        ("has exactly one path segment", (subset["path_depth"] == 1).to_numpy()),
        ("contains the word login", subset["url_norm"].str.contains("login", regex=False).to_numpy()),
        ("has a return or redirect parameter", subset["url"].str.contains(_RETURN_PARAMETER).to_numpy()),
    ]
    subset_rules = []
    for name, fires in candidates:
        rule = audit._score_rule(name, fires, phishing)
        # Both classes weighted equally: the subset is lopsided, and plain accuracy would reward a rule
        # that never fires. 0.5 = no information, 1.0 = the rule alone tells the classes apart.
        rule["balanced_accuracy"] = 0.5 + abs(rule["phishing_rate"] - rule["legitimate_rate"]) / 2
        subset_rules.append(rule)
    sign_in_subset = {
        "rows": int(len(subset)),
        "phishing": int(phishing.sum()),
        "legitimate": int((~phishing).sum()),
        "rules": subset_rules,
        "passed": bool(max(rule["balanced_accuracy"] for rule in subset_rules) <= MAX_SUBSET_RULE_ACCURACY),
    }
    return {
        "old_rules": old_rules,
        "format_mix": format_mix,
        "sign_in_subset": sign_in_subset,
        "passed": bool(old_rules["passed"] and format_mix["passed"] and sign_in_subset["passed"]),
    }


def load_additions(processed_dir: Path = config.PROCESSED_DIR) -> pd.DataFrame:
    """The saved training additions (same columns as a split)."""
    frame = pd.read_csv(
        processed_dir / ADDITIONS_FILENAME,
        dtype={"url": str, "source": str, "domain": str},
        keep_default_na=False,
        na_filter=False,
        encoding="utf-8",
    )
    frame["label"] = frame["label"].astype("int8")
    return frame


def _targeted_domains(paths) -> set[str]:
    domains: set[str] = set()
    for path in paths:
        if Path(path).is_file():
            urls = pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["url"]
            domains.update(host_registered_domain(parse_url(check.url).host) for check in map(validate_url, urls) if check.ok)
    return domains


def prepare_additions(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
    expected_sha256: str | None = None,
) -> dict:
    """Select and save the additions from the bundle, the curated list, the splits and the hold-out.

    The table is frozen (v1.3): built into the project's data folder it has to come out with
    ``config.ADDITIONS_SHA256``, or the build stops (``expected_sha256`` overrides that).
    """
    from phishguard import holdout

    by_kind = {source.kind: raw_dir / source.filename for source in data.SOURCES}
    ranks = data.load_tranco(by_kind["tranco"])
    curated = json.loads(by_kind["change_password_urls"].read_text(encoding="utf-8"))
    pages = holdout.load_bundled(config.BUNDLED_SIGNIN_PAGES, bundled_dir)
    pages["status"], pages["rank"] = pages["status"].astype(int), pages["rank"].astype(int)

    train = data.load_feature_frame("train", processed_dir)
    excluded = set(train.loc[train["label"] == 1, "domain"])
    for name in ("validation", "test"):
        excluded |= set(data.load_split(name, processed_dir)["domain"])
    excluded |= set(holdout.load_holdout(processed_dir)["domain"])
    excluded |= _targeted_domains([*config.TARGETED_SETS.values(), config.CHALLENGE_PATH])
    with open(by_kind["phishing_links"], encoding="utf-8", errors="replace") as handle:
        for line in handle:
            check = validate_url(line.strip())
            if check.ok:
                excluded.add(host_registered_domain(parse_url(check.url).host))

    has_word = ((train["n_suspicious_words_host"] > 0) | (train["n_suspicious_words_path"] > 0)).to_numpy()
    phishing_with_word = int((has_word & (train["label"] == 1).to_numpy()).sum())
    legitimate_with_word = int((has_word & (train["label"] == 0).to_numpy()).sum())
    frame, stats = select_additions(
        pages,
        curated=curated,
        ranks=ranks,
        excluded_domains=excluded,
        existing_keys=set(train["url_norm"]),
        max_rank=config.ADDITIONS_MAX_RANK,
        per_domain=config.ADDITIONS_PER_DOMAIN,
        max_rows=max(phishing_with_word - legitimate_with_word, 0),
        max_path_share=config.ADDITIONS_MAX_PATH_SHARE,
        seed=config.SEED,
    )
    path = processed_dir / ADDITIONS_FILENAME
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")
    stats["sha256"] = data.check_frozen(
        path, data.frozen_sha256(processed_dir, expected_sha256, config.ADDITIONS_SHA256), "the sign-in training additions of v1.1"
    )
    stats["train_urls_with_a_sign_in_word"] = {"phishing": phishing_with_word, "legitimate": legitimate_with_word}
    stats["excluded_domains"] = len(excluded)
    stats["pool"] = {"index_lines": int(len(pages)), "curated_urls": len(curated)}
    added = pd.concat([frame, build_feature_frame(frame["url"].tolist())], axis=1)
    stats["shortcut_check"] = shortcut_check(train, added, stats)
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "train_additions.json").write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    log(
        f"[data] training additions: {len(frame):,} legitimate sign-in-style URLs on {stats['domains']:,} domains "
        f"(cap {stats['rules']['max_rows']:,}), SHA-256 {stats['sha256'][:16]}..."
    )
    return stats
