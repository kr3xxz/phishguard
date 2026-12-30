"""Descriptive statistics of the data: URL structure per class, the shortcut check, feature summaries.

Everything here only counts and compares; nothing is modified and nothing is downloaded.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from phishguard.features import (
    FEATURE_NAMES,
    SPEC_BY_NAME,
    is_ip_host,
    parse_url,
    registered_domain,
    split_host,
    strip_www,
)

CLASS_NAMES: dict[int, str] = {0: "legitimate", 1: "phishing"}


def url_structure_table(urls: pd.Series) -> pd.DataFrame:
    """One row per URL with the structural facts the audit looks at (computed on the raw text)."""
    values = urls.tolist()
    parsed = [parse_url(url) for url in values]
    table = pd.DataFrame(
        {
            "length": [len(url) for url in values],
            "scheme": [part.scheme or "none" for part in parsed],
            "www": [part.host.startswith("www.") for part in parsed],
            "subdomain": [bool(split_host(strip_www(part.host))[0]) for part in parsed],
            "path": [part.path not in ("", "/") for part in parsed],
            "root_slash": [part.path == "/" for part in parsed],
            "query": [bool(part.query) for part in parsed],
            "fragment": [bool(part.fragment) for part in parsed],
            "ip_host": [is_ip_host(part.host) for part in parsed],
            "port": [bool(part.port) for part in parsed],
            "userinfo": [bool(part.userinfo) for part in parsed],
            "tld": [split_host(part.host)[2] or "(none)" for part in parsed],
        },
        index=urls.index,
    )
    table["bare_homepage"] = ~table["path"] & ~table["query"] & ~table["fragment"]
    table["exact_https_www"] = (
        (table["scheme"] == "https") & table["www"] & table["bare_homepage"] & ~table["root_slash"]
    )
    return table


def _length_summary(lengths: pd.Series) -> dict:
    values = lengths.to_numpy()
    p05, p25, p50, p75, p95, p99 = np.percentile(values, [5, 25, 50, 75, 95, 99])
    return {
        "min": int(values.min()),
        "p05": float(p05),
        "p25": float(p25),
        "median": float(p50),
        "mean": float(values.mean()),
        "p75": float(p75),
        "p95": float(p95),
        "p99": float(p99),
        "max": int(values.max()),
    }


def _class_summary(table: pd.DataFrame, domains: pd.Series, top: int = 15) -> dict:
    domain_counts = domains.value_counts()
    return {
        "rows": int(len(table)),
        "length": _length_summary(table["length"]),
        "scheme": {name: float((table["scheme"] == name).mean()) for name in ("https", "http", "none")},
        "www_rate": float(table["www"].mean()),
        "subdomain_rate": float(table["subdomain"].mean()),
        "path_rate": float(table["path"].mean()),
        "root_slash_rate": float(table["root_slash"].mean()),
        "query_rate": float(table["query"].mean()),
        "fragment_rate": float(table["fragment"].mean()),
        "bare_homepage_rate": float(table["bare_homepage"].mean()),
        "ip_host_rate": float(table["ip_host"].mean()),
        "port_rate": float(table["port"].mean()),
        "userinfo_rate": float(table["userinfo"].mean()),
        "distinct_domains": int(domain_counts.size),
        "top10_domain_share": float(domain_counts.head(10).sum() / max(len(table), 1)),
        "top_tlds": [[name, int(count)] for name, count in table["tld"].value_counts().head(top).items()],
        "top_domains": [[name, int(count)] for name, count in domain_counts.head(top).items()],
    }


def _score_rule(name: str, fires: np.ndarray, phishing: np.ndarray) -> dict:
    """Score a yes/no rule as if it were the whole classifier (in its better direction)."""
    legitimate_rate = float(fires[~phishing].mean())
    phishing_rate = float(fires[phishing].mean())
    says_legitimate = legitimate_rate >= phishing_rate
    predicted_phishing = ~fires if says_legitimate else fires
    return {
        "name": name,
        "legitimate_rate": legitimate_rate,
        "phishing_rate": phishing_rate,
        "indicates": "legitimate" if says_legitimate else "phishing",
        "accuracy": float((predicted_phishing == phishing).mean()),
    }


def _best_length_rule(lengths: np.ndarray, phishing: np.ndarray) -> dict:
    """The single URL-length cut-off that separates the classes best."""
    best_cut, best_accuracy = int(lengths.min()), 0.0
    for cut in np.unique(np.percentile(lengths, np.arange(1, 100)).astype(int)):
        accuracy = float(((lengths > cut) == phishing).mean())
        accuracy = max(accuracy, 1.0 - accuracy)
        if accuracy > best_accuracy:
            best_cut, best_accuracy = int(cut), accuracy
    return _score_rule(f"URL is at most {best_cut} characters long", lengths <= best_cut, phishing)


def shortcut_rules(table: pd.DataFrame, labels: pd.Series) -> list[dict]:
    """Trivial patterns scored as one-line classifiers. Near-perfect scores reveal dataset shortcuts."""
    phishing = labels.to_numpy() == 1
    rules = [
        ("scheme is https", (table["scheme"] == "https").to_numpy()),
        ("host starts with www.", table["www"].to_numpy()),
        ("no slash at all after the host", (table["bare_homepage"] & ~table["root_slash"]).to_numpy()),
        ("matches https://www.<host> exactly (no path, no slash)", table["exact_https_www"].to_numpy()),
        ("no path, query or fragment (bare homepage)", table["bare_homepage"].to_numpy()),
        ("host is the registered domain only (no subdomain besides www)", (~table["subdomain"]).to_numpy()),
    ]
    scored = [_score_rule(name, fires, phishing) for name, fires in rules]
    scored.append(_best_length_rule(table["length"].to_numpy(), phishing))
    return scored


def audit(frame: pd.DataFrame) -> dict:
    """Describe a cleaned frame: size, class balance, per-class URL structure and the shortcut check."""
    table = url_structure_table(frame["url"])
    domains = frame["domain"] if "domain" in frame.columns else frame["url"].map(registered_domain)
    report: dict = {
        "rows": int(len(frame)),
        "phishing_share": float((frame["label"] == 1).mean()),
        "distinct_domains": int(domains.nunique()),
        "by_source": {name: int(count) for name, count in frame["source"].value_counts().items()},
        "classes": {},
    }
    for label, name in CLASS_NAMES.items():
        mask = frame["label"] == label
        report["classes"][name] = _class_summary(table[mask], domains[mask])
    report["shortcuts"] = shortcut_rules(table, frame["label"])
    return report


# --------------------------------------------------------------------------------------------------
# Feature summary (Phase 2): bad values, per-class statistics and single-feature separation
# --------------------------------------------------------------------------------------------------


def _auc(values: np.ndarray, phishing: np.ndarray) -> float | None:
    """ROC-AUC of one feature used alone as the score; ``None`` when a class is missing."""
    if len(values) == 0 or phishing.all() or not phishing.any():
        return None
    return float(roc_auc_score(phishing, values))


def feature_summary(frame: pd.DataFrame, top_tlds: int = 25) -> dict:
    """Inspect a feature table: NaN/inf counts, per-class statistics and how well each feature separates.

    ``auc`` is the ROC-AUC of the feature on its own (0.5 = useless, 0 or 1 = perfect separation,
    which would point to a shortcut). It is also computed inside bare URLs and inside deep URLs,
    because the path/no-path mix otherwise dominates every comparison.
    """
    phishing = frame["label"].to_numpy() == 1
    deep = (frame["path_length"].to_numpy() > 0) | (frame["query_length"].to_numpy() > 0)
    rows = []
    for name in FEATURE_NAMES:
        raw = frame[name].to_numpy(dtype=np.float64)
        values = np.nan_to_num(raw, nan=0.0, posinf=0.0, neginf=0.0)
        rows.append(
            {
                "feature": name,
                "group": SPEC_BY_NAME[name].group,
                "nan": int(np.isnan(raw).sum()),
                "inf": int(np.isinf(raw).sum()),
                "legitimate_mean": float(values[~phishing].mean()),
                "phishing_mean": float(values[phishing].mean()),
                "legitimate_median": float(np.median(values[~phishing])),
                "phishing_median": float(np.median(values[phishing])),
                "legitimate_nonzero": float((values[~phishing] != 0).mean()),
                "phishing_nonzero": float((values[phishing] != 0).mean()),
                "auc": _auc(values, phishing),
                "auc_bare": _auc(values[~deep], phishing[~deep]),
                "auc_deep": _auc(values[deep], phishing[deep]),
            }
        )
    tld_counts = frame.groupby("tld")["label"].agg(["size", "mean"]).sort_values("size", ascending=False).head(top_tlds)
    return {
        "rows": int(len(frame)),
        "phishing_share": float(phishing.mean()),
        "deep_share": float(deep.mean()),
        "nan_total": int(sum(row["nan"] for row in rows)),
        "inf_total": int(sum(row["inf"] for row in rows)),
        "features": rows,
        "distinct_tlds": int(frame["tld"].nunique()),
        "top_tlds": [
            {"tld": str(tld), "rows": int(row["size"]), "phishing_share": float(row["mean"])}
            for tld, row in tld_counts.iterrows()
        ],
    }
