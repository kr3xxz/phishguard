"""Should a subdomain of a popular domain share that domain's popularity? (v1.1, decision D-059)

A popular registered domain can be one site (``my.bank.example`` belongs to the bank) or a platform
whose subdomains belong to its users (``victim-update.platform.example``). The hosting list names the
platforms we know. This script measures what happens on the ones nobody has listed.

Validation only: nothing here touches the test split or the fresh hold-out. Every variant is fitted
on the training split plus the Phase B additions and judged on validation at the guarded threshold;
the targeted sets are only scored.

Variants (who earns the popularity tiers of the registered domain):

  main+sub     the main and sign-in hosts, and any other subdomain (Phase C as first built)
  main, words  the main and sign-in hosts only; on any other subdomain sign-in words count in full
  main only    the main and sign-in hosts only; any other subdomain earns no tier, and its sign-in
               words are not held against it (the released rule)

Protocols (which hosting list the features are computed with):

  full list          the list as it ships. It was built with what train AND validation showed, so
                     validation cannot contain a platform that the list does not know.
  training evidence  the list without every entry that has no phishing row in the training split
                     and is not named in the brief. The validation rows on those platforms now look
                     like what a platform nobody listed looks like in real use.

Writes reports/subdomain_credit.json and reports/subdomain_credit.md.

Usage:  .venv\\Scripts\\python.exe -W ignore -I scripts\\compare_subdomain_credit.py
"""

from __future__ import annotations

import collections
import contextlib
import json
import sys
import time

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from phishguard import config, data, evaluate, features, hosting, model, reputation

C = 3.0
TIER_NAMES = [name for _, name in config.POPULARITY_TIERS]
SUB = [f"other_subdomain_{name}" for name in TIER_NAMES]  # columns that exist only in this script
WORDS = "sign_in_words_unvouched"
VARIANTS = (
    ("main+sub", "main and sign-in hosts, and any other subdomain (Phase C as first built)"),
    ("main, words", "main and sign-in hosts only; sign-in words count on other subdomains"),
    ("main only", "main and sign-in hosts only; other subdomains: no tier, sign-in words not held against them (released)"),
)


@contextlib.contextmanager
def hosting_list_without(entries: set[str]):
    """Run a block with some entries taken off the user-content list, then put the list back."""
    saved = config.USER_CONTENT_DOMAINS, config.USER_CONTENT_HOSTS
    config.USER_CONTENT_DOMAINS, config.USER_CONTENT_HOSTS = saved[0] - entries, saved[1] - entries
    hosting.user_content_platform.cache_clear()
    try:
        yield
    finally:
        config.USER_CONTENT_DOMAINS, config.USER_CONTENT_HOSTS = saved
        hosting.user_content_platform.cache_clear()


def with_other_subdomains(table: pd.DataFrame, popular: reputation.PopularDomains) -> pd.DataFrame:
    """Feature table plus one column per tier for URLs on "another subdomain" of a popular domain.

    The released features leave these columns out; here they are rebuilt with the same rule
    (``reputation.vouch``), so that the first design can still be measured.
    """
    frame = pd.concat([table.reset_index(drop=True), features.build_feature_frame(table["url"].tolist(), popular)], axis=1)
    mismatch = (frame[["brand_in_subdomain", "brand_in_domain", "brand_typo"]].sum(axis=1) > 0).tolist()
    flags = np.zeros((len(frame), len(SUB)), dtype=np.float32)  # the type of every other feature column
    for row, (url, impostor) in enumerate(zip(frame["url"].tolist(), mismatch, strict=True)):
        vouched = reputation.vouch(features.parse_url(features.refang(url.strip())), popular, brand_mismatch=impostor)
        if vouched.kind == "sub":
            flags[row, TIER_NAMES.index(vouched.tier)] = 1.0
    return pd.concat([frame, pd.DataFrame(flags, columns=SUB)], axis=1)


def treat(frame: pd.DataFrame, variant: str) -> tuple[pd.DataFrame, list[str]]:
    """The feature table and the numeric features of one variant."""
    names = list(features.FEATURE_NAMES)
    if variant == "main+sub":
        cut = names.index(WORDS)  # the column order of the Phase C build: main tiers, other-subdomain tiers, words
        return frame, [*names[:cut], *SUB, *names[cut:]]
    if variant == "main, words":
        frame = frame.copy()
        other = (frame[SUB].sum(axis=1) > 0).to_numpy()
        words = (frame["n_suspicious_words_host"] + frame["n_suspicious_words_path"]).to_numpy()
        frame.loc[other, WORDS] = words[other]
    return frame, names


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    started = time.time()
    popular = data.project_popular()
    baseline = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
    guard_rate = config.GUARD_UNRANKED_FLAGGED / config.GUARD_UNRANKED_ROWS
    train_table = pd.concat([data.load_split("train"), data.load_table("train_additions")], ignore_index=True)
    validation_table = data.load_split("validation")
    targeted = {
        name: pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")[["url"]]
        for name, path in config.TARGETED_SETS.items()
    }

    # ---- list entries whose only evidence is validation
    brief = config.USER_CONTENT_GROUPS["named in the brief"] | config.SHORTENER_DOMAINS
    phishing_train = data.load_split("train")
    phishing_train = phishing_train.loc[phishing_train["label"] == 1, "url"]
    seen = collections.Counter(hosting.user_content_platform(features.parse_url(url).host) for url in phishing_train)
    removed = sorted(entry for entry in (config.USER_CONTENT_DOMAINS | config.USER_CONTENT_HOSTS) - brief if seen.get(entry, 0) == 0)
    platform = [hosting.user_content_platform(features.parse_url(url).host) for url in validation_table["url"]]
    on_removed = np.isin(np.array(platform, dtype=object), removed)
    print(f"list entries with no phishing row in train and not named in the brief: {len(removed)}: {', '.join(removed)}")

    y = validation_table["label"].to_numpy()
    legitimate = y == 0
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    unranked = ~validation_table["domain"].isin(data.load_tranco(config.RAW_DIR / tranco.filename)).to_numpy()
    print(f"validation rows on those platforms: phishing {int((on_removed & ~legitimate).sum()):,}, "
          f"legitimate {int((on_removed & legitimate).sum()):,}", flush=True)

    rows = []
    for protocol, entries in (("full list", set()), ("training evidence", set(removed))):
        t0 = time.time()
        with hosting_list_without(entries):
            train = with_other_subdomains(train_table, popular)
            validation = with_other_subdomains(validation_table, popular)
            sets = {name: with_other_subdomains(table, popular) for name, table in targeted.items()}
        print(f"[{protocol}] features in {time.time() - t0:.0f} s", flush=True)
        for variant, description in VARIANTS:
            t0 = time.time()
            fit_frame, numeric = treat(train, variant)
            pipeline = model.build_pipeline("final", C=C, numeric_features=numeric).fit(fit_frame, fit_frame["label"])
            scores = pipeline.decision_function(treat(validation, variant)[0])
            threshold = evaluate.threshold_with_guard(y, scores, config.TARGET_FPR, unranked, guard_rate)
            medium = evaluate.threshold_at_fpr(y, scores, config.MEDIUM_FPR)
            flagged = scores >= threshold
            row = {
                "protocol": protocol, "variant": variant, "description": description,
                "pr_auc": float(average_precision_score(y, scores)), "roc_auc": float(roc_auc_score(y, scores)),
                "recall": float(flagged[~legitimate].mean()), "fpr": float(flagged[legitimate].mean()),
                "unranked_fpr": float(flagged[legitimate & unranked].mean()),
                "recall_change_vs_v10": float(flagged[~legitimate].mean()) - baseline["validation"]["recall"],
                "removed_platforms": {
                    "phishing_rows": int((on_removed & ~legitimate).sum()), "caught": int(flagged[on_removed & ~legitimate].sum()),
                    "legitimate_rows": int((on_removed & legitimate).sum()), "flagged": int(flagged[on_removed & legitimate].sum()),
                },
                "sets": {}, "fit_seconds": round(time.time() - t0, 1),
            }
            for name, frame in sets.items():
                set_scores = pipeline.decision_function(treat(frame, variant)[0])
                row["sets"][name] = {"rows": int(len(frame)), "high": int((set_scores >= threshold).sum()),
                                     "medium_or_high": int((set_scores >= medium).sum())}
            rows.append(row)
            s = row["sets"]
            print(f"[{protocol}] {variant}: PR-AUC {row['pr_auc']:.4f} recall {row['recall']:.2%} ({100 * row['recall_change_vs_v10']:+.2f} points vs v1.0) "
                  f"FPR {row['fpr']:.2%} unranked FPR {row['unranked_fpr']:.2%} | removed platforms: phishing caught "
                  f"{row['removed_platforms']['caught']}/{row['removed_platforms']['phishing_rows']} | sign-in set "
                  f"{s['legit_signin']['high']}/{s['legit_signin']['medium_or_high']} of {s['legit_signin']['rows']} | look-alikes "
                  f"{s['lookalike_tricks']['high']}/{s['lookalike_tricks']['rows']} | hosted {s['hosted_phishing']['high']}/"
                  f"{s['hosted_phishing']['rows']} ({row['fit_seconds']:.0f} s)", flush=True)

    report = {
        "seed": config.SEED, "C": C, "train_rows": int(len(train_table)), "validation_rows": int(len(validation_table)),
        "guard_max_rate": guard_rate, "v1.0_validation_recall": baseline["validation"]["recall"],
        "removed_entries": removed, "variants": rows, "seconds": round(time.time() - started, 1),
    }
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (config.REPORTS_DIR / "subdomain_credit.json").write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")

    lines = [
        "# Does a subdomain share the popularity of its registered domain? (v1.1, decision D-059)", "",
        "Generated by `scripts/compare_subdomain_credit.py`. Validation only; the test split and the fresh hold-out are not read. "
        f"Fitted on train + additions ({report['train_rows']:,} rows), judged on validation ({report['validation_rows']:,} rows) at the "
        f"guarded threshold (FPR <= 1%, unranked legitimate URLs flagged at most {guard_rate:.4%} of the time). "
        f"v1.0 validation recall: {baseline['validation']['recall']:.2%}.", "",
        f"Protocol \"training evidence\": the hosting list without the {len(removed)} entries that have no phishing row in the training "
        "split and are not named in the brief (" + ", ".join(f"`{entry}`" for entry in removed) + "). Validation has "
        f"{rows[0]['removed_platforms']['phishing_rows']:,} phishing and {rows[0]['removed_platforms']['legitimate_rows']:,} legitimate rows "
        "on those platforms.", "",
        "| Hosting list | Who earns the popularity tiers | PR-AUC | Recall | vs v1.0 (points) | FPR | Phishing on the removed platforms caught "
        "| Sign-in set High | Sign-in set Medium or High | Look-alikes caught | Hosted caught |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        s, removed_rows = row["sets"], row["removed_platforms"]
        lines.append(
            f"| {row['protocol']} | {row['variant']}: {row['description']} | {row['pr_auc']:.4f} | {row['recall']:.2%} | "
            f"{100 * row['recall_change_vs_v10']:+.2f} | {row['fpr']:.2%} | {removed_rows['caught']:,} of {removed_rows['phishing_rows']:,} | "
            f"{s['legit_signin']['high']} of {s['legit_signin']['rows']} | {s['legit_signin']['medium_or_high']} of {s['legit_signin']['rows']} | "
            f"{s['lookalike_tricks']['high']} of {s['lookalike_tricks']['rows']} | {s['hosted_phishing']['high']} of {s['hosted_phishing']['rows']} |"
        )
    (config.REPORTS_DIR / "subdomain_credit.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"reports written; total {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
