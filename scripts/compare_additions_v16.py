"""Would other training additions have made 1.6 better? The trials behind decision D-139.

The first model that was trained as 1.6 had learned a shortcut. Under the endings that phishing uses most
(``config.DISTRUSTED_ENDINGS``) its additions held 22,538 phishing domains, all without a page, and 4,596 ordinary sites,
45% of them with one: a path had come to mean "harmless". Set N, which was to judge the model, was made by the same
builder and rewarded that. This script trains the variants that were to repair it, next to the data of 1.5, and holds
each against six rules that were written down before the first trial (``docs/PROGRESS.md``, phase E2).

Everything it scores is spent: the sets E, F and N, the sets that limit the thresholds, and the validation split. The
fits are not calibrated, so the figures lie up to a point beside those of a released model. Nothing is fetched, and no
model or table of the release is changed. It needs the tables of ``phishguard data``.

Usage:  .venv\\Scripts\\python.exe -I scripts\\compare_additions_v16.py     (about 10 minutes, one process)
Writes: reports/v16_additions.json and .md
"""

from __future__ import annotations

import json
import random
import sys
import time

import numpy as np
import pandas as pd

from phishguard import additions_v16, config, data, holdout, holdout_v15, holdout_v16, model
from phishguard.evaluate import threshold_at_fpr, threshold_with_guard
from phishguard.features import build_feature_frame, host_registered_domain, parse_url, read_host, validate_url
from phishguard.scorecard_v16 import same_ending_auc, weighted_rate

STEM = "v16_additions"
SEED = 16
REFERENCE = "none"
VARIANTS = {
    REFERENCE: "the training data of 1.5",
    "as built": "ordinary sites as the crawl has them, phishing domains without a page: the model that was rejected",
    "bare": "ordinary sites without their pages, the same phishing domains",
    "bare, no phishing": "ordinary sites without their pages only",
    "bare, half the phishing": "the same with half of the phishing domains",
    "links": "ordinary sites as the crawl has them, 45% of the phishing domains replaced by phishing links with a path",
}
LINK_SHARE = 0.45
EPSILON = 1e-9
#: (rule, measure, what it may differ from the reference by, +1 if more is worse and -1 if less is).
RULES = (
    (1, "names_with_ordinary_path_low", 0.02, +1), (2, "real_pages_high", -0.01, -1), (3, "n_home_high", -0.10, +1), (3, "n_home_weighted", -0.05, +1),
    (4, "ordinary_high", 0.0, +1), (5, "phishing_high", -0.05, -1), (5, "phishing_at_equal_alarms", -0.01, -1), (6, "validation_recall", -0.01, -1),
)
MEASURES = {
    "names_with_ordinary_path_low": "Phishing names under these endings with the path of an ordinary crawled page: Low",
    "real_pages_high": "Real phishing pages with a path under these endings: High",
    "n_home_high": "Set N, home pages of ordinary sites: High",
    "n_home_weighted": "... endings weighted by how common they are",
    "ordinary_high": "Ordinary pages of E and F: High",
    "phishing_high": "Phishing of E and F: High",
    "phishing_at_equal_alarms": "... with as many false alarms as the data of 1.5",
    "validation_recall": "Validation recall",
    "names_with_ordinary_path_high": "Phishing names with the path of an ordinary crawled page: High",
    "names_with_login_high": "... with /login: High",
    "n_deeper_high": "Set N, sites known by a deeper page: High",
    "random_pages_high": "Ordinary pages drawn at random, those under these endings: High",
    "random_auc": "Phishing against those pages, AUC",
    "random_auc_same_ending": "... compared within one ending only",
}


def bare(url: str) -> str:
    """The address without its page."""
    return "/".join(url.split("/", 3)[:3]) + "/"


def path_of(url: str) -> str:
    return url.split("://", 1)[1].partition("/")[2]


def with_paths_of(names, ordinary, seed, each: int = 3) -> list[str]:
    """Every name with ``each`` paths that belong to ordinary pages. Home pages have none to give."""
    paths = [path for path in map(path_of, ordinary) if path]
    rng = seed if isinstance(seed, random.Random) else random.Random(seed)
    return [bare(name) + rng.choice(paths) for name in names for _ in range(each)]


def half_of(listed: pd.DataFrame, seed: int) -> pd.DataFrame:
    """Half of the listed domains under each ending, with all their columns."""
    return pd.concat([group.sample(frac=0.5, random_state=seed) for _, group in listed.groupby("tld")])


def replace_by_links(listed: pd.DataFrame, links: pd.DataFrame, share: float, seed: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    """The listed domains that stay and the links that take the place of ``share`` of them, ending by ending."""
    links, kept, taken = links.sample(frac=1, random_state=seed), [], []
    for ending, group in listed.groupby("tld"):
        taken.append(links[links["ending"] == ending].head(round(share * len(group))))
        kept.append(group.sample(len(group) - len(taken[-1]), random_state=seed))
    return pd.concat(kept), pd.concat(taken)


def rules(row: dict, base: dict) -> dict[int, bool]:
    """Which of the six rules a variant meets."""
    met = {number: True for number, *_ in RULES}
    for number, key, limit, worse in RULES:
        met[number] &= worse * (row[key] - base[key] - limit) <= EPSILON
    return met


def free_links() -> pd.DataFrame:
    """One phishing link with a path for every domain under these endings that no table, set or other list has. What
    CERT Polska names, of any month, is left out as well."""
    names = {source.kind: source.filename for source in data.SOURCES}
    taken = holdout_v16.known_domains(config.PROCESSED_DIR) | set(holdout_v15.load_cert_polska()["domain"])
    for name in (holdout_v16.FILENAME, holdout_v16.SITES_FILENAME):
        taken |= set(pd.read_csv(config.PROCESSED_DIR / name)["domain"])
    taken |= {host_registered_domain(host) for kind in ("metamask", "metamask_december") for host in holdout_v15.load_metamask(config.RAW_DIR / names[kind])}
    taken |= {name for file in (config.BUNDLED_DISTRUSTED_V16, config.BUNDLED_DISTRUSTED_MORE_V16) for name in holdout.load_bundled(file)["name"]}
    taken |= set(data.load_tranco(config.RAW_DIR / names["tranco"]))
    usable: dict[str, bool] = {}
    rows = []
    for kind in holdout_v15._LINK_LISTS:
        for url in holdout.read_lines(config.RAW_DIR / names[kind]):
            host = url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].split("@")[-1].split(":")[0].lower()
            if host not in usable:
                usable[host] = bool(host and host.isascii() and "xn--" not in host and validate_url(f"https://{host}/").ok and read_host(host)[2] in config.DISTRUSTED_ENDINGS and holdout_v16.is_free(host, taken))
            if usable[host] and validate_url(url).ok and path_of(url):
                rows.append((url, host_registered_domain(host), read_host(host)[2]))
    links = pd.DataFrame(rows, columns=["url", "domain", "ending"]).drop_duplicates("url").sort_values("url")
    return links.sample(frac=1, random_state=SEED).drop_duplicates("domain")


class Trials:
    """The rows that every variant is scored on, with their features, and the rows that it is fitted on."""

    def __init__(self):
        self.popular = data.project_popular()
        self.frames = {name: self.load(name) for name in ("validation", "holdout_v13", "longtail_august")}
        self.frames |= {"E": self.load("holdout_v15"), "F": self.load("holdout_v16"), "N": self.load("distrusted_endings_v16")}
        endings, crawled, f = config.DISTRUSTED_ENDINGS, self.frames["E"], self.frames["F"]
        names, rng = sorted(f.loc[(f["label"] == 1) & f["tld"].isin(endings), "url"]), random.Random(SEED)
        rng.shuffle(names)
        self.frames["path"] = self.rows(with_paths_of(names[:400], crawled.loc[crawled["label"] == 0, "url"], rng), 1)
        self.frames["login"] = self.rows([bare(name) + "login" for name in names[:400]], 1)
        seen = pd.concat([self.load(name) for name in ("validation", "holdout_v13", "holdout_v14_december", "holdout_v14")], ignore_index=True)
        self.frames["real"] = seen[(seen["label"] == 1) & seen["tld"].isin(endings) & (seen["url"].map(path_of) != "")].reset_index(drop=True)
        ranks = data.load_tranco(config.RAW_DIR / next(source.filename for source in data.SOURCES if source.kind == "tranco"))
        self.unranked = ~self.frames["validation"]["domain"].isin(ranks).to_numpy()
        self.shares = additions_v16.shares_of_endings()
        self.fitted = data.load_training_frame(popular=self.popular, additions=data.TRAINING_ADDITIONS_V15)
        if not (config.PROCESSED_DIR / f"{additions_v16.STEM}.csv").is_file():
            additions_v16.prepare_additions_v16()
        added = self.load(additions_v16.STEM)
        self.ordinary, self.listed = added[added["label"] == 0], added[added["label"] == 1]

    def load(self, name: str) -> pd.DataFrame:
        return data.load_feature_frame(name, popular=self.popular).reset_index(drop=True)

    def rows(self, urls, label: int) -> pd.DataFrame:
        frame = build_feature_frame(list(urls), self.popular)
        frame.insert(0, "url", list(urls))
        return frame.assign(label=label, source="trial")

    def additions(self, variant: str) -> list[pd.DataFrame]:
        if variant == REFERENCE:
            return []
        ordinary, listed = self.ordinary, self.listed
        if variant.startswith("bare"):
            ordinary = self.rows(sorted({bare(url) for url in ordinary["url"]}), 0)
        if variant == "bare, no phishing":
            return [ordinary]
        if variant == "bare, half the phishing":
            return [ordinary, half_of(listed, SEED)]
        if variant == "links":
            kept, taken = replace_by_links(listed, free_links(), LINK_SHARE, SEED)
            return [ordinary, kept, self.rows(taken["url"], 1)]
        return [ordinary, listed]

    def scores(self, variant: str) -> tuple[dict[str, np.ndarray], int]:
        fitted = pd.concat([self.fitted, *self.additions(variant)], ignore_index=True)
        pipeline = model.build_pipeline("final", C=3.0)
        pipeline.fit(fitted, fitted["label"])
        result = {}
        for name, frame in self.frames.items():
            result[name] = model.phishing_scores(pipeline, frame).copy()
            lures = np.flatnonzero(model.is_lure_name(frame))  # the lure rule of 1.6: a page cannot vouch for such a name
            if len(lures):
                names = build_feature_frame([f"https://{parse_url(url).host}/" for url in frame.loc[lures, "url"]], self.popular)
                result[name][lures] = np.maximum(result[name][lures], model.phishing_scores(pipeline, names))
        return result, len(fitted)

    def measure(self, scores: dict[str, np.ndarray], alarms: int | None) -> tuple[dict, int]:
        from sklearn.metrics import roc_auc_score

        frames, wrong = self.frames, lambda *names: np.concatenate([self.frames[name]["label"] for name in names]) == 0
        tail, labels = np.concatenate([scores["holdout_v13"], scores["longtail_august"]]), frames["validation"]["label"].to_numpy()
        high = max(threshold_with_guard(labels, scores["validation"], config.TARGET_FPR, self.unranked, config.GUARD_UNRANKED_FLAGGED / config.GUARD_UNRANKED_ROWS),
                   threshold_at_fpr(~wrong("holdout_v13", "longtail_august"), tail, config.LONG_TAIL_FPR))
        medium = max(threshold_at_fpr(labels, scores["validation"], config.MEDIUM_FPR), threshold_at_fpr(~wrong("holdout_v13", "longtail_august"), tail, config.LONG_TAIL_MEDIUM_FPR))
        both, ordinary, endings = np.concatenate([scores["E"], scores["F"]]), wrong("E", "F"), np.concatenate([frames["E"]["tld"], frames["F"]["tld"]])
        here, home, n = np.isin(endings, sorted(config.DISTRUSTED_ENDINGS)), (frames["N"]["url"].map(path_of) == "").to_numpy(), scores["N"]
        alarms = int((both[ordinary] >= high).sum()) if alarms is None else alarms
        found_at = lambda count: float((both[~ordinary] > np.sort(both[ordinary])[::-1][count]).mean())
        pages, page_endings = [both[ordinary & here]], [endings[ordinary & here]]
        for name in ("holdout_v13", "longtail_august"):
            rows = wrong(name) & frames[name]["tld"].isin(config.DISTRUSTED_ENDINGS).to_numpy() & (frames[name]["source"] == "commoncrawl").to_numpy()
            pages.append(scores[name][rows])
            page_endings.append(frames[name].loc[rows, "tld"].to_numpy())
        pages, page_endings, phishing = np.concatenate(pages), np.concatenate(page_endings), both[~ordinary & here]
        return {
            "names_with_ordinary_path_low": float((scores["path"] < medium).mean()), "names_with_ordinary_path_high": float((scores["path"] >= high).mean()),
            "names_with_login_high": float((scores["login"] >= high).mean()), "real_pages_high": float((scores["real"] >= high).mean()),
            "n_home_high": float((n[home] >= high).mean()), "n_home_weighted": weighted_rate(n[home] >= high, frames["N"]["tld"].to_numpy()[home], self.shares), "n_deeper_high": float((n[~home] >= high).mean()),
            "ordinary_high": float((both[ordinary] >= high).mean()), "phishing_high": float((both[~ordinary] >= high).mean()), "phishing_at_equal_alarms": found_at(alarms),
            "phishing_at_alarms": {str(count): found_at(count) for count in (60, 120, 206, 300, 450)}, "validation_recall": float((scores["validation"][labels == 1] >= high).mean()),
            "random_pages": int(len(pages)), "random_pages_high": float((pages >= high).mean()),
            "random_auc": float(roc_auc_score(np.r_[np.ones(len(phishing)), np.zeros(len(pages))], np.r_[phishing, pages])),
            "random_auc_same_ending": same_ending_auc(phishing, endings[~ordinary & here], pages, page_endings),
        }, alarms


def markdown(report: dict) -> str:
    variants = report["variants"]
    base = variants[REFERENCE]
    percent = lambda key, value: f"{value:.3f}" if "auc" in key else f"{value:.1%}" if key != "ordinary_high" else f"{value:.2%}"
    lines = ["# v1.6: training additions that were tried and dropped", "", "Generated by `scripts/compare_additions_v16.py` (decision D-139). Fits at C = 3, not calibrated, limits by the rules of the release, the lure rule in",
             f"all of them. All rows are spent. Phishing under these endings: {report['phishing_under_the_endings']:,} domains of E and F; ordinary pages drawn at random: {base['random_pages']}.", "",
             *(f"* **{name}**: {text}, {variants[name]['training_rows']:,} training rows" for name, text in VARIANTS.items()), "", "| | " + " | ".join(variants) + " |", "|---|" + "---:|" * len(variants)]
    lines += [f"| {text} | " + " | ".join(percent(key, row[key]) for row in variants.values()) + " |" for key, text in MEASURES.items()]
    lines += [f"| Phishing of E and F at {count} false alarms | " + " | ".join(f"{row['phishing_at_alarms'][count]:.1%}" for row in variants.values()) + " |" for count in base["phishing_at_alarms"]]
    met = {name: rules(row, base) for name, row in variants.items() if name != REFERENCE}
    limits = "; ".join(f"{number}. {MEASURES[key].removeprefix('... ')} {100 * limit:+.0f}" for number, key, limit, _ in RULES)
    lines += ["", "## The six rules, written down before the first trial", "", f"Allowed difference from the data of 1.5, in points: {limits}.", "", "| Rule | " + " | ".join(met) + " |", "|---|" + "---|" * len(met),
              *(f"| {number} | " + " | ".join("met" if row[number] else "missed" for row in met.values()) + " |" for number in range(1, 7)), "",
              "No variant meets all six." if not any(all(row.values()) for row in met.values()) else "A variant meets all six.", ""]
    return "\n".join(lines)


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    started, trials, alarms = time.time(), Trials(), None
    frames, endings = trials.frames, config.DISTRUSTED_ENDINGS
    report: dict = {"seed": SEED, "phishing_under_the_endings": sum(int(((frames[name]["label"] == 1) & frames[name]["tld"].isin(endings)).sum()) for name in "EF"), "variants": {}}
    for variant in VARIANTS:
        scores, rows = trials.scores(variant)
        measured, alarms = trials.measure(scores, alarms)
        report["variants"][variant] = {"training_rows": rows, **measured}
        print(f"{variant}: {rows:,} rows, {time.time() - started:.0f} s", flush=True)
    report["false_alarms_of_the_reference"] = alarms
    (config.REPORTS_DIR / f"{STEM}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    (config.REPORTS_DIR / f"{STEM}.md").write_text(markdown(report), encoding="utf-8", newline="\n")
    print(markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
