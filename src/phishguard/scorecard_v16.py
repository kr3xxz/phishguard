"""The v1.6 scorecard: model 1.6 against model 1.5 on rows that neither has learned from.

Three evaluation sets are scored, once, for the final model (``docs/BRIEF_V1_6.md``, sections 3 and 5):

* F (``holdout_v16.csv``): domains that CERT Polska first listed in December 2026 and that set E of v1.5 did not take,
  and December pages of the crawl;
* N (``distrusted_endings_v16.csv``): ordinary sites under the endings that phishing uses most. Only the frozen part
  counts, the other part was development data;
* L (``lure_names_v16.csv``): invented lure names, each alone and with the pages of real ordinary sites behind it.

Measured apart: detection at its thresholds on F, false alarms on N, and how well it tells the two kinds apart under the
same endings, whatever the threshold. The verdicts of model 1.5 were frozen before any v1.6 model existed. Nothing is
tuned here.

A first model was scored on these sets and rejected (decision D-139): its additions and set N came from one builder, and
it had learned that under these endings a path means a harmless page. The released model is fitted on the tables of 1.5.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from phishguard import config, holdout_v16, scorecard, scorecard_v14, scorecard_v15

RESAMPLES = scorecard_v14.RESAMPLES
SEED = 20261224  # fixed before a v1.6 model was scored on these sets
SCORECARD_STEM = "v16_scorecard"
HOLDOUT_USES_FILENAME = "v16_holdout_uses.json"
LIMIT_OPTIONS_FILENAME = "v16_long_tail_options.md"
BASELINE = "v16_baseline.json"
BASELINE_SCORES = "v16_baseline_scores.csv"
LEVELS = ("High", "Medium", "Low")
#: The kinds of lure names that the rule of v1.6 recognises.
READ_KINDS = tuple(kind for kind in holdout_v16.LURE_KINDS if kind != "typing error")
#: What the archived model 1.5 calls High on sets that were spent before v1.6: (rows at High, rows). MetaMask's December
#: names, the phishing links of December, and the ordinary sites under sold endings (the half that was frozen).
SPENT_OF_1_5 = {"MetaMask": (1_281, 2_000), "links": (1_110, 1_417), "sold": (151, 1_535)}
#: For a rebuilt copy of the project, which has no archive (``models/archive/metadata_1.5.json``).
VALIDATION_RECALL_OF_1_5 = 0.6984694221562943

# Limits of the brief, section 5
F_ROWS = 10_723
MAX_N_SHARE_OF_OLD_RATE = 0.5
MAX_N_MEDIUM_SHARE_OF_OLD_RATE = 2 / 3
MAX_F_FPR = 0.02
MAX_F_LOSS = 0.07
MAX_F_MEDIUM_LOSS = 0.02
FLAGGED_SITES = 0.10
MIN_SEPARATION_GAIN = 0.10
MAX_SPENT_LOSS = 0.01
MAX_VALIDATION_LOSS = 0.01
_EPSILON = 1e-9  # a number exactly on a limit is inside it


# --------------------------------------------------------------------------------------------------
# The target table
# --------------------------------------------------------------------------------------------------


def targets(summary: dict) -> list[dict]:
    """The fourteen targets of the brief, each with what was measured and PASS, FAIL or NOT VERIFIED."""
    lines: list[dict] = []

    def add(number: int, target: str, measured: str, verdict: bool | str) -> None:
        lines.append({"number": number, "target": target, "measured": measured, "verdict": verdict if isinstance(verdict, str) else "PASS" if verdict else "FAIL"})

    def against(part: dict) -> str:
        return f"{part['new']:.2%} against {part['old']:.2%} ({100 * (part['new'] - part['old']):+.2f} points)"

    f, n, apart, spent, targeted, shared = summary["f"], summary["n"]["frozen"], summary["separation"], summary["spent"], summary["targeted"], summary["overlaps"]
    used = shared["trained_on_the_material_of_n"]
    add(1, "F, N and L as described, no domain in common with any table, no index block both trained on and judging",
        f"F has {f['rows']:,} rows, {f['phishing']:,} of them phishing; {shared['domains']} shared domains; the material of N is {'' if used else 'not '}trained on", f["rows"] == F_ROWS and not shared["domains"] and not used)
    add(2, "Model 1.5 scored once on F, N and L before any v1.6 model", "verdicts of 1.5 on file for all three" if summary["baseline_on_file"] else "no baseline", bool(summary["baseline_on_file"]))
    add(3, "N, frozen: ordinary sites at High at most half the rate of 1.5", against(n["high"]), n["high"]["new"] <= MAX_N_SHARE_OF_OLD_RATE * n["high"]["old"] + _EPSILON)
    add(4, "N, frozen: ordinary sites at Medium or High at most two thirds of the rate of 1.5", against(n["medium_or_high"]),
        n["medium_or_high"]["new"] <= MAX_N_MEDIUM_SHARE_OF_OLD_RATE * n["medium_or_high"]["old"] + _EPSILON)
    add(5, "N, frozen, endings weighted by how common they are among crawled sites: at High below 1.5", against(n["weighted"]), n["weighted"]["new"] < n["weighted"]["old"])
    add(6, "F: crawled ordinary pages at High at most 2.0%", f"{f['legitimate_at_high']['new']:.2%} (1.5: {f['legitimate_at_high']['old']:.2%})", f["legitimate_at_high"]["new"] <= MAX_F_FPR + _EPSILON)
    add(7, "F: phishing at High no more than 7 points below 1.5", against(f["recall_at_own_threshold"]), f["recall_at_own_threshold"]["difference"] >= -MAX_F_LOSS - _EPSILON)
    add(8, "F: phishing at Medium or High no more than 2 points below 1.5", against(f["medium_or_high"]), f["medium_or_high"]["difference"] >= -MAX_F_MEDIUM_LOSS - _EPSILON)
    add(9, "F's phishing under distrusted endings, against N: recall with one site in ten flagged at least 10 points above 1.5", against(apart), apart["difference"] >= MIN_SEPARATION_GAIN - _EPSILON)
    milder, pages, before = (sum(summary["lures"][kind][key] for kind in READ_KINDS) for key in ("milder", "pages", "milder_in_1_5"))
    add(10, "L, the four kinds that the rule reads: never at a lower level with an ordinary page behind the name", f"{milder} of {pages:,} pages lower the level (1.5: {before})", not milder)
    add(11, "Spent sets: MetaMask's December names and the December links at High at most 1 point below 1.5, ordinary sites under sold endings at most 1 point above",
        f"MetaMask {against(spent['MetaMask'])}; links {against(spent['links'])}; sold endings {against(spent['sold'])}",
        min(spent["MetaMask"]["difference"], spent["links"]["difference"]) >= -MAX_SPENT_LOSS - _EPSILON and spent["sold"]["difference"] <= MAX_SPENT_LOSS + _EPSILON)
    lost = scorecard_v15._losses(targeted, "1.5")
    low = {name: targeted["new"][name]["low"] for name in ("lookalike_tricks", "lookalike_unlisted")}
    add(12, "The fixed sets that 1.5 was held to: no loss against 1.5, no look-alike at Low", ("no count is worse" if not lost else "worse: " + "; ".join(lost)) +
        f"; {low['lookalike_tricks']} and {low['lookalike_unlisted']} look-alikes at Low (1.5: {targeted['old']['lookalike_tricks']['low']} and {targeted['old']['lookalike_unlisted']['low']})",
        not lost and not any(low.values()))
    recall, earlier = summary["validation"]["operating"]["recall"], summary["validation_recall_of_1_5"]
    add(13, "Validation recall no more than 1.0 point below 1.5", against({"new": recall, "old": earlier}), recall >= earlier - MAX_VALIDATION_LOSS - _EPSILON)
    add(14, "Tables, reports and the recipe pinned by hash, the suite passes, 1.2 to 1.5 can be put back, a fresh copy gives the same model",
        "answered by the build, the suite and the rollback check, see the final audit", "NOT VERIFIED")
    return lines


# --------------------------------------------------------------------------------------------------
# How the numbers are made
# --------------------------------------------------------------------------------------------------


def paired(now, before, groups=None) -> dict:
    """Two rates on the same rows, their difference and its 95% interval. ``groups`` are drawn whole (rows of one index
    block or one day are alike); without them every row is drawn by itself."""
    now, before = np.asarray(now, dtype=float), np.asarray(before, dtype=float)
    _, group = np.unique(np.arange(len(now)) if groups is None else np.asarray(groups), return_inverse=True)
    size, gain = np.bincount(group), np.bincount(group, weights=now - before)
    draws = np.random.default_rng(SEED).multinomial(len(size), np.full(len(size), 1 / len(size)), size=RESAMPLES)
    low, high = np.quantile((draws @ gain) / (draws @ size), [0.025, 0.975])
    return {"rows": int(len(now)), "new": float(now.mean()), "old": float(before.mean()), "difference": float(now.mean() - before.mean()), "low": float(low), "high": float(high)}


def recall_when_flagged(phishing, sites, share: float) -> float:
    """The share of phishing above the best threshold that flags no more than ``share`` of the ordinary sites."""
    ordered = np.sort(np.asarray(sites, dtype=float))[::-1]
    return float((np.asarray(phishing, dtype=float) > ordered[int(share * len(ordered) + _EPSILON)]).mean())


def same_ending_auc(phishing, phishing_endings, sites, site_endings, *, at_least: tuple[int, int] = (5, 8)) -> float:
    """The chance that a phishing name scores above an ordinary site of the same ending: the mean over the endings with
    enough of both, weighted by their phishing names. What the ending itself says cancels out."""
    from sklearn.metrics import roc_auc_score

    phishing, sites, phishing_endings, site_endings = (np.asarray(values) for values in (phishing, sites, phishing_endings, site_endings))
    parts = []
    for ending in np.unique(phishing_endings):
        bad, good = phishing[phishing_endings == ending], sites[site_endings == ending]
        if len(bad) >= at_least[0] and len(good) >= at_least[1]:
            parts.append((len(bad), roc_auc_score(np.r_[np.ones(len(bad)), np.zeros(len(good))], np.r_[bad, good])))
    return float(np.average([auc for _, auc in parts], weights=[weight for weight, _ in parts])) if parts else float("nan")


def weighted_rate(flagged, endings, shares: dict[str, float]) -> float:
    """The rate of flagged sites when every ending counts by its share among crawled sites."""
    flagged, endings = np.asarray(flagged, dtype=float), np.asarray(endings)
    names = np.unique(endings)
    return float(np.average([flagged[endings == name].mean() for name in names], weights=[shares.get(name, 0.0) for name in names]))


def lures(table, levels, old_levels) -> dict:
    """For every kind of lure name: the levels of the bare names and of the pages, for both models, and how many pages
    stand at a lower level than the bare name before them."""
    rank = {level: position for position, level in enumerate(reversed(LEVELS))}
    alone, result = (table["behind"] == "nothing").to_numpy(), {}
    for kind in table["kind"].unique():
        here = (table["kind"] == kind).to_numpy()
        entry = {"hosts": int((here & alone).sum()), "pages": int((here & ~alone).sum())}
        for suffix, verdicts in (("", np.asarray(levels)), ("_in_1_5", np.asarray(old_levels))):
            bare = dict(zip(table["host"][alone], verdicts[alone], strict=True))
            entry["milder" + suffix] = sum(rank[level] < rank[bare[host]] for host, level in zip(table["host"][here & ~alone], verdicts[here & ~alone], strict=True))
            entry["alone" + suffix], entry["behind" + suffix] = ({level: int((verdicts[rows] == level).sum()) for level in LEVELS} for rows in (here & alone, here & ~alone))
        result[str(kind)] = entry
    return result


def overlaps() -> dict:
    """Registered domains that F or N share with any other table, and whether the model is fitted on sites that come
    from the same index blocks as those of N."""
    from phishguard import additions_v16, data

    judged = {name: set(data.load_table(name.removesuffix(".csv"))["domain"]) for name in (holdout_v16.FILENAME, holdout_v16.SITES_FILENAME)}
    others = (set(data.load_table(name)["domain"]) for name in (*config.SPLIT_NAMES, *holdout_v16.EARLIER_TABLES))
    return {"domains": len(set().union(*judged.values()) & set().union(*others)), "trained_on_the_material_of_n": additions_v16.STEM in data.TRAINING_ADDITIONS}


# --------------------------------------------------------------------------------------------------
# What the summary is made of
# --------------------------------------------------------------------------------------------------


def holdout_uses(reports_dir: Path = config.REPORTS_DIR) -> list[dict]:
    """Every v1.6 model that has been scored on the evaluation sets of v1.6."""
    return scorecard.holdout_uses(reports_dir, HOLDOUT_USES_FILENAME)


def recipe_fingerprint(model_dir: Path | None = None) -> str:
    """SHA-256 of what model 1.6 was built from (see ``scorecard.recipe_fingerprint``)."""
    from phishguard import data, model

    trained, metadata = model.load_model(model_dir)
    guard = metadata["long_tail_guard"]
    frames = {
        "train": data.load_training_frame(popular=trained.popular),
        "validation": data.load_feature_frame("validation", popular=trained.popular),
        "long_tail": model.load_long_tail(popular=trained.popular),
    }
    limits = {"release": "1.6", "long_tail_max_rate": guard["high"]["max_rate"], "long_tail_medium_max_rate": guard["medium"]["max_rate"], "lookalike_level": "Medium",
              "lure_names": "the bare host when its probability is higher"}
    return scorecard.recipe_fingerprint(model_dir, frames, tables=("train", "validation", "long_tail"), more_settings=limits)


def targeted_summary(model_dir: Path | None = None) -> dict:
    """The seven targeted sets with the counts of model 1.5 from its archived scorecard."""
    kept = json.loads((config.REPORTS_DIR / "archive" / "v1.5" / "v15_scorecard.json").read_text(encoding="utf-8"))["targeted"]
    now = scorecard_v14.targeted_summary(model_dir)
    return {"new": now["new"], "blogspot": now["blogspot"], "old": kept["new"], "blogspot_old": kept["blogspot"]}


class _Scored:
    """An evaluation set with its features, the probabilities and levels of 1.6 and the frozen ones of 1.5."""

    def __init__(self, trained, name: str, filename: str, digest: str, reports_dir: Path):
        import pandas as pd

        from phishguard import data
        from phishguard.features import build_feature_frame
        from phishguard.integrity import sha256_file

        path = config.PROCESSED_DIR / filename
        baseline = json.loads((reports_dir / BASELINE).read_text(encoding="utf-8"))
        if sha256_file(path) != digest or baseline["sets"][name]["sha256"] != digest:
            raise ValueError(f"{filename} is not the frozen set that model 1.5 was scored on")
        table = pd.read_csv(path, dtype={"url": str, "domain": str}, keep_default_na=False, na_filter=False, encoding="utf-8")
        kept = pd.read_csv(reports_dir / BASELINE_SCORES).query("set == @name").reset_index(drop=True)
        if kept["label"].tolist() != table["label"].tolist() or kept["row"].tolist() != list(range(len(table))):
            raise ValueError(f"the frozen scores of model 1.5 do not belong to {filename}")
        self.frame = pd.concat([table, data_columns(build_feature_frame(table["url"].tolist(), trained.popular), table)], axis=1)
        self.new, self.old = trained.probabilities(self.frame), kept["probability"].to_numpy()
        self.levels, self.old_levels = np.asarray(trained.risk_levels(self.new, self.frame)), kept["risk_level"].to_numpy()
        self.old_threshold = baseline["threshold"]


def data_columns(features, table):
    """The feature columns that the table does not have already (L brings its own ``host``)."""
    return features[[name for name in features.columns if name not in table.columns]]


def _set_f(trained, part: _Scored) -> dict:
    from phishguard import holdout, holdout_v15, months

    frame, new, old = part.frame, part.new, part.old
    labels = frame["label"].to_numpy()
    legitimate, phishing = labels == 0, labels == 1
    blocks, days = np.full(len(frame), -1), np.full(len(frame), -1)
    blocks[legitimate] = months.blocks_of(frame.loc[legitimate, "url"], [holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_V16)])
    first = holdout_v15.load_cert_polska().drop_duplicates("domain").set_index("domain")["first"]
    days[phishing] = first.loc[frame.loc[phishing, "domain"]].str.slice(8, 10).astype(int).to_numpy()  # the day of December
    result = scorecard_v14.compare(labels, new, old, new_threshold=trained.threshold, old_threshold=part.old_threshold, blocks=blocks, resamples=RESAMPLES, seed=SEED, phishing_blocks=days)
    result["medium_or_high"] = paired(part.levels[phishing] != "Low", part.old_levels[phishing] != "Low", days[phishing])
    for name, rows, wrong in (("false_alarms", legitimate, True), ("misses", phishing, False)):
        was, now = rows & ((old >= part.old_threshold) == wrong), rows & ((new >= trained.threshold) == wrong)
        result[name] = {"before": int(was.sum()), "now": int(now.sum()), "repaired": int((was & ~now).sum()), "new": int((now & ~was).sum())}
    for key, levels in (("levels", part.levels), ("levels_in_1_5", part.old_levels)):
        result[key] = {name: {level: int((levels[rows] == level).sum()) for level in LEVELS} for name, rows in (("legitimate", legitimate), ("phishing", phishing))}
    low, high = months.block_interval(new[legitimate] >= trained.threshold, blocks[legitimate])
    result["month"] = {"pages": int(legitimate.sum()), "flagged": int((new[legitimate] >= trained.threshold).sum()), "rate": float((new[legitimate] >= trained.threshold).mean()), "low": low, "high": high}
    return result


def _set_n(part: _Scored) -> dict:
    from phishguard import additions_v16

    shares, result = additions_v16.shares_of_endings(), {}
    for half in ("frozen", "development"):
        rows = (part.frame["part"] == half).to_numpy()
        endings, blocks, levels, old = part.frame.loc[rows, "ending"].to_numpy(), part.frame.loc[rows, "block"].to_numpy(), part.levels[rows], part.old_levels[rows]
        weighted = {"new": weighted_rate(levels == "High", endings, shares), "old": weighted_rate(old == "High", endings, shares)}
        result[half] = {
            "rows": int(rows.sum()), "endings": int(len(np.unique(endings))),
            "high": paired(levels == "High", old == "High", blocks), "medium_or_high": paired(levels != "Low", old != "Low", blocks),
            "weighted": {**weighted, "difference": weighted["new"] - weighted["old"]},
            "by_ending": {str(name): {"rows": int((endings == name).sum()), "new": float((levels[endings == name] == "High").mean()), "old": float((old[endings == name] == "High").mean())} for name in np.unique(endings)},
        }
    return result


def _separation(f: _Scored, n: _Scored) -> dict:
    """F's phishing under distrusted endings against the frozen sites of N, whatever the thresholds."""
    from phishguard import holdout_v15

    bad = (f.frame["label"] == 1).to_numpy() & f.frame["tld"].isin(config.DISTRUSTED_ENDINGS).to_numpy()
    good = (n.frame["part"] == "frozen").to_numpy()
    first = holdout_v15.load_cert_polska().drop_duplicates("domain").set_index("domain")["first"]
    _, day = np.unique(first.loc[f.frame.loc[bad, "domain"]].to_numpy(), return_inverse=True)
    _, block = np.unique(n.frame.loc[good, "block"].to_numpy(), return_inverse=True)
    by_day, by_block = ([np.flatnonzero(group == number) for number in range(group.max() + 1)] for group in (day, block))
    scores = {"new": (f.new[bad], n.new[good]), "old": (f.old[bad], n.old[good])}
    result: dict = {"phishing": int(bad.sum()), "sites": int(good.sum()), "share": FLAGGED_SITES, **{key: recall_when_flagged(*pair, FLAGGED_SITES) for key, pair in scores.items()}}
    rng, drawn = np.random.default_rng(SEED), np.empty(RESAMPLES)
    for index in range(RESAMPLES):
        rows = [np.concatenate([groups[number] for number in rng.integers(len(groups), size=len(groups))]) for groups in (by_day, by_block)]
        values = [recall_when_flagged(phishing[rows[0]], sites[rows[1]], FLAGGED_SITES) for phishing, sites in scores.values()]
        drawn[index] = values[0] - values[1]
    low, high = np.quantile(drawn, [0.025, 0.975])
    result.update(difference=result["new"] - result["old"], low=float(low), high=float(high))
    result["at_other_shares"] = {f"{share:.0%}": {key: recall_when_flagged(*pair, share) for key, pair in scores.items()} for share in (0.05, 0.20)}
    endings = (f.frame.loc[bad, "tld"].to_numpy(), n.frame.loc[good, "ending"].to_numpy())
    result["same_ending_auc"] = {key: same_ending_auc(pair[0], endings[0], pair[1], endings[1]) for key, pair in scores.items()}
    return result


def _spent(trained) -> dict:
    """The rate at High on three sets that were spent before v1.6, next to what the archived model 1.5 gives."""
    import pandas as pd

    from phishguard import data, holdout_v15

    sold = data.load_feature_frame("sold_endings_v15", popular=trained.popular)
    half = pd.read_csv(config.PROCESSED_DIR / holdout_v15.SOLD_FILENAME)["half"].eq("frozen").to_numpy()
    links = data.load_feature_frame("holdout_v14_december", popular=trained.popular)
    frames = {"MetaMask": data.load_feature_frame("metamask_december_v15", popular=trained.popular), "links": links[links["label"] == 1], "sold": sold[half & (sold["label"] == 0).to_numpy()]}
    result = {}
    for name, frame in frames.items():
        flagged, rows = SPENT_OF_1_5[name]
        if len(frame) != rows:
            raise ValueError(f"{name}: {len(frame)} rows, but model 1.5 was scored on {rows}")
        new = float((trained.probabilities(frame.reset_index(drop=True)) >= trained.threshold).mean())
        result[name] = {"rows": rows, "new": new, "old": flagged / rows, "difference": new - flagged / rows}
    return result


def run_release(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> dict:
    """Score the final model 1.6 on the three evaluation sets, once, and write the target table. The run is
    put on the record of the evaluation sets: run it for the final model only."""
    from phishguard import data, evaluate, holdout, model, months, reporting

    reports_dir = Path(reports_dir)
    trained, metadata = model.load_model(model_dir)
    if trained.version != "1.6":
        raise ValueError(f"this scorecard judges model 1.6, not {trained.version}")
    pins = {"F": (holdout_v16.FILENAME, config.HOLDOUT_V16_SHA256), "N": (holdout_v16.SITES_FILENAME, config.DISTRUSTED_SITES_V16_SHA256), "L": (holdout_v16.LURES_FILENAME, config.LURE_NAMES_V16_SHA256)}
    sets = {name: _Scored(trained, name, filename, digest, reports_dir) for name, (filename, digest) in pins.items()}
    f = _set_f(trained, sets["F"])
    by_month = {"2026-12": f["month"]}
    for name, pool, limits in (("longtail_august", config.BUNDLED_RANDOM_PAGES_AUGUST, True), ("holdout_v13", config.BUNDLED_RANDOM_PAGES_SEPTEMBER, True), ("holdout_v15", config.BUNDLED_RANDOM_PAGES_V15, False)):
        frame = data.load_feature_frame(name, popular=trained.popular)
        crawled = ((frame["label"] == 0) & (frame["source"] == "commoncrawl")).to_numpy()
        flagged, blocks = trained.probabilities(frame)[crawled] >= trained.threshold, months.blocks_of(frame.loc[crawled, "url"], [holdout.load_bundled(pool)])
        low, high = months.block_interval(flagged, blocks)
        by_month[model.CRAWL_MONTHS[name] if limits else "2026-12, set E (spent)"] = {"pages": int(len(flagged)), "flagged": int(flagged.sum()), "rate": float(flagged.mean()), "low": low, "high": high, "set_the_threshold": limits}
    test = data.load_feature_frame("test", popular=trained.popular)
    probabilities, labels = trained.probabilities(test), test["label"].to_numpy()
    challenge = evaluate.run_challenge(model_dir=model_dir)
    archive = config.MODELS_DIR / "archive" / "metadata_1.5.json"
    summary = {
        "model_version": trained.version, "model_sha256": metadata["model_sha256"], "threshold": trained.threshold, "threshold_low": trained.threshold_low,
        "months": dict(sorted(by_month.items())), "f": f, "n": _set_n(sets["N"]), "separation": _separation(sets["F"], sets["N"]), "lures": lures(sets["L"].frame, sets["L"].levels, sets["L"].old_levels),
        "spent": _spent(trained), "targeted": targeted_summary(model_dir), "overlaps": overlaps(),
        "validation": metadata["validation"], "validation_recall_of_1_5": json.loads(archive.read_text(encoding="utf-8"))["validation"]["operating"]["recall"] if archive.is_file() else VALIDATION_RECALL_OF_1_5,
        "baseline_on_file": (reports_dir / BASELINE).is_file() and (reports_dir / BASELINE_SCORES).is_file(),
        "test_split_of_1_0": {**evaluate.ranking_metrics(labels, probabilities), **{key: evaluate.operating_metrics(labels, probabilities, trained.threshold)[key] for key in ("recall", "fpr")}},
        "challenge": {key: challenge[key] for key in ("rows", "correct")},
    }
    summary["targets"] = targets(summary)
    summary["recipe_sha256"] = recipe_fingerprint(model_dir)
    summary["holdout_uses"] = scorecard.record_holdout_use(metadata["model_sha256"], trained.version, reports_dir, summary["recipe_sha256"], HOLDOUT_USES_FILENAME)
    (reports_dir / f"{SCORECARD_STEM}.json").write_text(json.dumps(reporting.to_jsonable(summary), indent=2), encoding="utf-8", newline="\n")
    (reports_dir / f"{SCORECARD_STEM}.md").write_text(render(summary), encoding="utf-8", newline="\n")
    for line in summary["targets"]:
        log(f"[evaluate] {line['number']}. {line['verdict']}: {line['target']}: {line['measured']}")
    log(f"[evaluate] report written to {reports_dir / f'{SCORECARD_STEM}.md'}")
    return summary


def write_limit_options(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> list[dict]:
    """The table of the long-tail limit for the saved model (``scorecard_v14.write_limit_options``)."""
    return scorecard_v14.write_limit_options(model_dir, reports_dir, log, filename=LIMIT_OPTIONS_FILENAME)


def render(summary: dict) -> str:
    """The scorecard as a page."""
    f, apart, targeted = summary["f"], summary["separation"], summary["targeted"]
    test, challenge = summary["test_split_of_1_0"], summary["challenge"]

    def row(name: str, part: dict) -> str:
        return f"| {name} | {part['new']:.2%} | {part['old']:.2%} | {100 * part['difference']:+.2f} points | {100 * part['low']:+.2f} to {100 * part['high']:+.2f} |"

    def three(levels: dict) -> str:
        return " / ".join(f"{levels[level]:,}" for level in LEVELS)

    lines = [
        "# v1.6 scorecard (generated by `phishguard evaluate`)", "",
        f"Model {summary['model_version']}, SHA-256 `{summary['model_sha256']}`. High from {summary['threshold']:.4f}, Medium from {summary['threshold_low']:.4f}. Evaluation sets scored by "
        f"{len(summary['holdout_uses'])} recipe(s) of v1.6.", "", "## Targets", "", "| # | Target | Measured | Verdict |", "|---:|---|---|---|",
        *(f"| {line['number']} | {line['target']} | {line['measured']} | {line['verdict']} |" for line in summary["targets"]),
        "", "## F: first listed by CERT Polska in December, against model 1.5 on the same rows", "",
        f"{f['rows']:,} rows: {f['rows'] - f['phishing']:,} legitimate pages from {f['blocks']:,} index blocks, {f['phishing']:,} phishing domains listed on {f['phishing_blocks']} days. "
        f"Model 1.5 raises {f['false_alarms_of_the_old_model']} false alarms. The intervals redraw whole index blocks and whole days.", "",
        "| | 1.6 | 1.5 | Difference | 95% interval |", "|---|---:|---:|---:|---|",
        *(row(name, f[key]) for key, name in (("recall_at_own_threshold", "Phishing at High, each at its own threshold"), ("medium_or_high", "Phishing at Medium or High"),
                                              ("recall_at_those", "Recall at the number of false alarms of 1.5"), ("legitimate_at_high", "Legitimate pages at High"))),
    ]
    part = f["pr_auc"]
    lines.append(f"| PR-AUC | {part['new']:.4f} | {part['old']:.4f} | {part['difference']:+.4f} | {part['low']:+.4f} to {part['high']:+.4f} |")
    lines += ["", "Errors at each model's own threshold:", "", "| | 1.5 | 1.6 | Repaired | New |", "|---|---:|---:|---:|---:|",
              *(f"| {name} | {f[key]['before']:,} | {f[key]['now']:,} | {f[key]['repaired']:,} | {f[key]['new']:,} |" for key, name in (("false_alarms", "False alarms"), ("misses", "Phishing not at High"))),
              "", "## N: ordinary sites under the endings that phishing uses most", "", "| Part | Sites | Endings | | 1.6 | 1.5 | Difference | 95% interval |", "|---|---:|---:|---|---:|---:|---:|---|"]
    for half in ("frozen", "development"):
        n = summary["n"][half]
        for key, name in (("high", "at High"), ("medium_or_high", "at Medium or High")):
            lines.append(f"| {half} | {n['rows']:,} | {n['endings']} {row(name, n[key])}")
        lines.append(f"| {half} | {n['rows']:,} | {n['endings']} | at High, endings weighted by how common they are | {n['weighted']['new']:.2%} | {n['weighted']['old']:.2%} | {100 * n['weighted']['difference']:+.2f} points | |")
    many = {name: part for name, part in summary["n"]["frozen"]["by_ending"].items() if part["rows"] >= 25}
    lines += ["", "Endings with 25 or more frozen sites, share at High:", "", "| Ending | Sites | 1.6 | 1.5 |", "|---|---:|---:|---:|",
              *(f"| `.{name}` | {part['rows']} | {part['new']:.0%} | {part['old']:.0%} |" for name, part in sorted(many.items(), key=lambda item: (-item[1]["new"], item[0]))),
              "", "## Phishing against ordinary sites under the same endings", "",
              f"{apart['phishing']:,} phishing domains of F under distrusted endings against the {apart['sites']:,} frozen sites of N, whatever the thresholds:", "",
              "| | 1.6 | 1.5 | Difference | 95% interval |", "|---|---:|---:|---:|---|", row(f"Phishing found when {apart['share']:.0%} of the sites are flagged", apart)]
    for share, values in apart.get("at_other_shares", {}).items():
        lines.append(f"| Phishing found when {share} of the sites are flagged | {values['new']:.2%} | {values['old']:.2%} | {100 * (values['new'] - values['old']):+.2f} points | |")
    auc = apart["same_ending_auc"]
    lines += [f"| AUC against ordinary sites of the same ending only | {auc['new']:.3f} | {auc['old']:.3f} | {auc['new'] - auc['old']:+.3f} | |",
              "", "## L: invented lure names, alone and with the page of an ordinary site behind them (High / Medium / Low)", "",
              "| Kind | Names | Alone, 1.6 | Alone, 1.5 | With a page, 1.6 | With a page, 1.5 | Pages that lower the level, 1.6 | 1.5 |", "|---|---:|---:|---:|---:|---:|---:|---:|",
              *(f"| {kind} | {part['hosts']} | {three(part['alone'])} | {three(part['alone_in_1_5'])} | {three(part['behind'])} | {three(part['behind_in_1_5'])} | {part['milder']} | {part['milder_in_1_5']} |" for kind, part in summary["lures"].items()),
              "", "The rule of 1.6 does not recognise typing errors.",
              "", "## Sets that were spent before v1.6, at High", "", "| Set | 1.6 | 1.5 |", "|---|---:|---:|",
              *(f"| {name} | {summary['spent'][key]['new']:.2%} | {summary['spent'][key]['old']:.2%} |" for key, name in
                (("MetaMask", "domains that MetaMask's list gained in December"), ("links", "phishing links of December"), ("sold", "ordinary sites under sold endings"))),
              "", "## Legitimate crawled pages at High, by month", "", "| Month | Pages | Rate | 95% interval (index blocks) | Limits the threshold |", "|---|---:|---:|---|---|",
              *(f"| {month} | {part['pages']:,} | {part['rate']:.2%} | {part['low']:.2%} to {part['high']:.2%} | {'yes' if part.get('set_the_threshold') else 'no'} |" for month, part in summary["months"].items()),
              "", "## Targeted sets (High / Medium / Low)", "", "| Set | 1.6 | 1.5 |", "|---|---:|---:|",
              *(f"| `{name}` | {part['high']} / {part['medium']} / {part['low']} | {targeted['old'][name]['high']} / {targeted['old'][name]['medium']} / {targeted['old'][name]['low']} |" for name, part in targeted["new"].items()),
              "", f"Challenge set: {challenge['correct']} of {challenge['rows']}. Test split of 1.0 (seventh use): PR-AUC {test['pr_auc']:.4f}, recall {test['recall']:.2%}, false-positive rate {test['fpr']:.2%}.", ""]
    return "\n".join(lines)
