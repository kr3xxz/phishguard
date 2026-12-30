"""The v1.3 scorecard: one model scored on every set that the release is judged on.

v1.3 is judged like v1.2 (``scorecard_v12.py``, whose curve and scoring functions are reused) on
more sets:

* the two targeted sets added in v1.3 (tenant addresses on user-content platforms, look-alikes of
  names that are on no brand list), and the Blogspot set split into the two kinds of the brief;
* the hold-out of v1.2 (H12), validation data since v1.3, with the model's trade-off curve on it:
  three targets ask the new hold-out for half of what the final model shows on H12;
* the fresh hold-out of v1.3 (``data/processed/holdout_v13.csv``), scored once per release;
* the hosting list against the newer phishing file, which is never read when the list is made.

Nothing is tuned here. Thresholds and calibration always come from the saved model.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from pathlib import Path

import numpy as np

from phishguard import config, scorecard, scorecard_v12
from phishguard.scorecard_v12 import recall_at_false_positives, tradeoff_curve

# Limits of the v1.3 brief (docs/BRIEF_V1_3.md, section 2), fixed on 2026-12-03 before model 1.2 was
# scored on any new set and before any v1.3 model existed (decisions D-080 and D-081).
HOLDOUT_MARGIN = 0.005  # targets 1 and 2: the long-tail limit of the model plus half a point
MAX_HOLDOUT_GAP = 0.02  # PR-AUC, how far the new hold-out may lie below the validation split (D-072)
CARRY_OVER = 0.5  # targets 3 to 5: the share of what H12 showed that the new hold-out has to show
MAX_IDN_HIGH = 0.10  # legitimate internationalised names at High (standing since v1.2)
MIN_BLOGSPOT_CAUGHT = 29  # of the 30 Blogspot URLs with a page or tell-tale words (at least 95%)
MIN_TENANT_CAUGHT = 0.95  # tenant set: URLs with a page or a tell-tale name at High
MIN_TENANT_NOT_LOW = 0.95  # tenant set: bare addresses with a name without meaning at Medium or High
MIN_UNLISTED_CAUGHT = 0.90  # look-alikes of names that are on no brand list
MIN_PLATFORM_COVERAGE = 0.90  # ranked domains with many hosts in the newer phishing file that the list recognises
PLATFORM_MIN_HOSTS = 5
_EPSILON = 1e-12  # a number exactly on a limit is inside it

LABELLED_SETS = ("validation", "long_tail_validation", "validation_h12", "test", "holdout")
#: Sets built by the hold-out recipe: they have crawled home pages and their own slices.
LONG_TAIL_SETS = ("long_tail_validation", "validation_h12", "holdout")
HOME_PAGES_SLICE = "legitimate_bare:commoncrawl"
CRAWLED_PAGES_SLICE = "source:commoncrawl"
SUBDOMAIN_SLICE = "legitimate_with_subdomain"
BLOGSPOT_PLAIN_NOTE = "invented blog name without meaning"
HOLDOUT_USES_FILENAME = "v13_holdout_uses.json"
SCORECARD_STEM = "v13_scorecard"
OPTIONS_FILENAME = "v13_long_tail_options.json"


# --------------------------------------------------------------------------------------------------
# Row by row against the frozen verdicts of the release before
# --------------------------------------------------------------------------------------------------


def baseline_levels() -> np.ndarray:
    """The risk level that model 1.2 gave every row of the fresh hold-out of v1.3, in row order.

    Frozen in Phase A, before v1.3 changed a feature value that model 1.2 reads
    (``scripts/freeze_baseline_scores_v13.py``); the file holds no URL. A file with another hash is
    refused.
    """
    import pandas as pd

    from phishguard.integrity import sha256_file

    path = config.BASELINE_V12_SCORES_PATH
    if sha256_file(path) != config.BASELINE_V12_SCORES_SHA256:
        raise ValueError(f"{path.name} is not the frozen file (SHA-256 differs from the one pinned in config.py)")
    return pd.read_csv(path)["risk_level"].to_numpy()


def against_baseline(labels, flagged, old_levels) -> dict:
    """What became of the errors of the release before, and which errors are new.

    ``flagged`` says for every row whether this release puts it at High; ``old_levels`` are the risk
    levels of the release before for the same rows. Per kind of error: how many each release makes
    (``before``, ``now``), how many of the old ones are repaired or kept, how many are new.
    """
    labels, flagged, old = np.asarray(labels), np.asarray(flagged, dtype=bool), np.asarray(old_levels) == "High"
    if not len(labels) == len(flagged) == len(old):
        raise ValueError(f"the set has {len(labels)} rows and the frozen verdicts {len(old)}: they do not belong together")
    result = {}
    for name, rows, wrong_old, wrong_new in (
        ("false_alarms", labels == 0, old, flagged),
        ("misses", labels == 1, ~old, ~flagged),
    ):
        result[name] = {
            "before": int((rows & wrong_old).sum()),
            "now": int((rows & wrong_new).sum()),
            "repaired": int((rows & wrong_old & ~wrong_new).sum()),
            "kept": int((rows & wrong_old & wrong_new).sum()),
            "new": int((rows & ~wrong_old & wrong_new).sum()),
        }
    return result


# --------------------------------------------------------------------------------------------------
# The hosting list against a phishing file that it was not made from (target 15)
# --------------------------------------------------------------------------------------------------


def platform_coverage(urls: Iterable[str], popular, min_hosts: int = PLATFORM_MIN_HOSTS, *, names: bool = False) -> dict:
    """How current the hosting list is, measured on a list of phishing URLs.

    A registered domain enters the count when the list shows at least ``min_hosts`` different hosts
    under it (IP addresses aside, ``www.`` ignored) and ``popular`` (the reference list of widely
    used domains) holds it: many authors under a well-known name. It counts as recognised when at
    least half of those hosts are read as user content. Endings that are sold as domain names
    (``config.SOLD_ENDINGS``) are no platforms since v1.5 and do not enter the count. With ``names`` the result also lists the
    domains that are not recognised, for the report of a finished release.
    """
    from phishguard import features, hosting, idn

    hosts_by_domain: dict[str, set[str]] = defaultdict(set)
    for text in urls:
        check = features.validate_url(text)
        if not check.ok:
            continue
        host = idn.to_wire(features.strip_www(features.parse_url(check.url).host))
        if not host or features.is_ip_host(host):
            continue
        hosts_by_domain[features.host_registered_domain(host)].add(host)
    domains = recognised = hosts = hosts_recognised = 0
    missing: list[str] = []
    for domain in sorted(hosts_by_domain):
        found = hosts_by_domain[domain]
        if len(found) < min_hosts or popular is None or popular.rank(domain) is None or domain in config.SOLD_ENDINGS:
            continue
        known = sum(1 for host in found if hosting.is_user_content(host))
        domains += 1
        hosts += len(found)
        hosts_recognised += known
        if 2 * known >= len(found):
            recognised += 1
        else:
            missing.append(domain)
    result = {"domains": domains, "recognised": recognised, "share": recognised / domains if domains else None,
              "hosts": hosts, "hosts_recognised": hosts_recognised}
    if names:
        result["not_recognised"] = missing
    return result


def newer_phishing_lines() -> list[str]:
    """The lines of the newer phishing file (evaluation material: the hold-outs of v1.2 and v1.3 come from it)."""
    from phishguard import data, holdout

    source = next(source for source in data.SOURCES if source.kind == "phishing_links_newer")
    return holdout.read_lines(config.RAW_DIR / source.filename)


# --------------------------------------------------------------------------------------------------
# The Blogspot set by the two kinds of the brief (target 12)
# --------------------------------------------------------------------------------------------------


def blogspot_kinds(items: Sequence[dict], notes: Sequence[str]) -> dict:
    """Risk levels of the Blogspot set by kind: ``bare_plain`` (the rows whose note begins
    "invented blog name without meaning") and ``telltale_or_page`` (all others)."""
    if len(items) != len(notes):
        raise ValueError(f"{len(items)} scored rows and {len(notes)} notes: they do not belong together")
    kinds = {"telltale_or_page": scorecard._tally(), "bare_plain": scorecard._tally()}
    for item, note in zip(items, notes, strict=True):
        scorecard._count(kinds["bare_plain" if note.startswith(BLOGSPOT_PLAIN_NOTE) else "telltale_or_page"], item.get("risk_level"))
    return kinds


# --------------------------------------------------------------------------------------------------
# The new hold-out is a first look only once
# --------------------------------------------------------------------------------------------------


def holdout_uses(reports_dir: Path = config.REPORTS_DIR) -> list[dict]:
    """Every v1.3 model that has been scored on the fresh hold-out of v1.3 (model 1.2 was scored on
    it once, for the baseline frozen before any v1.3 model existed; that is not in this record)."""
    return scorecard.holdout_uses(reports_dir, HOLDOUT_USES_FILENAME)


def record_holdout_use(model_sha256: str, model_version: str, reports_dir: Path = config.REPORTS_DIR, recipe: str | None = None) -> list[dict]:
    """Put a model on the record of the new hold-out (rules as in ``scorecard.record_holdout_use``)."""
    return scorecard.record_holdout_use(model_sha256, model_version, reports_dir, recipe, HOLDOUT_USES_FILENAME)


# --------------------------------------------------------------------------------------------------
# Scoring one saved model on everything
# --------------------------------------------------------------------------------------------------


def collect(model_dir: Path | None = None, *, with_holdout: bool, with_test: bool, holdout_errors: bool = False) -> dict:
    """Every score of one saved model: the seven targeted sets, the challenge set, the validation
    split, both long-tail validation sets (H12 with the model's trade-off curve) and, on request,
    the v1.0 test split and the fresh hold-out of v1.3 with the curve on it.

    The fresh hold-out may be scored once per release: pass ``with_holdout=True`` only for the
    frozen baseline of the previous release and for the final model. ``holdout_errors`` adds every
    wrong URL of the hold-out to the report; the baseline is frozen without them, so that no row of
    the new hold-out is read before the release is final.
    """
    import pandas as pd

    from phishguard import data, evaluate, model

    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    ranks = data.load_tranco(config.RAW_DIR / tranco.filename)
    trained, metadata = model.load_model(model_dir)
    popular = trained.popular  # every table is featurised with the model's own list

    def labelled(table: str, *, curve: bool = False, **options) -> dict:
        frame = data.load_feature_frame(table, popular=popular)
        report = scorecard.score_frame(frame, model_dir, ranks, popular=popular, **options)
        if curve:
            labels = frame["label"].to_numpy()
            limit = int(scorecard_v12.CURVE_MAX_FPR * int((labels == 0).sum()))
            report["tradeoff"] = tradeoff_curve(labels, trained.probabilities(frame), max_false_positives=limit)
        return report

    sets = {**config.TARGETED_SETS, **config.TARGETED_SETS_V12, **config.TARGETED_SETS_V13}
    card: dict = {
        "targeted": {name: scorecard.run_targeted(path, model_dir) for name, path in sets.items()},
        "validation": labelled("validation"),
        "long_tail_validation": labelled("holdout"),
        "validation_h12": labelled("holdout_v12", curve=True),
    }
    notes = pd.read_csv(sets["blogspot_country"], dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["note"]
    card["blogspot_kinds"] = blogspot_kinds(card["targeted"]["blogspot_country"]["items"], notes.tolist())
    card["platform_coverage"] = platform_coverage(newer_phishing_lines(), popular, names=holdout_errors)
    challenge = evaluate.run_challenge(model_dir=model_dir)
    card["challenge"] = {key: challenge[key] for key in ("rows", "correct", "by_label", "by_category", "misses")}
    if with_test:
        card["test"] = labelled("test")
    if with_holdout:
        card["holdout"] = labelled("holdout_v13", curve=True, errors=holdout_errors)
        if trained.version != "1.2" and config.BASELINE_V12_SCORES_PATH.is_file():
            frame = data.load_feature_frame("holdout_v13", popular=popular)
            flagged = trained.probabilities(frame) >= trained.threshold
            card["holdout"]["against_v12"] = against_baseline(frame["label"].to_numpy(), flagged, baseline_levels())
    card["long_tail_limit"] = ((metadata.get("long_tail_guard") or {}).get("high") or {}).get("max_rate")
    card["model_version"], card["model_sha256"] = card["validation"]["model_version"], card["validation"]["model_sha256"]
    return card


def _slice_rate(report: dict, name: str) -> dict:
    """Legitimate rows of one slice and how many of them are at High; no rate for a slice without rows."""
    entry = report["slices"].get(name)
    rows = int(entry["legitimate"]) if entry else 0
    flagged = int(round(entry["fpr"] * rows)) if rows else 0
    return {"rows": rows, "flagged": flagged, "rate": flagged / rows if rows else None}


def _labelled_summary(report: dict, long_tail: bool) -> dict:
    result = scorecard_v12._labelled_summary(report)
    if long_tail:
        result["home_pages"] = _slice_rate(report, HOME_PAGES_SLICE)
        result["crawled_pages"] = _slice_rate(report, CRAWLED_PAGES_SLICE)
        result["subdomain"] = _slice_rate(report, SUBDOMAIN_SLICE)
    if "tradeoff" in report:
        result["tradeoff"] = report["tradeoff"]
    return result


def summary(card: dict) -> dict:
    """The numbers of a scorecard that the targets and the comparison tables need, small enough to
    freeze in a file. Row-level content (items, errors, names) is left out."""
    keys = ("rows", "high", "medium", "low", "errors", "share_high", "share_medium_or_high", "by_category")
    result: dict = {
        "model_version": card["model_version"],
        "model_sha256": card["model_sha256"],
        "targeted": {name: {key: report[key] for key in keys if key in report} for name, report in card["targeted"].items()},
        "blogspot_kinds": card["blogspot_kinds"],
        "platform_coverage": {key: value for key, value in card["platform_coverage"].items() if key != "not_recognised"},
        "challenge": {"rows": card["challenge"]["rows"], "correct": card["challenge"]["correct"]},
        "long_tail_limit": card.get("long_tail_limit"),
    }
    for name in LABELLED_SETS:
        if name in card:
            result[name] = _labelled_summary(card[name], long_tail=name in LONG_TAIL_SETS)
    if "long_tail_options" in card:
        result["long_tail_options"] = card["long_tail_options"]
    return result


# --------------------------------------------------------------------------------------------------
# The target table of the v1.3 brief
# --------------------------------------------------------------------------------------------------


def _recall_gain(now: dict, before: dict) -> float | None:
    """Recall of ``now`` at its own threshold minus what ``before`` catches with as many false alarms
    (read off its frozen curve); None when that many false alarms lie beyond the curve."""
    matched = recall_at_false_positives(before["tradeoff"], now["confusion"]["fp"])
    return None if matched is None else now["recall"] - matched


def expectations(now: dict, baseline: dict) -> dict:
    """What the final model shows on H12 against model 1.2, and the half of it that targets 3 to 5
    ask of the new hold-out (never less than zero: at least not worse than v1.2)."""
    new, old = now.get("validation_h12"), baseline.get("validation_h12")
    shown = {"pr_auc": 0.0, "recall": 0.0, "subdomain": 0.0}
    if new and old:
        shown["pr_auc"] = new["pr_auc"] - old["pr_auc"]
        shown["recall"] = _recall_gain(new, old) or 0.0
        if new["subdomain"]["rate"] is not None and old["subdomain"]["rate"] is not None:
            shown["subdomain"] = old["subdomain"]["rate"] - new["subdomain"]["rate"]
    return {"shown_on_h12": shown, "asked": {key: max(0.0, CARRY_OVER * value) for key, value in shown.items()}}


def targets(now: dict, baseline: dict, v10: dict) -> list[dict]:
    """The measurable targets of the v1.3 brief, one line each: both releases and PASS, FAIL or
    NOT VERIFIED.

    ``now`` and ``baseline`` are summaries (:func:`summary`) of v1.3 and of the frozen v1.2
    scorecard; ``v10`` is the frozen v1.0 baseline, which two standing limits refer to. The
    seventeenth target, "all existing tests pass", is the test suite's to answer, not this table's.
    """

    def count(part: dict, *keys: str) -> int:
        return sum(part[key] for key in keys)

    def share(part: dict, *keys: str) -> str:
        return f"{count(part, *keys) / max(part['rows'], 1):.2%} ({count(part, *keys)} of {part['rows']})"

    lines: list[dict] = []

    def add(target: str, old: str, new: str, verdict: bool | str) -> None:
        if isinstance(verdict, bool):
            verdict = "PASS" if verdict else "FAIL"
        lines.append({"target": target, "v1.2": old, "v1.3": new, "verdict": verdict})

    # 1 to 5: the new fresh hold-out
    old_holdout, new_holdout = baseline.get("holdout"), now.get("holdout")
    validation = now["validation"]
    limit = now.get("long_tail_limit")
    limit = config.LONG_TAIL_FPR if limit is None else limit
    allowed = limit + HOLDOUT_MARGIN
    expected = expectations(now, baseline)
    shown, asked = expected["shown_on_h12"], expected["asked"]
    names = (
        f"New hold-out, legitimate URLs flagged High: at most {allowed:.1%} (the long-tail limit of {limit:.1%} plus half a point)",
        f"New hold-out, crawled legitimate home pages flagged High: at most {allowed:.1%}",
        f"New hold-out PR-AUC: no more than {MAX_HOLDOUT_GAP} below the validation split and at least {asked['pr_auc']:.4f} above "
        f"v1.2 (half of the {shown['pr_auc']:+.4f} that the model shows on H12, never below 0)",
        f"New hold-out recall at the same number of false alarms: at least {100 * asked['recall']:.2f} points above v1.2 "
        f"(half of the {100 * shown['recall']:+.2f} points on H12, never below 0)",
        f"New hold-out, legitimate URLs on a host with a subdomain flagged High: at least {100 * asked['subdomain']:.2f} points "
        f"below v1.2 (half of the {100 * shown['subdomain']:.2f} points on H12, never above v1.2)",
    )
    if old_holdout is None or new_holdout is None:
        for name in names:
            add(name, "-" if old_holdout is None else "measured", "not scored", "NOT VERIFIED")
    else:
        def flagged(part: dict) -> str:
            false_alarms, legitimate = part["confusion"]["fp"], old_holdout["tradeoff"]["legitimate"]
            return f"{part['fpr']:.2%} ({false_alarms} of {legitimate})"

        def rate(part: dict, key: str) -> str:
            entry = part[key]
            return "-" if entry["rate"] is None else f"{entry['rate']:.2%} ({entry['flagged']} of {entry['rows']})"

        add(names[0], flagged(old_holdout), flagged(new_holdout), new_holdout["fpr"] <= allowed + _EPSILON)
        home = new_holdout["home_pages"]["rate"]
        add(names[1], rate(old_holdout, "home_pages"), rate(new_holdout, "home_pages"), home is not None and home <= allowed + _EPSILON)
        gap = new_holdout["pr_auc"] - validation["pr_auc"]
        gain = new_holdout["pr_auc"] - old_holdout["pr_auc"]
        add(
            names[2],
            f"{old_holdout['pr_auc']:.4f}",
            f"{new_holdout['pr_auc']:.4f} (validation {validation['pr_auc']:.4f}, difference {gap:+.4f}; {gain:+.4f} against v1.2)",
            # one-sided (decision D-072): a hold-out above validation is not the failure this limit is about
            gap >= -MAX_HOLDOUT_GAP - _EPSILON and gain >= asked["pr_auc"] - _EPSILON,
        )
        false_alarms = new_holdout["confusion"]["fp"]
        recall_gain = _recall_gain(new_holdout, old_holdout)
        if recall_gain is None:
            add(names[3], f"unknown: {false_alarms} false alarms are beyond the frozen curve of v1.2",
                f"{new_holdout['recall']:.2%} at {false_alarms} false alarms", False)
        else:
            add(
                names[3],
                f"{new_holdout['recall'] - recall_gain:.2%} at {false_alarms} false alarms (at its own threshold: "
                f"{old_holdout['recall']:.2%} at {old_holdout['confusion']['fp']})",
                f"{new_holdout['recall']:.2%} at {false_alarms} false alarms ({100 * recall_gain:+.2f} points)",
                recall_gain >= asked["recall"] - _EPSILON,
            )
        old_rate, new_rate = old_holdout["subdomain"]["rate"], new_holdout["subdomain"]["rate"]
        if old_rate is None or new_rate is None:
            add(names[4], rate(old_holdout, "subdomain"), rate(new_holdout, "subdomain"), "NOT VERIFIED")
        else:
            add(names[4], rate(old_holdout, "subdomain"),
                f"{rate(new_holdout, 'subdomain')}, {100 * (old_rate - new_rate):+.2f} points fewer",
                old_rate - new_rate >= asked["subdomain"] - _EPSILON)

    # 6 and 7: the validation split, standing limits of v1.0 and v1.1
    old = baseline["validation"]
    add("Validation false-positive rate at the operating threshold: at most 1%", f"{old['fpr']:.2%}", f"{validation['fpr']:.2%}",
        validation["fpr"] <= config.TARGET_FPR + _EPSILON)
    floor = v10["validation"]["recall"] - scorecard.MAX_RECALL_DROP
    add("Validation recall at the operating threshold: no more than 2 points below v1.0", f"{old['recall']:.2%}",
        f"{validation['recall']:.2%} (limit {floor:.2%})", validation["recall"] >= floor - _EPSILON)

    # 8 to 11: the standing targeted sets
    old_sets, new_sets = baseline["targeted"], now["targeted"]
    old, new = old_sets["legit_signin"], new_sets["legit_signin"]
    add(
        "Legitimate sign-in pages flagged High: at most 5%; Medium or High: at most 10%",
        f"{share(old, 'high')}; {share(old, 'high', 'medium')}",
        f"{share(new, 'high')}; {share(new, 'high', 'medium')}",
        count(new, "high") / max(new["rows"], 1) <= scorecard.MAX_SIGNIN_HIGH + _EPSILON
        and count(new, "high", "medium") / max(new["rows"], 1) <= scorecard.MAX_SIGNIN_FLAGGED + _EPSILON,
    )
    old, new = old_sets["lookalike_tricks"], new_sets["lookalike_tricks"]
    standing = v10["targeted"]["lookalike_tricks"]["high"]
    add(f"Look-alike and brand-trick URLs caught (High): at least 95% and at least {standing}", share(old, "high"), share(new, "high"),
        new["high"] / max(new["rows"], 1) >= scorecard.MIN_LOOKALIKES_CAUGHT - _EPSILON and new["high"] >= standing)
    old, new = old_sets["hosted_phishing"], new_sets["hosted_phishing"]
    add("Phishing on hosting platforms caught (High): no drop", share(old, "high"), share(new, "high"), new["high"] >= old["high"])
    old, new = old_sets["legit_idn"], new_sets["legit_idn"]
    add("Legitimate internationalised names flagged High: at most 10%", share(old, "high"), share(new, "high"),
        count(new, "high") / max(new["rows"], 1) <= MAX_IDN_HIGH + _EPSILON)

    # 12 and 13: tenants of platforms
    def kinds(part: dict) -> str:
        caught, plain = part["telltale_or_page"], part["bare_plain"]
        return (f"{caught['high']} of {caught['rows']} caught; {plain['rows'] - plain['low'] - plain['errors']} of {plain['rows']} "
                f"bare names without meaning not Low ({plain['high']} High)")

    old, new = baseline["blogspot_kinds"], now["blogspot_kinds"]
    add(
        f"Blogspot country set: at least {MIN_BLOGSPOT_CAUGHT} of the 30 URLs with a page or tell-tale words caught (High), "
        "and none of the 10 bare addresses with a name without meaning at Low",
        kinds(old), kinds(new),
        new["telltale_or_page"]["high"] >= MIN_BLOGSPOT_CAUGHT and new["bare_plain"]["low"] + new["bare_plain"]["errors"] == 0,
    )

    def tenant(part: dict) -> tuple[int, int, int, int]:
        by_category = part.get("by_category", {})
        caught = [by_category.get(name, scorecard._tally()) for name in ("bare_telltale", "with_page")]
        plain = by_category.get("bare_plain", scorecard._tally())
        return (sum(entry["high"] for entry in caught), sum(entry["rows"] for entry in caught),
                plain["high"] + plain["medium"], plain["rows"])

    def tenant_text(numbers: tuple[int, int, int, int]) -> str:
        caught, of, not_low, plain = numbers
        return f"{caught / max(of, 1):.2%} ({caught} of {of}) caught; {not_low / max(plain, 1):.2%} ({not_low} of {plain}) bare names not Low"

    old, new = tenant(old_sets["tenant_names"]), tenant(new_sets["tenant_names"])
    add(
        "Tenant set: URLs with a page or a tell-tale name caught (High): at least 95%; bare addresses with a name without "
        "meaning at Medium or High: at least 95%",
        tenant_text(old), tenant_text(new),
        new[0] / max(new[1], 1) >= MIN_TENANT_CAUGHT - _EPSILON and new[2] / max(new[3], 1) >= MIN_TENANT_NOT_LOW - _EPSILON,
    )

    # 14: look-alikes of names that are on no brand list
    old, new = old_sets["lookalike_unlisted"], new_sets["lookalike_unlisted"]
    add("Look-alikes of names that are on no brand list caught (High): at least 90%", share(old, "high"), share(new, "high"),
        new["high"] / max(new["rows"], 1) >= MIN_UNLISTED_CAUGHT - _EPSILON)

    # 15: the hosting list against the newer phishing file
    def coverage(part: dict) -> str:
        if not part["domains"]:
            return "no such domain"
        return (f"{part['share']:.2%} ({part['recognised']} of {part['domains']} domains; "
                f"{part['hosts_recognised']} of {part['hosts']} hosts)")

    old, new = baseline["platform_coverage"], now["platform_coverage"]
    add(
        "Hosting list against the newer phishing file: of the ranked domains with at least five phishing hosts, "
        "recognised as a platform: at least 90%",
        coverage(old), coverage(new),
        "NOT VERIFIED" if not new["domains"] else new["share"] >= MIN_PLATFORM_COVERAGE - _EPSILON,
    )

    # 16: the table behind the long-tail limit
    options = now.get("long_tail_options")
    name = "The long-tail limit: a table of options measured on validation data, and the model built with the chosen limit"
    if not options:
        add(name, "no table", "no table", "NOT VERIFIED")
    else:
        add(name, "no table", f"{options['options']} options; chosen {options['chosen']:.1%}, model built with {limit:.1%}",
            abs(options["chosen"] - limit) <= _EPSILON)
    return lines


# --------------------------------------------------------------------------------------------------
# The recipe of model 1.3, and the release run
# --------------------------------------------------------------------------------------------------


def recipe_fingerprint(model_dir: Path | None = None, frames=None) -> str:
    """SHA-256 of what the saved model 1.3 was built from: the training data with every set of
    additions, the validation split and both long-tail validation sets as the model sees them (the
    features, the text that the n-grams read, the labels), the reference list, the settings and both
    limits of the long-tail guard. ``frames`` (``train``, ``validation``, ``long_tail``) are the
    project's own unless given."""
    from phishguard import data, model

    trained, metadata = model.load_model(model_dir)
    if frames is None:
        frames = {
            "train": data.load_training_frame(popular=trained.popular, additions=data.TRAINING_ADDITIONS_V13),
            "validation": data.load_feature_frame("validation", popular=trained.popular),
            "long_tail": model.load_long_tail(popular=trained.popular, tables=model.LONG_TAIL_TABLES_V13),
        }
    guard = metadata.get("long_tail_guard") or {}
    limits = {
        "release": "1.3",
        "long_tail_max_rate": (guard.get("high") or {}).get("max_rate"),
        "long_tail_medium_max_rate": (guard.get("medium") or {}).get("max_rate"),
    }
    return scorecard.recipe_fingerprint(model_dir, frames, tables=("train", "validation", "long_tail"), more_settings=limits)


def run_release(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> dict:
    """Score the saved model on everything v1.3 is judged on, the fresh hold-out of v1.3 included,
    and write ``reports/v13_scorecard.json`` and ``.md`` with the target table. Nothing is tuned
    here. The run is put on the hold-out record: run it for the final model only."""
    import json

    from phishguard import reporting

    baseline = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))
    v10 = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
    card = collect(model_dir, with_holdout=True, with_test=True, holdout_errors=True)
    options = limit_options_summary(card["model_sha256"], reports_dir)
    if options is not None:
        card["long_tail_options"] = options
    now = summary(card)
    card["targets"] = targets(now, baseline, v10)
    card["expectations"] = expectations(now, baseline)
    card["recipe_sha256"] = recipe_fingerprint(model_dir)
    card["holdout_uses"] = record_holdout_use(card["model_sha256"], card["model_version"], reports_dir, card["recipe_sha256"])
    scorecard.write(card, SCORECARD_STEM, reports_dir)
    path = Path(reports_dir) / f"{SCORECARD_STEM}.md"
    path.write_text(reporting.render_scorecard_v13_markdown(card, baseline), encoding="utf-8", newline="\n")
    for line in card["targets"]:
        log(f"[evaluate] {line['verdict']}: {line['target']} (v1.2 {line['v1.2']}; v1.3 {line['v1.3']})")
    log(f"[evaluate] report written to {path}")
    return card


# --------------------------------------------------------------------------------------------------
# The long-tail limit (item 5 of the v1.3 scope): a table of options and the rule of the brief
# --------------------------------------------------------------------------------------------------

#: The options of the table: shares of the legitimate URLs of both long-tail validation sets that may
#: reach High, and no long-tail limit at all (the rule of v1.1).
LIMIT_OPTIONS: tuple[float | None, ...] = (0.01, 0.015, 0.02, 0.025, 0.03, None)
LIMIT_PRICE_FACTOR = 1.5  # the limit stays while the two prices are within this factor of each other
LIMIT_STEP = 0.005  # and moves by this much when they are not
LIMIT_WINDOW = 0.005  # a price "around" a point is measured from this far below it to this far above
VALIDATION_POINT = 0.01  # the operating point of the validation split that the price is compared with


def price_per_false_alarm(labels, probabilities, first: float, second: float) -> float | None:
    """Phishing URLs caught per false alarm when the threshold moves between two values: of the URLs
    whose probability lies between them, the phishing ones divided by the legitimate ones. None when
    no legitimate URL lies between."""
    labels, probabilities = np.asarray(labels), np.asarray(probabilities, dtype=float)
    low, high = sorted((float(first), float(second)))
    between = (probabilities >= low) & (probabilities < high)
    false_alarms = int((between & (labels == 0)).sum())
    return int((between & (labels == 1)).sum()) / false_alarms if false_alarms else None


def choose_limit(current: float, validation_price: float | None, prices: dict) -> dict:
    """The rule of the v1.3 brief (section 4, decision D-082), fixed before any v1.3 model existed.

    ``prices`` maps each limit to the price of a false alarm around it on the long-tail validation
    data; ``validation_price`` is the price around the 1% point of the validation split. The limit
    stays where it is unless the two differ by more than ``LIMIT_PRICE_FACTOR``; then it moves one
    step of ``LIMIT_STEP`` towards the option whose price is closest to the validation price.
    """
    import math

    here = prices.get(current)
    result = {"current": current, "chosen": current, "moved": False, "closest": None,
              "validation_price": validation_price, "price_at_current": here, "factor": None}
    if not validation_price or not here:
        result["reason"] = "a price could not be measured (no false alarm lies between the two thresholds), so the limit stays"
        return result
    factor = max(here / validation_price, validation_price / here)
    result["factor"] = factor
    if factor <= LIMIT_PRICE_FACTOR + _EPSILON:
        result["reason"] = (f"the two prices differ by a factor of {factor:.2f}, which is within {LIMIT_PRICE_FACTOR}: "
                            "the limit stays")
        return result
    measured = {limit: price for limit, price in prices.items() if price}
    closest = min(measured, key=lambda limit: (abs(math.log(measured[limit] / validation_price)), abs(limit - current)))
    chosen = current if closest == current else round(current + (LIMIT_STEP if closest > current else -LIMIT_STEP), 4)
    result.update(chosen=chosen, moved=chosen != current, closest=closest)
    result["reason"] = (
        f"the two prices differ by a factor of {factor:.2f}, more than {LIMIT_PRICE_FACTOR}; the option whose price is closest to "
        f"that of the validation split is {closest:.1%}, so the limit moves one step of {LIMIT_STEP:.1%} towards it"
        if chosen != current else
        f"the two prices differ by a factor of {factor:.2f}, more than {LIMIT_PRICE_FACTOR}, but no other option has a price "
        "closer to that of the validation split: the limit stays"
    )
    return result


def _flagged(mask: np.ndarray, flagged: np.ndarray) -> dict:
    rows = int(mask.sum())
    count = int((mask & flagged).sum())
    return {"rows": rows, "flagged": count, "rate": count / rows if rows else None}


def limit_options(trained, *, validation, guard, tails: dict, targeted: dict, limits=LIMIT_OPTIONS, current: float | None = None) -> dict:
    """What each option for the long-tail limit would mean for a model that exists.

    Nothing is fitted: the thresholds of every option follow from the model's calibrated
    probabilities (``model.guarded_thresholds``). ``validation`` is the feature table of the
    validation split, ``guard`` the guard of v1.1 for it, ``tails`` the long-tail validation sets by
    name (``L``, ``H12``; the limit is read on all of them together), ``targeted`` the model's
    probabilities on each targeted set. Returns the options, the prices and the choice of
    :func:`choose_limit`.
    """
    from phishguard import model
    from phishguard.evaluate import operating_metrics, threshold_at_fpr

    current = config.LONG_TAIL_FPR if current is None else current
    labels, probabilities = validation["label"].to_numpy(), trained.probabilities(validation)
    tail_labels = {name: frame["label"].to_numpy() for name, frame in tails.items()}
    tail_probabilities = {name: trained.probabilities(frame) for name, frame in tails.items()}
    both_labels = np.concatenate(list(tail_labels.values()))
    both_probabilities = np.concatenate(list(tail_probabilities.values()))
    priced = "H12" if "H12" in tails else next(iter(tails))

    def around(limit: float) -> float | None:
        strict = threshold_at_fpr(both_labels, both_probabilities, max(limit - LIMIT_WINDOW, 0.0))
        loose = threshold_at_fpr(both_labels, both_probabilities, limit + LIMIT_WINDOW)
        return price_per_false_alarm(tail_labels[priced], tail_probabilities[priced], strict, loose)

    prices = {limit: around(limit) for limit in limits if limit is not None}
    validation_price = price_per_false_alarm(
        labels, probabilities,
        threshold_at_fpr(labels, probabilities, VALIDATION_POINT - LIMIT_WINDOW), threshold_at_fpr(labels, probabilities, VALIDATION_POINT + LIMIT_WINDOW),
    )
    options = []
    for limit in limits:
        chosen = model.guarded_thresholds(labels, probabilities, guard, both_labels, both_probabilities, limit, config.LONG_TAIL_MEDIUM_FPR)
        threshold, low = chosen["threshold"], chosen["threshold_low"]
        at, medium = operating_metrics(labels, probabilities, threshold), operating_metrics(labels, probabilities, low)
        record = (chosen["long_tail_guard"] or {}).get("high") or {}
        row = {
            "limit": limit, "threshold": threshold, "threshold_low": low,
            "decided_by": "the long-tail limit" if record.get("binds") else "the validation split",
            "validation": {"recall": at["recall"], "fpr": at["fpr"], "fp": at["fp"], "tp": at["tp"],
                           "recall_medium_or_high": medium["recall"], "fpr_medium_or_high": medium["fpr"]},
            "long_tail": {"rows": int((both_labels == 0).sum()), "fp": int(((both_probabilities >= threshold) & (both_labels == 0)).sum())},
            "targeted": {}, "price": prices.get(limit),
        }
        row["long_tail"]["fpr"] = row["long_tail"]["fp"] / max(row["long_tail"]["rows"], 1)
        for name, frame in tails.items():
            flagged = tail_probabilities[name] >= threshold
            legitimate = tail_labels[name] == 0
            crawled = legitimate & (frame["source"] == "commoncrawl").to_numpy()
            bare = ((frame["path_length"] == 0) & (frame["query_length"] == 0)).to_numpy()
            tail_at = operating_metrics(tail_labels[name], tail_probabilities[name], threshold)
            row[name] = {"fpr": tail_at["fpr"], "fp": tail_at["fp"], "recall": tail_at["recall"], "tp": tail_at["tp"],
                         "crawled_pages": _flagged(crawled, flagged), "home_pages": _flagged(crawled & bare, flagged)}
        for name, scores in targeted.items():
            scores = np.asarray(scores, dtype=float)
            high, middle = int((scores >= threshold).sum()), int(((scores >= low) & (scores < threshold)).sum())
            row["targeted"][name] = {"rows": int(len(scores)), "high": high, "medium": middle, "low": int(len(scores)) - high - middle}
        options.append(row)
    return {
        "current": current, "options": options, "priced_on": priced,
        "prices": {"validation": validation_price, "long_tail": [{"limit": limit, "price": price} for limit, price in prices.items()]},
        "choice": choose_limit(current, validation_price, prices),
    }


def _limit_inputs(model_dir: Path | None = None) -> dict:
    """What :func:`limit_options` needs for the saved model: the validation split with the guard of
    v1.1, both long-tail validation sets and the model's probabilities on the seven targeted sets."""
    import pandas as pd

    from phishguard import data, model
    from phishguard.predict import predict_many

    trained, _ = model.load_model(model_dir)
    popular = trained.popular
    validation = data.load_feature_frame("validation", popular=popular)
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    unranked = ~validation["domain"].isin(data.load_tranco(config.RAW_DIR / tranco.filename)).to_numpy()
    targeted = {}
    for name, path in {**config.TARGETED_SETS, **config.TARGETED_SETS_V12, **config.TARGETED_SETS_V13}.items():
        urls = pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")["url"].tolist()
        targeted[name] = np.array([result.probability for result in predict_many(urls, model_dir=model_dir) if not result.error])
    return {
        "validation": validation,
        "guard": (unranked, config.GUARD_UNRANKED_FLAGGED / config.GUARD_UNRANKED_ROWS),
        "tails": {"L": data.load_feature_frame("holdout", popular=popular), "H12": data.load_feature_frame("holdout_v12", popular=popular)},
        "targeted": targeted,
    }


def write_limit_options(model_dir: Path | None = None, reports_dir: Path = config.REPORTS_DIR, log=print) -> dict:
    """Write the table behind the long-tail limit for the saved model (``reports/v13_long_tail_options.json``
    and ``.md``) and return it. Validation data only: the fresh hold-out of v1.3 is not read."""
    import json

    from phishguard import model, reporting

    trained, metadata = model.load_model(model_dir)
    built_with = ((metadata.get("long_tail_guard") or {}).get("high") or {}).get("max_rate")
    table = limit_options(trained, **_limit_inputs(model_dir), current=built_with)
    table["model_sha256"], table["model_version"] = metadata["model_sha256"], trained.version
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / OPTIONS_FILENAME).write_text(json.dumps(reporting.to_jsonable(table), indent=2), encoding="utf-8", newline="\n")
    page = reports_dir / OPTIONS_FILENAME.replace(".json", ".md")
    page.write_text(reporting.render_limit_options_markdown(table), encoding="utf-8", newline="\n")
    choice = table["choice"]
    log(f"[evaluate] long-tail limit: the model was built with {table['current']:.1%}; the rule chooses {choice['chosen']:.1%} ({choice['reason']})")
    log(f"[evaluate] table written to {page}")
    return table


def limit_options_summary(model_sha256: str, reports_dir: Path = config.REPORTS_DIR) -> dict | None:
    """What the scorecard keeps of the table of the limit, if the table on disk was made for this
    model: the chosen limit and the number of options. None when there is no such table."""
    import json

    path = Path(reports_dir) / OPTIONS_FILENAME
    if not path.is_file():
        return None
    table = json.loads(path.read_text(encoding="utf-8"))
    if table.get("model_sha256") != model_sha256:
        return None
    return {"chosen": table["choice"]["chosen"], "options": len(table["options"])}


# --------------------------------------------------------------------------------------------------
# How sure a difference between two models on the same rows is (next to targets 3 to 5)
# --------------------------------------------------------------------------------------------------

INTERVAL_RESAMPLES = 2_000
INTERVAL_SEED = 20261203  # written into the plan of Phase D before the hold-out was scored
INTERVALS_FILENAME = "v13_holdout_intervals.json"


def recall_at_false_alarms(labels, scores, false_alarms: int) -> float:
    """Recall when at most ``false_alarms`` legitimate rows may be flagged: one point of
    ``scorecard_v12.tradeoff_curve`` ("flagged" is ``score >= threshold``, so a phishing row that
    shares its score with the first legitimate row that may not be flagged is not caught)."""
    labels = np.asarray(labels)
    scores = np.asarray(scores, dtype=float)
    legitimate = np.sort(scores[labels == 0])[::-1]
    phishing = scores[labels == 1]
    if false_alarms >= len(legitimate):
        return 1.0
    return float((phishing > legitimate[false_alarms]).mean())


def holdout_differences(labels, new, old, new_high, old_high, subdomain) -> tuple[float, float, float]:
    """The three differences behind targets 3 to 5 for two models on the same rows.

    ``new`` and ``old`` are probabilities, ``new_high`` and ``old_high`` what each model flags at its
    own threshold, ``subdomain`` the rows on a host with a subdomain. Returns PR-AUC of the new model
    minus the old one; recall of the new model at its threshold minus recall of the old one at the
    threshold that flags as many legitimate rows; and the flagged share of legitimate hosts with a
    subdomain, old minus new (positive: the new model flags fewer).

    The recall comparison is the one of the target table: the old model is read at the best
    threshold that the number of false alarms allows, which can catch a row or two more than a
    threshold of its own would; a model compared with itself comes out at zero or a hair below.
    """
    from phishguard.evaluate import ranking_metrics

    labels = np.asarray(labels)
    legitimate, phishing = labels == 0, labels == 1
    pr_auc = ranking_metrics(labels, new)["pr_auc"] - ranking_metrics(labels, old)["pr_auc"]
    allowed = int((new_high & legitimate).sum())
    recall = float(new_high[phishing].mean()) - recall_at_false_alarms(labels, old, allowed)
    hosts = np.asarray(subdomain, dtype=bool) & legitimate
    share = float(old_high[hosts].mean() - new_high[hosts].mean()) if hosts.any() else 0.0
    return float(pr_auc), float(recall), share


def paired_intervals(labels, new, old, new_high, old_high, subdomain, *, resamples: int = INTERVAL_RESAMPLES, seed: int = INTERVAL_SEED) -> dict:
    """95% percentile intervals of :func:`holdout_differences` from a paired bootstrap over the rows:
    every resample draws the same rows for both models. The intervals say how large chance is; they
    stand next to the verdicts of the target table and never replace them."""
    arrays = [np.asarray(item) for item in (labels, new, old, new_high, old_high, subdomain)]
    point = holdout_differences(*arrays)
    rng = np.random.default_rng(seed)
    rows = len(arrays[0])
    draws = np.empty((resamples, 3))
    for index in range(resamples):
        pick = rng.integers(0, rows, rows)
        draws[index] = holdout_differences(*(item[pick] for item in arrays))
    report = {}
    for column, name in enumerate(("pr_auc", "recall_at_equal_false_alarms", "flagged_share_of_hosts_with_a_subdomain")):
        low, high = np.percentile(draws[:, column], [2.5, 97.5])
        report[name] = {
            "difference": float(point[column]), "low": float(min(low, point[column])), "high": float(max(high, point[column])),
            "share_of_resamples_above_zero": float((draws[:, column] > 0).mean()),
        }
    return report
