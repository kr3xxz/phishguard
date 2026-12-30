"""What a look-alike gets when an ordinary page follows the host: models 1.3, 1.4 and 1.5.

Every path in the look-alike sets is a lure (``/login``, ``/unlock``, ``/tracking/pay``), and so is nearly every path in the
other sets of invented phishing. "With a path both are High", written about two look-alikes when 1.4 was released, was
therefore a statement about sign-in paths and is not true of others. Here the hosts of those sets get the paths of
real ordinary and of real phishing addresses of the validation split.

It decides nothing and learns nothing. The addresses are put together, so the shares compare models and kinds of
address; they are not rates of anything on the web. Nothing is fetched. Every model runs with its own archived
source, in a process of its own: 1.5 too since v1.6, whose code judges such addresses by another rule.

Usage:  .venv\\Scripts\\python.exe -I scripts\\analyze_lookalike_paths_v15.py
Writes: reports/v15_lookalike_paths.json and .md. Exit code 2 when the archive of a release is missing.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rollback_check  # noqa: E402

from phishguard import config, data  # noqa: E402
from phishguard.features import build_feature_frame  # noqa: E402

RELEASES = ("1.3", "1.4", "1.5")
LEVELS = ("High", "Medium", "Low")
STEM = "v15_lookalike_paths"
#: The two names of decision D-115, and the endings a reader of the 1.4 report tried on them.
TWO_NAMES = ("https://wikiped" + chr(0x0456) + "a.org", "https://vvikipedia.org")
ENDINGS = ("/", "/a", "/index.html", "/?q=1", "/search?q=test", "/login", "/signin", "/account/verify", "/wp-admin/", "/secure/login.php",
           "/w/index.php?title=Special:UserLogin", "/donate", "/wiki", "/wiki/Main_Page", "/about", "/en", "/news/2026/12/22/story.html")
MANY, FEW = 400, 50  # real paths for the two names, and for every host of a set
TRICKS_IN_THE_HOST = ("typosquat", "homograph", "punycode", "brand_in_subdomain", "brand_words")
#: The groups whose hosts are look-alike spellings that the rule of decision D-119 can read.
SPELLED = {"names on no brand list": ("unlisted: foreign_letter", "unlisted: digit_swap", "unlisted: letter_pair", "unlisted: mixed_alphabet"),
           "names of the brand list": ("listed: typosquat", "listed: homograph", "listed: punycode")}
_HOST = r"^(https?://[^/?#]+)"
_WORKER = """
import sys
from pathlib import Path
root = Path(sys.argv[1]); sys.path.insert(0, str(root / "src"))
import numpy as np, pandas as pd, phishguard
from phishguard import features, model
assert Path(phishguard.__file__).resolve().is_relative_to(root.resolve()), "the live package was imported, not the archived one"
trained, metadata = model.load_model(root / "models")
assert metadata["model_version"] == sys.argv[4]
urls = Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()
frame = pd.concat([pd.DataFrame({"url": urls}), features.build_feature_frame(urls, trained.popular)], axis=1)
p = trained.probabilities(frame)
level = trained.risk_levels(p, frame) if hasattr(trained, "risk_levels") else np.where(p >= trained.threshold, "High", np.where(p >= trained.threshold_low, "Medium", "Low"))
np.savez(sys.argv[3], p=p, level=np.asarray(level, dtype="U6"))
"""


def real_paths() -> dict[str, list[str]]:
    """What follows the host in real addresses of the validation split, in a fixed random order."""
    rows = data.load_split("validation")
    rows = rows.assign(rest=rows["url"].str.replace(_HOST, "", regex=True))
    rows = rows[rows["rest"].str.len() > 1]
    return {name: rows[rows["label"] == label].drop_duplicates("rest")["rest"].sample(MANY, random_state=config.SEED).tolist()
            for name, label in (("ordinary", 0), ("phishing", 1))}


def _hosts(path: Path, keep=None) -> pd.DataFrame:
    rows = pd.read_csv(path, dtype=str, keep_default_na=False)
    rows = rows.assign(host=rows["url"].str.extract(_HOST)[0]).drop_duplicates("host")
    return rows if keep is None else rows[keep(rows)]


def addresses() -> pd.DataFrame:
    """Every address that is scored: which group of hosts, which kind of path."""
    paths, rows = real_paths(), []
    rows += [("two names", "asked", host, ending) for host in TWO_NAMES for ending in ENDINGS]
    rows += [("two names", kind, host, path) for kind, many in paths.items() for host in TWO_NAMES for path in many]
    unlisted = _hosts(config.TARGETED_SETS_V13["lookalike_unlisted"])
    tricks = _hosts(config.TARGETED_SETS["lookalike_tricks"], lambda t: t["category"].isin(TRICKS_IN_THE_HOST))
    # the first ten rows of the Blogspot set are bare names without meaning; the other thirty have a page or a tell-tale name
    lured = _hosts(config.TARGETED_SETS_V12["blogspot_country"], lambda t: t.index >= 10)
    for prefix, table in (("unlisted", unlisted), ("listed", tricks)):
        rows += [(f"{prefix}: {category}", kind, host, path) for kind, many in paths.items() for host, category in zip(table["host"], table["category"], strict=True) for path in many[:FEW]]
        rows += [(f"{prefix}: {category}", "bare", host, "/") for host, category in zip(table["host"], table["category"], strict=True)]
    rows += [("fake blogs", kind, host, path) for kind, many in paths.items() for host in lured["host"] for path in many[:FEW]]
    table = pd.DataFrame(rows, columns=["group", "paths", "host", "path"])
    return table.assign(url=table["host"] + table["path"])


def score_with_archive(release: str, urls: list[str]) -> subprocess.Popen:
    """Start one archived model, unpacked into a folder of its own, on the list of addresses."""
    rollback_check.use(release)
    rollback_check.WORK_DIR = config.PROJECT_ROOT / "scratch" / f"paths-{release}"
    root = rollback_check.unpack()
    (root / "urls.txt").write_text("\n".join(urls), encoding="utf-8", newline="\n")
    return subprocess.Popen([sys.executable, "-I", "-W", "ignore", "-c", _WORKER, str(root), str(root / "urls.txt"), str(root / "out.npz"), release],
                            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")


def _metadata() -> dict:
    return json.loads((config.MODELS_DIR / "archive" / "metadata_1.5.json").read_text(encoding="utf-8"))


def score(table: pd.DataFrame) -> pd.DataFrame:
    urls = table["url"].tolist()
    jobs = {release: score_with_archive(release, urls) for release in RELEASES}
    try:
        table = table.assign(rule=build_feature_frame(urls, data.project_popular())["brand_typo"].to_numpy() > 0)
        for release, job in jobs.items():
            _, error = job.communicate()
            if job.returncode:
                raise RuntimeError(f"the archived code of {release} did not run:\n{error[-2000:]}")
            with np.load(config.PROJECT_ROOT / "scratch" / f"paths-{release}" / "out.npz") as out:
                table[f"p {release}"], table[f"level {release}"] = out["p"], out["level"]
        table["raised"] = (table["level 1.5"] == "Medium") & (table["p 1.5"] < _metadata()["threshold_low"])
    finally:
        for release, job in jobs.items():
            if job.poll() is None:
                job.kill()
                job.communicate()
            shutil.rmtree(config.PROJECT_ROOT / "scratch" / f"paths-{release}", ignore_errors=True)
    return table


def summary(rows: pd.DataFrame) -> dict:
    return {"addresses": int(len(rows)), "hosts": int(rows["host"].nunique()),
            **{release: {level: float((rows[f"level {release}"] == level).mean()) for level in LEVELS} for release in RELEASES},
            "look-alike rule fires": float(rows["rule"].mean()), "raised to Medium by the rule": float(rows["raised"].mean())}


def analyse(table: pd.DataFrame) -> dict:
    asked = table[(table["group"] == "two names") & (table["paths"] == "asked")]
    spelled = {**{name: table["group"].isin(groups) for name, groups in SPELLED.items()}, "all": table["group"].isin([group for groups in SPELLED.values() for group in groups])}
    assert table.loc[spelled["all"], "rule"].all(), "the look-alike rule does not read every one of these hosts"
    return {
        "model_sha256": _metadata()["model_sha256"],
        "endings": [{"host": row["host"], "ending": row["path"], **{release: {"probability": round(float(row[f"p {release}"]), 4), "level": row[f"level {release}"]} for release in RELEASES},
                     "raised": bool(row["raised"])} for _, row in asked.iterrows()],
        "groups": {f"{group} | {paths}": summary(rows) for (group, paths), rows in table[table["paths"] != "asked"].groupby(["group", "paths"], sort=True)},
        "look-alike spellings": {name: {paths: summary(table[rows & (table["paths"] == paths)]) for paths in ("ordinary", "phishing", "bare")} for name, rows in spelled.items()},
    }


def markdown(report: dict) -> str:
    def cell(entry: dict, release: str) -> str:
        return " / ".join(f"{100 * entry[release][level]:.0f}%" for level in LEVELS)

    lines = ["# v1.5: look-alikes with an ordinary page behind the host", "",
             "Generated by `scripts/analyze_lookalike_paths_v15.py`. Addresses put together from the hosts of the fixed sets and the paths of real addresses of the "
             "validation split (seed 42). The shares compare models and kinds of address; they are not rates on the web. Cells: High / Medium / Low.", "",
             "## Look-alike spellings", "",
             "Every host of the two look-alike sets that the rule of decision D-119 can read. Typing errors of names on no brand list are not among them (no rule reads them); they are in the next table.", "",
             "| Look-alikes of | What follows the host | Addresses | 1.3 | 1.4 | 1.5 | 1.5: Medium only because of the rule |", "|---|---|---:|---:|---:|---:|---:|"]
    names = {"ordinary": "the path of a real ordinary page", "phishing": "the path of a real phishing page", "bare": "nothing"}
    for name, kinds in report["look-alike spellings"].items():
        for paths, entry in kinds.items():
            lines.append(f"| {name} ({entry['hosts']} hosts) | {names[paths]} | {entry['addresses']:,} | " + " | ".join(cell(entry, release) for release in RELEASES)
                         + f" | {100 * entry['raised to Medium by the rule']:.0f}% |")
    lines += ["", "## By group", "", "| Hosts | Path | Addresses | 1.3 | 1.4 | 1.5 | Rule fires | Raised |", "|---|---|---:|---:|---:|---:|---:|---:|"]
    for key, entry in report["groups"].items():
        group, paths = key.split(" | ")
        lines.append(f"| {group} ({entry['hosts']}) | {paths} | {entry['addresses']:,} | " + " | ".join(cell(entry, release) for release in RELEASES)
                     + f" | {100 * entry['look-alike rule fires']:.0f}% | {100 * entry['raised to Medium by the rule']:.0f}% |")
    lines += ["", "## The two names of decision D-115 with 17 endings", "", "| Host | Ending | 1.3 | 1.4 | 1.5 |", "|---|---|---|---|---|"]
    for row in report["endings"]:
        lines.append(f"| `{row['host'].removeprefix('https://')}` | `{row['ending']}` | " + " | ".join(f"{row[release]['level']} {row[release]['probability']:.3f}" for release in RELEASES)
                     + (" (raised)" if row["raised"] else "") + " |")
    return "\n".join(lines) + "\n"


def main() -> int:
    archive = config.MODELS_DIR / "archive"
    missing = [name for release in RELEASES for name in (f"source_{release}.zip", f"phishguard_model_{release}.joblib", f"metadata_{release}.json") if not (archive / name).is_file()]
    if missing:
        print(f"no archive here ({', '.join(missing)} missing): a rebuilt copy has none")
        return 2
    report = analyse(score(addresses()))
    (config.REPORTS_DIR / f"{STEM}.json").write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    (config.REPORTS_DIR / f"{STEM}.md").write_text(markdown(report), encoding="utf-8", newline="\n")
    for paths, entry in report["look-alike spellings"]["all"].items():
        print(f"{paths:<9} {entry['addresses']:>5} addresses, High/Medium/Low:", "  ".join(f"{release}: " + "/".join(f"{100 * entry[release][level]:.1f}" for level in LEVELS) for release in RELEASES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
