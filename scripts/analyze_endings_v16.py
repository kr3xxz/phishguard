"""What does the ending of an address do by itself? The transplant test of v1.6.

The names of 400 ordinary ``.com`` sites are given every ending that the training data of 1.5 knows, and nothing
else changes: ``garden-tools.com`` becomes ``garden-tools.xyz``. Whatever share of them a model then calls High is the
doing of the ending alone. The names are home pages of the December crawl in the spent evaluation tables of 1.4 and
1.5, on domains that no training table holds. The addresses are put together; nothing is fetched and nothing is
claimed about the sites that may exist under them.

The endings at 5% or more under model 1.5 are ``config.DISTRUSTED_ENDINGS`` (a test compares the two). Each release
runs with its own source, from the archive when it is not the live one, in processes of its own.

Usage:  .venv\\Scripts\\python.exe -I scripts\\analyze_endings_v16.py
Writes: reports/v16_endings.json and .md. Exit code 2 when the archive of a release is missing.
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

FIRST = "1.5"  # the release that defines the list
NAMES, SEED, SHARE = 400, config.SEED + 30, 0.05
MIN_DOMAINS = 5  # an ending is tried when the training data of 1.5 hold this many domains under it
PROCESSES = 4
STEM = "v16_endings"
#: The training tables of 1.5 by name, so that a later release does not change what is tried.
TRAINING_V15 = ("train", "train_additions", "train_additions_v12", "holdout", "holdout_v12", "train_additions_v15")
SPENT = ("holdout_v14_december", "holdout_v15")
WORKER = """
import sys
from pathlib import Path
root = Path(sys.argv[1]); sys.path.insert(0, str(root / "src"))
import numpy as np, pandas as pd, phishguard
from phishguard import features, model
assert Path(phishguard.__file__).resolve().is_relative_to(root.resolve()), "another copy of the package was imported"
trained, metadata = model.load_model(root / "models")
assert metadata["model_version"] == sys.argv[4]
urls = Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()
frame = pd.concat([pd.DataFrame({"url": urls}), features.build_feature_frame(urls, trained.popular)], axis=1)
p = trained.probabilities(frame)
np.savez(sys.argv[3], p=p, high=p >= trained.threshold, medium=p >= trained.threshold_low)
"""


def score(release: str, urls: list[str], work: Path) -> dict[str, np.ndarray]:
    """Probabilities and the two threshold tests of one release, with the source it was released with."""
    live = json.loads((config.MODELS_DIR / config.METADATA_FILENAME).read_text(encoding="utf-8"))["model_version"]
    if release == live:
        root = config.PROJECT_ROOT
    else:
        rollback_check.use(release)
        rollback_check.WORK_DIR = work / f"release-{release}"
        root = rollback_check.unpack()
    size = -(-len(urls) // PROCESSES)
    jobs = []
    for part in range(PROCESSES):
        listed, out = work / f"{release}-{part}.txt", work / f"{release}-{part}.npz"
        listed.write_text("\n".join(urls[part * size:(part + 1) * size]), encoding="utf-8", newline="\n")
        jobs.append((out, subprocess.Popen([sys.executable, "-I", "-W", "ignore", "-c", WORKER, str(root), str(listed), str(out), release],
                                           cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")))
    results = []
    for out, job in jobs:
        _, error = job.communicate()
        if job.returncode:
            raise RuntimeError(f"release {release} did not run:\n{error[-2000:]}")
        with np.load(out) as found:
            results.append({key: found[key] for key in found.files})
    return {key: np.concatenate([part[key] for part in results]) for key in results[0]}


def endings_and_names() -> tuple[pd.DataFrame, list[str]]:
    """Every ending that is tried, with what the training data of 1.5 hold under it; the 400 names."""
    train = pd.concat([data.load_feature_frame(name)[["label", "domain", "tld"]] for name in TRAINING_V15], ignore_index=True).drop_duplicates("domain")
    counts = train.groupby("tld")["label"].agg(domains="size", phishing="sum")
    readable = np.array([bool(tld) and "(" not in tld and tld.isascii() for tld in counts.index])
    counts = counts[(counts["domains"].to_numpy() >= MIN_DOMAINS) & readable]
    spent = pd.concat([data.load_feature_frame(name)[["url", "label", "source", "domain", "tld"]] for name in SPENT], ignore_index=True)
    sites = spent[(spent["label"] == 0) & (spent["source"] == "commoncrawl") & ~spent["domain"].isin(set(train["domain"]))].drop_duplicates("domain")
    counts["crawled"] = sites["tld"].value_counts().reindex(counts.index).fillna(0).astype(int)
    names = sites.loc[(sites["tld"] == "com") & (sites["domain"].str.count(r"\.") == 1), "domain"].str.removesuffix(".com")
    return counts.sort_index(), sorted(names.sample(NAMES, random_state=SEED))


def analyse(releases: tuple[str, ...]) -> dict:
    counts, names = endings_and_names()
    urls = [f"https://{name}.{ending}/" for ending in counts.index for name in names]
    work = config.PROJECT_ROOT / "scratch" / "endings-v16"
    if work.exists():
        shutil.rmtree(work)  # left behind by an earlier run of this script
    work.mkdir(parents=True)
    try:
        scored = {release: score(release, urls, work) for release in releases}
    finally:
        shutil.rmtree(work, ignore_errors=True)
    rows = {}
    for position, (ending, row) in enumerate(counts.iterrows()):
        part = slice(position * NAMES, (position + 1) * NAMES)
        rows[ending] = {"training": {"phishing": int(row["phishing"]), "ordinary": int(row["domains"] - row["phishing"])}, "crawled ordinary sites in the spent tables": int(row["crawled"]),
                        **{release: {"high": float(found["high"][part].mean()), "medium or high": float(found["medium"][part].mean())} for release, found in scored.items()}}
    return {"names": NAMES, "seed": SEED, "releases": list(releases), "endings tried": len(rows),
            "endings at 5% or more": {release: sum(row[release]["high"] >= SHARE for row in rows.values()) for release in releases},
            "endings at 50% or more": {release: sum(row[release]["high"] >= 0.5 for row in rows.values()) for release in releases},
            "endings": rows}


def markdown(report: dict) -> str:
    releases = report["releases"]
    lines = ["# v1.6: what the ending does by itself", "",
             f"Generated by `scripts/analyze_endings_v16.py`. The names of {report['names']} ordinary `.com` sites with every ending that has at least {MIN_DOMAINS} domains in the training data "
             "of 1.5. The addresses are put together. Cells: share of the names that a release calls High.", "",
             "| | " + " | ".join(releases) + " |", "|---|" + "---:|" * len(releases)]
    for key in ("endings at 5% or more", "endings at 50% or more"):
        lines.append(f"| {key}, of {report['endings tried']} | " + " | ".join(str(report[key][release]) for release in releases) + " |")
    lines += ["", f"## Endings at 5% or more under model {FIRST}", "",
              "| Ending | " + " | ".join(releases) + " | Training data of 1.5: phishing / ordinary domains | Ordinary sites in the spent crawl samples |", "|---|" + "---:|" * (len(releases) + 2)]
    chosen = [(ending, row) for ending, row in report["endings"].items() if row[FIRST]["high"] >= SHARE]
    for ending, row in sorted(chosen, key=lambda item: (-item[1][FIRST]["high"], item[0])):
        lines.append(f"| `.{ending}` | " + " | ".join(f"{100 * row[release]['high']:.0f}%" for release in releases)
                     + f" | {row['training']['phishing']:,} / {row['training']['ordinary']:,} | {row['crawled ordinary sites in the spent tables']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    live = json.loads((config.MODELS_DIR / config.METADATA_FILENAME).read_text(encoding="utf-8"))["model_version"]
    releases = tuple(dict.fromkeys((FIRST, live)))
    archive = config.MODELS_DIR / "archive"
    if FIRST != live and not (archive / f"source_{FIRST}.zip").is_file():
        print(f"no archive of release {FIRST} here: a rebuilt copy has none")
        return 2
    report = analyse(releases)
    (config.REPORTS_DIR / f"{STEM}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    (config.REPORTS_DIR / f"{STEM}.md").write_text(markdown(report), encoding="utf-8", newline="\n")
    print(f"{report['endings tried']} endings, {NAMES} names; at 5% or more: {report['endings at 5% or more']}; at 50% or more: {report['endings at 50% or more']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
