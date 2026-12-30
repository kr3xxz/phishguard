"""Where the gain of model 1.5 on the December domains comes from, and what ordinary sites pay for it.

Run after the evaluation sets were scored; it decides nothing. The gain is split by the ending of the domain, and
the ordinary home pages of the December crawl that no table holds show how often a site with such an ending is
called High by each release. Model 1.4 runs with its own archived source in a process of its own.

Usage:  .venv\\Scripts\\python.exe -I scripts\\analyze_gain_v15.py
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import zipfile

import numpy as np
import pandas as pd

from phishguard import config, data, holdout, holdout_v15, model
from phishguard.features import build_feature_frame, host_registered_domain, parse_url, strip_www

ENDINGS = ("casa", "pro", "digital")  # the three with the most newly caught domains
WORK_DIR = config.PROJECT_ROOT / "scratch" / "gain-1.4"
_WORKER = """
import sys
from pathlib import Path
root = Path(sys.argv[1]); sys.path.insert(0, str(root / "src"))
import numpy as np, pandas as pd
from phishguard import features, model
trained, _ = model.load_model(root / "models")
urls = Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()
frame = pd.concat([pd.DataFrame({"url": urls}), features.build_feature_frame(urls, trained.popular)], axis=1)
np.save(sys.argv[3], trained.probabilities(frame) >= trained.threshold)
"""


def flagged_by_14(urls: list[str]) -> np.ndarray:
    """Which addresses model 1.4 calls High, asked of its archived source."""
    archive = config.MODELS_DIR / "archive"
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)  # left behind by an earlier run of this script
    (WORK_DIR / "models").mkdir(parents=True)
    try:
        with zipfile.ZipFile(archive / "source_1.4.zip") as packed:
            packed.extractall(WORK_DIR)
        shutil.copyfile(archive / "phishguard_model_1.4.joblib", WORK_DIR / "models" / config.MODEL_FILENAME)
        shutil.copyfile(archive / "metadata_1.4.json", WORK_DIR / "models" / config.METADATA_FILENAME)
        shutil.copyfile(config.REFERENCE_PATH, WORK_DIR / "models" / config.REFERENCE_PATH.name)
        (WORK_DIR / "urls.txt").write_text("\n".join(urls), encoding="utf-8", newline="\n")
        subprocess.run([sys.executable, "-I", "-W", "ignore", "-c", _WORKER, str(WORK_DIR), str(WORK_DIR / "urls.txt"), str(WORK_DIR / "out.npy")], check=True, cwd=WORK_DIR)
        return np.load(WORK_DIR / "out.npy")
    finally:
        shutil.rmtree(WORK_DIR, ignore_errors=True)


def main() -> int:
    trained, metadata = model.load_model()
    if trained.version != "1.5":
        sys.exit(f"this analysis is about model 1.5, not {trained.version}")
    table = data.load_table("holdout_v15")
    frame = pd.concat([table, build_feature_frame(table["url"].tolist(), trained.popular)], axis=1)
    kept = pd.read_csv(config.REPORTS_DIR / "v15_baseline_scores.csv").query("set == 'E'")
    old_threshold = json.loads((config.REPORTS_DIR / "v15_baseline.json").read_text(encoding="utf-8"))["threshold"]
    new, old, phishing = trained.probabilities(frame), kept["probability"].to_numpy(), table["label"].to_numpy() == 1
    alarms = int((old[~phishing] >= old_threshold).sum())
    caught_new, caught_old = (scores > np.sort(scores[~phishing])[::-1][alarms] for scores in (new, old))
    ending = frame["tld"].to_numpy()
    three = np.isin(ending, ENDINGS)

    def share(rows) -> dict:
        return {"rows": int(rows.sum()), "old": float(caught_old[rows].mean()), "new": float(caught_new[rows].mean())}

    gain = {"all": share(phishing), "without the three endings": share(phishing & ~three), **{name: share(phishing & (ending == name)) for name in (*ENDINGS, "com", "net", "org")}}

    # ordinary home pages of the December crawl on domains that no table holds, one page per domain
    pool = holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_V15)
    pool["domain"] = [host_registered_domain(strip_www(parse_url(url).host)) for url in pool["url"]]
    known = set().union(*(set(data.load_table(name)["domain"]) for name in data.FEATURE_TABLES if name != "sold_endings_v15"))
    known |= {domain for domain in holdout_v15.load_cert_polska()["domain"]}
    pool = pool[(pool["domain_pages"].astype(int) >= config.HOLDOUT_MIN_SITE_PAGES) & ~pool["domain"].isin(known)].drop_duplicates("domain")
    pages = [f"https://{domain}/" for domain in pool["domain"]]
    pages_frame = pd.concat([pd.DataFrame({"url": pages}), build_feature_frame(pages, trained.popular)], axis=1)
    now, before, where = trained.probabilities(pages_frame) >= trained.threshold, flagged_by_14(pages), pages_frame["tld"].to_numpy()

    def cost(rows) -> dict:
        return {"sites": int(rows.sum()), "old": float(before[rows].mean()) if rows.any() else None, "new": float(now[rows].mean()) if rows.any() else None}

    price = {"all": cost(np.ones(len(pages), dtype=bool)), "without the three endings": cost(~np.isin(where, ENDINGS)), **{name: cost(where == name) for name in ENDINGS}}
    report = {"model_sha256": metadata["model_sha256"], "false_alarms": alarms, "gain": gain, "ordinary": price}
    (config.REPORTS_DIR / "v15_gain.json").write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    lines = ["# Where the gain of 1.5 comes from (generated by `scripts/analyze_gain_v15.py`)", "",
             f"Phishing of set E caught at the {alarms} false alarms of model 1.4:", "", "| Domains | Rows | 1.4 | 1.5 |", "|---|---:|---:|---:|",
             *(f"| {name if ' ' in name or name == 'all' else '`.' + name + '`'} | {part['rows']:,} | {part['old']:.1%} | {part['new']:.1%} |" for name, part in gain.items()), "",
             "Ordinary sites of the December crawl that no table holds (home page, one per domain), called High at each model's own threshold:", "", "| Sites | Number | 1.4 | 1.5 |", "|---|---:|---:|---:|",
             *(f"| {name if ' ' in name or name == 'all' else '`.' + name + '`'} | {part['sites']:,} | {part['old']:.1%} | {part['new']:.1%} |" for name, part in price.items() if part["sites"]), ""]
    (config.REPORTS_DIR / "v15_gain.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
