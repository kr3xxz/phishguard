"""Phase C of 1.8, spent data only: the conditions of docs/BRIEF_V1_8.md, section 4, for each candidate (D-152).

    .venv\\Scripts\\python.exe -I scripts\\count_candidates_v18.py        # writes reports/v18_candidates.json, about a minute

base = 1.7 (the July list); C1 = July and listed names never spared; C2 = the July-to-November list; C1+C2 = both.
(a) validation recall >= base; (b) test split recall >= base; (c) December phishing of E, F and G at High at most 0.3 points
below base; (d) G's ordinary sites under the endings at High not above base; (e) the 23,186 older phishing rows at High at
most 0.2 points below base. A candidate that fails is dropped.
"""
import json
import numpy as np, pandas as pd
from phishguard import config, data, known_names, model, scorecard_v17

trained, _ = model.load_model(); hi, lo = trained.threshold, trained.threshold_low
july, union, listed = known_names.load_fetched(), known_names.load_union(), known_names.load_listed()
VARIANTS = {"base (1.7)": (july, None), "C1 listed": (july, listed), "C2 July-November": (union, None), "C1+C2": (union, listed)}


def load(name): return data.load_feature_frame(name, popular=trained.popular).reset_index(drop=True)


V, T, E, F, G = (load(n) for n in ("validation", "test", "holdout_v15", "holdout_v16", "holdout_v17"))
O = pd.concat([f[f["label"] == 1] for f in (load(n) for n in scorecard_v17.OLDER)], ignore_index=True)
EFG = pd.concat([E[E["label"] == 1], F[F["label"] == 1], G[G["part"] == "phishing"]], ignore_index=True)
GE, GP = G[G["part"] == "endings"].reset_index(drop=True), G[G["part"] == "pages"].reset_index(drop=True)
rows = {}
for name, (known, listing) in VARIANTS.items():
    trained.known, trained.listed = known, listing
    pv, pt = trained.probabilities(V), trained.probabilities(T)
    pge = trained.probabilities(GE); lge = np.asarray(trained.risk_levels(pge, GE))
    rows[name] = {
        "validation recall": float((pv[(V["label"] == 1).to_numpy()] >= hi).mean()), "validation fpr": float((pv[(V["label"] == 0).to_numpy()] >= hi).mean()),
        "test recall": float((pt[(T["label"] == 1).to_numpy()] >= hi).mean()), "test fpr": float((pt[(T["label"] == 0).to_numpy()] >= hi).mean()),
        "EFG phishing High": float((trained.probabilities(EFG) >= hi).mean()),
        "G endings High": float((lge == "High").mean()), "G endings M/H": float((lge != "Low").mean()),
        "G pages High": float((trained.probabilities(GP) >= hi).mean()),
        "older High": float((trained.probabilities(O) >= hi).mean()),
    }
base = rows["base (1.7)"]
result = {"rows": rows, "sizes": {"validation": len(V), "test": len(T), "EFG phishing": len(EFG), "G endings": len(GE), "G pages": len(GP), "older": len(O)}, "conditions": {}}
for name in ("C1 listed", "C2 July-November", "C1+C2"):
    r = rows[name]
    result["conditions"][name] = {
        "a validation recall >= 1.7": r["validation recall"] >= base["validation recall"] - 1e-12,
        "b test recall >= 1.7": r["test recall"] >= base["test recall"] - 1e-12,
        "c December phishing High at most 0.3 points below 1.7": base["EFG phishing High"] - r["EFG phishing High"] <= 0.003 + 1e-12,
        "d G endings High not above 1.7": r["G endings High"] <= base["G endings High"] + 1e-12,
        "e older phishing High at most 0.2 points below 1.7": base["older High"] - r["older High"] <= 0.002 + 1e-12,
    }
(config.REPORTS_DIR / "v18_candidates.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
keys = list(base)
print("variant".ljust(18) + "".join(k[:16].rjust(17) for k in keys))
for name, r in rows.items():
    print(name.ljust(18) + "".join(f"{100 * r[k]:16.2f}%" for k in keys))
for name, cond in result["conditions"].items():
    print(name, "->", "PASS" if all(cond.values()) else "FAIL", {k[:1]: ("PASS" if v else "FAIL") for k, v in cond.items()})
