# PhishGuard v1.5 brief

Written on 2026-12-22, after 1.4.0 was finished and before any v1.5 table, feature or model existed. The
targets in section 5 were fixed before any row of the new evaluation set was read, scored or listed.
All decisions are PROPOSED: the user asked for "1.5" and approved no single item.

## 1. Mission

1. **Catch more new phishing**, the weakest number of 1.4 (26% of the December links that no list had
   named by October, at the shipped threshold).
2. **Repair the two regressions that 1.4 disclosed**: ordinary sites under endings that are sold
   (`uk.com`) called High (D-116), and a look-alike of a well-known name called Low (D-115).
3. **Judge on data that shares neither list nor month with the training data.**

The model stays a logistic regression on the text of the URL. The interface stays at 1.3.2.

## 2. What was measured first (development data only)

Trial fits at C = 3, thresholds by the rules of 1.4 (`scratch/tools/v15_trial.py`). "CERT" is 8,000
domains that CERT Polska listed from September to November; "December" is the spent December set of 1.4.
These trials ran before this brief, so they explain the choices below and prove nothing.

| Added to the training data of 1.4 | CERT | MetaMask | December phishing | December false alarms | Validation recall |
|---|---|---|---|---|---|
| nothing | 41.6% | 51.2% | 73.4% | 1.40% | 70.5% |
| 15,000 domains of the MetaMask list | 44.6% | 70.5% | 76.9% | 1.54% | 69.5% |
| 15,000 older domains of the CERT list | 59.2% | 52.6% | 72.8% | 1.76% | 69.8% |
| both | 60.1% | 69.9% | 75.8% | 1.70% | 69.2% |
| MetaMask and 12,573 unused links of the newer list | 44.7% | 70.3% | 77.7% | 1.67% | 69.9% |
| 12,000 more ordinary home pages | 41.3% | 51.0% | 74.0% | 1.48% | 71.2% |

* **A list mostly teaches its own style.** CERT entries raise later CERT entries by 18 points and nothing
  else, and cost false alarms. MetaMask entries help on all three sources.
* **Bank names do not help.** The handoff called a public list of banks the most promising step. The FDIC
  register (4,087 bank domains, names of eight letters or more, found inside a foreign domain) fires on
  0.68% of ordinary home pages and on 0.12% to 0.64% of phishing, because banks are also called
  "solutions" and "partners". With ten letters it finds 5 of 1,417 December links. Dropped.
* **Names of wallets and exchanges do.** As whole words, 45 such names (two thirds of them on no brand
  list) stand in 5.8% of the December phishing and 7.2% of the MetaMask sample, against about 0.01% of
  ordinary pages.

## 3. Sources and roles

| Data | Role in 1.5 |
|---|---|
| training data of 1.4 | training |
| MetaMask `eth-phishing-detect`, state of 30 November 2026 (pinned commit) | training candidates |
| validation split, `holdout_v13`, `longtail_august` | calibration and thresholds, as in 1.4 |
| `holdout_v14_december`, `holdout_v14` (spent), CERT entries of September to November | development: compare variants, never fit |
| **E, new: `holdout_v15.csv`** | frozen; decides |
| **S, new: sites and phishing under sold endings** | half development, half frozen (split by a hash of the name) |
| **M, new: domains that MetaMask added after 30 November** | frozen; second opinion, shares its list with the training data |

**E.** Phishing: 4,432 registered domains that the warning list of CERT Polska first named between 1 and 22
December 2026, one host each, none in any table, in either Phishing.Database list or in the MetaMask list.
Legitimate: 6,111 home pages and 180 other pages from 800 random blocks of the December crawl that no set
has read (the crawl is still the newest; no training row comes from it). **No CERT entry of any month
becomes training data**, or E would lose its independence.

Limits of E, known beforehand: the list holds host names only, so nothing is said about paths; it covers
what Polish users meet; and besides phishing in the strict sense it names fake shops and fake investment
sites, many with harmless names that no reader of a URL can recognise. Recall on E will therefore be far
below the numbers of earlier sets, for every model. The comparison counts, not the level.

Not used: the OpenPhish feed (its terms exclude product development) and the JPCERT/CC list (no licence is
stated, and it ends in September).

## 4. Changes that may be made

1. **Training data:** up to 15,000 domains of the MetaMask list, none of them in any set.
2. **Brand list:** wallets and exchanges with their official names. Names that are ordinary words count
   only as a whole word.
3. **Sold endings:** an ending whose operator sells the names under it as domain names is read as a public
   suffix, not as a platform. The registered domain used to split the data stays as it is, so that no
   existing table changes.
4. **Lowest level for look-alikes:** Medium when the host is a look-alike spelling of a well-known name.
   The probability is not touched.

**Rule of choice** for 1 and 2, on development data: recall at the number of false alarms of model 1.4 rises
by at least 1.0 point on the CERT development months or on the December phishing, falls by more than 0.5
points on neither, and validation PR-AUC falls by no more than 0.003. For 3, the rate of ordinary sites at
High in the development half of S has to fall. For 4, it may raise at most 0.3% of ordinary pages from Low.
Anything that fails its rule is left out and recorded. Nothing else is tried.

## 5. Targets

Model 1.4 is scored once on E, S and M before any 1.5 model exists. Model 1.5 is scored once at the end.

| # | Metric | Target |
|---|---|---|
| 1 | E | 10,723 rows as described, one label per registered domain, no overlap, pinned SHA-256 |
| 2 | Baseline | 1.4 scored once on E, S and M, with recipe, model hash and row counts |
| 3 | E: recall at the number of false alarms of 1.4 | at least 1.5 points above 1.4 |
| 4 | E: PR-AUC | above 1.4 |
| 5 | E: crawled ordinary pages at High | at most 2.0% |
| 6 | E: recall at each model's own threshold | not below 1.4 |
| 7 | M: recall at each model's own threshold | at least 10 points above 1.4 |
| 8 | S, frozen half: ordinary sites at High | at most half the rate of 1.4 |
| 9 | S, frozen half: phishing at High | no more than 5 points below 1.4 |
| 10 | Look-alikes at Low in the fixed look-alike sets | none |
| 11 | The fixed sets that 1.4 was held to (target 6 of its brief) | no loss against 1.4 |
| 12 | Validation recall | no more than 2.0 points below 1.4 (70.69%) |
| 13 | Reproducibility | tables, reports and recipe pinned; the whole suite passes; 1.2, 1.3 and 1.4 can be put back |

Expected before scoring: the gain on E is 2 to 3 points and comes from names, not from the CERT campaigns,
which the model has never seen. Target 6 may fail while target 3 holds if the thresholds land higher.
Intervals: crawled pages are drawn by index block, CERT entries by day of listing, because campaigns are
registered in batches.

**Standing limits that 1.4 misses** (validation recall of 74.35%, 116 of 128 unlisted look-alikes at High)
are reported again. 1.5 is not expected to meet them.

## 6. Phases

* **A** Freeze E, S and M; score 1.4 on them once.
* **B** Sold endings, wallet names and the lowest level, each with failing tests first, measured on
  development data.
* **C** Training additions; choose by the rule of section 4.
* **D** Archive 1.4, train 1.5, score it once, fill in the targets, explain every FAIL.
* **E** Fresh copy, suite, rollback, documents.

Rules carried over from the 1.4 brief: no listed URL is ever visited or resolved; results are PASS, FAIL or
NOT VERIFIED; every phase has a PLAN and a REVIEW in `docs/PROGRESS.md`; nothing is tuned after E is scored.

## Note added when the release was closed (2026-12-22); the targets above are unchanged

- "First named between 1 and 22 December 2026" can only be said against what the list still holds. As it was read, it reaches back to 22 June 2026.
  A domain that was listed before that, removed and listed again in December would count as new here.
- Target 9 was written before the baseline of S was known. 1.4 called 87% of the ordinary sites under sold endings phishing, so its recall there was no standard to hold
  1.5 to. It is reported as the FAIL it is.
- "No CERT entry of any month becomes training data" holds for what was taken from the list. 102 domains that it names are in the training data through other lists; none of them is in E.
