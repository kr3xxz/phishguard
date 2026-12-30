# PhishGuard evaluation

Sections 1 and 2 were written on 2026-12-02 before any model was fitted. Results are added below
them phase by phase; every number comes from a command that was run, and the generated tables it
was copied from are named next to it.

Sections 1 to 9 are the record of version 1.0 and are left as they were written; the generated
reports they quote are kept in `reports/archive/v1.0/`. Version 1.1 starts at section 10: the plan
and the frozen 1.0 baseline (10), the results with the target table (11), the explanations (12) and
the re-checked safety properties and speed (13). Version 1.2 is sections 14 (plan and frozen 1.1
baseline), 15 (results) and 16 (explanations). Version 1.3 is sections 17 (plan and frozen 1.2
baseline) and 18 (results, the table behind the limit on small sites, the explanations). Version 1.4 is
section 19, 1.5 is section 20 and 1.6 is section 21. The current model is 1.6; each release's numbers were measured with that release's model and
are not recomputed here.

## 1. Protocol (fixed before any model was fitted)

**Data roles**

| Split | Rows | Used for |
|---|---:|---|
| train | 190,709 | fitting models, cross-validation (grouped by registered domain) |
| validation | 40,157 | comparing models, choosing the calibration method, choosing the threshold, error analysis that may change features |
| test | 41,064 | one final evaluation in Phase 4, after everything is frozen. Never used for a decision. |

No registered domain appears in more than one split.

**Score.** Every model outputs a number per URL, higher = more likely phishing (the predicted
probability of the phishing class, or the rule count for the rule baseline).

**Primary metric.** PR-AUC (average precision) on validation. It is the area under the
precision-recall curve and does not depend on a threshold.

**Also reported.** ROC-AUC; and at the operating point: precision, recall, F1, false-positive rate
(FPR) and the confusion matrix.

**Operating point.** The threshold is the lowest score `t` for which at most 1% of the legitimate
validation URLs have a score of `t` or more (FPR <= 1%, because blocking a real site is costly).
A URL is called phishing when its score is at least `t`. Recall at that point is reported. If no
threshold meets the limit (a model that gives every URL the same score), the model predicts nothing
and its recall is 0.

**Slices.** At the same threshold, the following parts of the validation split are reported
separately, because the audit in `docs/DATA_CARD.md` showed that an overall number hides them:

- bare URLs (nothing after the host) and deep URLs (a path or a query);
- FPR on legitimate URLs by origin: bare home pages, deep URLs from GDELT (news articles), deep URLs
  from Mendeley (mixed pages);
- FPR on legitimate URLs that have a query string, and on those that have a subdomain;
- recall on phishing URLs by source, on hosting platforms and elsewhere, and with the largest
  phishing domain of the split left out.

**Shortcut-ablated evaluations** (decided in the Phase 1 review):

1. Raw text against canonical text: the n-gram model trained on the URL as published (scheme and
   `www.` kept) and on the normalised URL, on PhiUSIIL alone and on all sources.
2. Host only: the n-gram model trained and scored on the host part alone.
3. No supplement: the n-gram model trained on PhiUSIIL alone, scored on the legitimate deep URLs of
   the validation split.

**Baselines** (all scikit-learn pipelines fitted on train, scored on validation):

| | Model | Input |
|---|---|---|
| B0 | Dummy classifier, majority class | none |
| B1 | Rule score: number of "trick" features that fire, no learning | 15 hand-crafted flags |
| B2 | Logistic regression | 45 hand-crafted features (log-scaled, standardised) + top-level domain |
| B3 | Logistic regression | character 3-5-gram TF-IDF of the normalised URL |
| B4 | Histogram gradient boosting | 45 hand-crafted features + top-level domain |

**Leakage rule.** A ROC-AUC above 0.995 is treated as a leak until the domain split, duplicates and
features have been re-checked and the result of that check is written down here.

**Reproducibility.** Seed 42 everywhere; `phishguard evaluate` regenerates every table and figure.

## 2. What the scores can and cannot mean

- Validation and test contain phishing on hosting platforms that never occur in training
  (`docs/DATA_CARD.md`, section 8). The scores measure generalisation to unseen domains, which is the
  honest question for a detector, and they are lower than a random row split would give.
- The class mix (38% phishing) is an artefact of how the sources were assembled. Precision depends on
  it; recall and FPR do not.
- Legitimate deep URLs are mostly news articles. A low FPR on them says little about shops, web apps
  or login pages. The hand-made challenge set of Phase 4 probes those.

## 3. Baselines on validation (Phase 3)

Command: `.venv\Scripts\python.exe -I -m phishguard.cli evaluate --what baselines` (exit 0). Generated
tables: `reports/baselines.md`, `reports/baselines.json`. Trained on 190,709 URLs, scored on the 40,157
validation URLs (14,831 phishing, 25,326 legitimate). Two runs gave identical numbers.

| | Model | PR-AUC | ROC-AUC | Threshold | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0 | Dummy (majority class) | 0.3693 | 0.5000 | none qualifies | 0.00% | 0.00% | 0.00% | 0.00% | 0 | 0 | 14,831 | 25,326 |
| B1 | Rule score (15 trick flags) | 0.4698 | 0.5864 | 0.1333 | 97.58% | 2.45% | 4.78% | 0.04% | 363 | 9 | 14,468 | 25,317 |
| B2 | Logistic regression, hand-crafted | 0.9142 | 0.9262 | 0.8644 | 97.36% | 62.83% | 76.38% | 1.00% | 9,319 | 253 | 5,512 | 25,073 |
| B3 | Logistic regression, char n-grams | 0.9269 | 0.9406 | 0.5989 | 97.40% | 63.99% | 77.24% | 1.00% | 9,491 | 253 | 5,340 | 25,073 |
| B4 | Gradient boosting, hand-crafted | 0.9267 | 0.9367 | 0.8166 | 97.68% | 71.94% | 82.86% | 1.00% | 10,670 | 253 | 4,161 | 25,073 |

B2, B3 and B4 clearly beat the floor (B0) and the rules (B1). B1's threshold of 0.1333 means "two
of the fifteen flags": a single flag already fires on more than 1% of legitimate URLs.

![ROC curves of the baselines](../reports/figures/baselines_roc.png)

![Precision-recall curves of the baselines](../reports/figures/baselines_pr.png)

### 3.1 Slices (each model at its own threshold)

| Slice | Rows | B1 | B2 | B3 | B4 |
|---|---:|---:|---:|---:|---:|
| Recall, bare URLs | 11,233 | 0.46% | 59.32% | 56.02% | 66.87% |
| Recall, deep URLs | 3,598 | 8.64% | 73.82% | 88.88% | 87.80% |
| Recall, phishing from PhiUSIIL | 14,171 | 2.17% | 62.94% | 63.17% | 71.70% |
| Recall, phishing from Mendeley | 660 | 8.33% | 60.61% | 81.67% | 77.27% |
| Recall, phishing on hosting platforms | 1,975 | 1.97% | 98.08% | 38.28% | 98.99% |
| Recall, phishing elsewhere | 12,856 | 2.52% | 57.42% | 67.94% | 67.79% |
| Recall, largest phishing domain (`weeblysite.com`) left out | 11,942 | 2.83% | 54.80% | 55.28% | 65.16% |
| FPR, legitimate bare URLs | 20,449 | 0.00% | 0.24% | 0.99% | 0.62% |
| FPR, legitimate bare URLs from Mendeley | 304 | 0.00% | 1.97% | 2.30% | 12.50% |
| FPR, legitimate deep URLs | 4,877 | 0.18% | 4.16% | 1.03% | 2.60% |
| FPR, legitimate deep URLs from GDELT (news) | 4,273 | 0.09% | 1.54% | 0.14% | 0.47% |
| FPR, legitimate deep URLs from Mendeley (mixed pages) | 604 | 0.83% | 22.68% | 7.28% | 17.72% |
| FPR, legitimate URLs with a query string | 267 | 1.87% | 10.86% | 3.00% | 4.49% |
| FPR, legitimate URLs with a subdomain | 932 | 0.64% | 20.28% | 2.68% | 18.24% |

What the slices say:

- The overall 1% FPR is carried by the 20,145 easy PhiUSIIL home pages. On the 604 mixed legitimate
  pages from Mendeley the same thresholds give 7% to 23% false positives, and on legitimate URLs with
  a subdomain 3% to 20%. The models are much less safe on unusual legitimate links than the headline
  number suggests.
- The two feature families fail in opposite places. Hand-crafted structure (B2, B4) catches 98-99% of
  phishing on hosting platforms the model never saw in training, but flags one in five legitimate URLs
  that have a subdomain. Character n-grams (B3) have between a half and an eighth of those
  false-positive rates on the same legitimate slices, but catch only 38% of phishing on unseen
  platforms, because they have never read the platform's name.
- Boosting beats logistic regression on the same hand-crafted features by nine points of recall
  (71.94% against 62.83%), so the features interact or act non-linearly.

### 3.2 Shortcut-ablated evaluations (n-gram model with B3 settings)

| Trained and scored on | PR-AUC | ROC-AUC | Recall at FPR <= 1% |
|---|---:|---:|---:|
| PhiUSIIL only, raw text (scheme and `www.` kept) | 0.9996 | 0.9996 | 99.82% |
| PhiUSIIL only, normalised text | 0.9366 | 0.9364 | 67.21% |
| All sources, raw text (scheme and `www.` kept) | 0.9867 | 0.9946 | 88.17% |
| All sources, host part only | 0.8983 | 0.9125 | 58.01% |
| All sources, normalised text (= B3) | 0.9269 | 0.9406 | 63.99% |

Without the supplement (trained on PhiUSIIL only, threshold chosen on PhiUSIIL validation rows, then
applied to every validation URL):

| Slice | Rows | No supplement | With supplement (B3) |
|---|---:|---:|---:|
| FPR, legitimate deep URLs | 4,877 | 79.86% | 1.03% |
| FPR, legitimate deep URLs from GDELT (news) | 4,273 | 81.04% | 0.14% |
| FPR, legitimate deep URLs from Mendeley (mixed pages) | 604 | 71.52% | 7.28% |
| FPR, legitimate URLs with a query string | 267 | 61.80% | 3.00% |
| FPR, legitimate URLs with a subdomain | 932 | 27.36% | 2.68% |
| Recall, deep URLs | 3,598 | 96.69% | 88.88% |
| Recall, phishing from PhiUSIIL | 14,171 | 67.21% | 63.17% |

- The benchmark-style number for this dataset (0.9996, 99.82% recall) comes from the scheme and the
  `www.` prefix. On the same rows with those removed the recall is 67.21%. That gap of 33 points is
  what the shortcut was worth.
- A model trained on PhiUSIIL alone calls 80% of legitimate URLs with a path phishing. The supplement
  brings that to 1% for news articles and 7% for mixed pages, at a cost of 4 points of recall on
  PhiUSIIL phishing and 8 points on deep phishing URLs.
- The host alone gives 58% recall: most of the signal is in the host name, the path adds 6 points.

### 3.3 Leakage check

No baseline on the normalised text exceeds 0.995 ROC-AUC (the highest is 0.9406). The two runs that
do (0.9996 and 0.9946) are the deliberate raw-text ablations, and their cause is known and measured:
shortcuts S1 to S3 of `docs/DATA_CARD.md`, not a leak between splits. Checked for this conclusion:
no registered domain is shared between splits (`test_real_splits_share_no_registered_domain`);
duplicates are removed on the normalised URL, so the model never sees the same input in two splits;
no feature reads the scheme, `www.`, the root slash or the fragment
(`test_features_ignore_scheme_www_root_slash_and_fragment`); the strongest single feature reaches
0.750 ROC-AUC on its own (`reports/feature_summary.md`).

## 4. Choosing and training the final model (Phase 4)

### 4.1 Three ways to combine the two feature families

Command: `.venv\Scripts\python.exe -I scripts\compare_candidates.py` (exit 0). Generated:
`reports/candidates.md`. Fitted on train, scored on validation, each at its own threshold (FPR <= 1%).

| Candidate | PR-AUC | ROC-AUC | Recall | Fit (s) |
|---|---:|---:|---:|---:|
| A. Logistic regression on the union (numeric + top-level domain + n-grams), C = 0.3 | 0.9381 | 0.9474 | 72.03% | 25 |
| A, C = 1 | 0.9432 | 0.9514 | 75.37% | 28 |
| A, C = 3 | 0.9445 | 0.9522 | 76.35% | 36 |
| A, C = 10 | 0.9422 | 0.9496 | 75.75% | 43 |
| B. Same union with the numeric features cut into 10 quantile bins, C = 1 | 0.9426 | 0.9512 | 75.00% | 88 |
| B, C = 3 | 0.9440 | 0.9521 | 75.98% | 106 |
| C. Gradient boosting on hand-crafted features + out-of-fold n-gram score | 0.9477 | 0.9554 | 77.50% | 111 |

| Slice | Rows | A, C = 3 | C |
|---|---:|---:|---:|
| Recall, phishing on hosting platforms | 1,975 | 99.65% | 99.29% |
| Recall, phishing elsewhere | 12,856 | 72.77% | 74.15% |
| FPR, legitimate bare URLs from Mendeley | 304 | 3.62% | 12.17% |
| FPR, legitimate deep URLs from Mendeley (mixed pages) | 604 | 12.75% | 10.76% |
| FPR, legitimate URLs with a query string | 267 | 5.62% | 3.00% |
| FPR, legitimate URLs with a subdomain | 932 | 12.12% | 11.80% |

Decision: **A, the linear union.** The stacked model C is 1.15 points of recall and 0.003 PR-AUC ahead
and mixed on the legitimate slices (better on queries, three times worse on Mendeley home pages).
That is not a clear gain, and it costs a two-stage model whose reasons could only be approximated.
In A every prediction is an exact sum of one term per input. Binning (B) gains nothing over A.
Larger `C` lowers the false positives on unusual legitimate links at a small cost in recall; the
choice of `C` is left to cross-validation (4.3).

### 4.2 Two side experiments

Command: `.venv\Scripts\python.exe -I scripts\phase4_experiments.py` (exit 0). Generated:
`reports/experiments.md`. Logistic regression with C = 3, validation split.

| Variant | Optimiser iterations | Fit (s) | PR-AUC | Recall at 1% FPR |
|---|---:|---:|---:|---:|
| Numeric block unscaled (weight 1) | 512 | 53.9 | 0.9443 | 76.33% |
| Numeric block weighted by 1/sqrt(45) = 0.149 (final model) | 186 | 19.1 | 0.9445 | 76.35% |
| Final model with n-gram range 2-5 instead of 3-5 | 186 | 21.4 | 0.9455 | 76.63% |
| Final model plus character 1-2-grams of the host | 186 | 21.9 | 0.9449 | 76.30% |

- The block weight changes nothing in the scores and cuts the fit time to a third (D-024). The
  liblinear solver was also tried and stopped after more than five minutes without finishing one fit.
- Bigrams, the cheap answer to "random-looking names" in the error analysis, move recall by +0.28 and
  -0.05 points. Not adopted (section 5.2).

### 4.3 Tuning, calibration and thresholds

Command: `.venv\Scripts\python.exe -I -m phishguard.cli train` (exit 0, 189 s in total against a
limit of 600 s). Generated: `reports/training.md`, `models/phishguard_model.joblib`,
`models/metadata.json`.

Cross-validation on the training split, 3 folds grouped by registered domain, scored by PR-AUC:

| C | Mean PR-AUC | Per fold | Mean recall at 1% FPR |
|---:|---:|---|---:|
| 1 | 0.9443 | 0.9441, 0.9468, 0.9418 | 74.46% |
| **3** | **0.9447** | 0.9451, 0.9470, 0.9421 | 75.14% |
| 10 | 0.9418 | 0.9427, 0.9437, 0.9389 | 74.24% |

Calibration, compared by 5-fold cross-validation (grouped by domain) inside the validation split:

| Method | Log loss | Brier score |
|---|---:|---:|
| **sigmoid** | 0.2340 | 0.0696 |
| isotonic | 0.2349 | 0.0694 |

The logistic regression is already close to calibrated; sigmoid has the lower log loss and is
strictly increasing, so it was chosen.

![Reliability on validation](../reports/figures/reliability_validation.png)

Thresholds on the calibrated probability, chosen on validation: **0.6899** for the label `phishing`
and the High level (lowest value with FPR <= 1%), **0.3994** for the Medium level (FPR <= 5%). At the
Medium level 83.26% of validation phishing and 5.00% of legitimate URLs are Medium or High.

The saved model has 329,452 inputs (45 numeric features, 370 top-level-domain categories, 329,037
character n-grams) and is 3.9 MB on disk.

## 5. The chosen model on validation, and its errors (Phase 4, before the test split was touched)

Commands: `phishguard train` (exit 0, 189 s) and `phishguard evaluate --what validation` (exit 0).
Generated: `reports/training.md`, `reports/validation_analysis.md`.

| | PR-AUC | ROC-AUC | Threshold | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Final model, calibrated | 0.9445 | 0.9522 | 0.6899 | 97.81% | 76.35% | 85.76% | 1.00% | 11,323 | 253 | 3,508 | 25,073 |

Against the baselines of section 3 at the same false-positive rate: recall 76.35% (B4 71.94%, B3
63.99%, B2 62.83%), PR-AUC 0.9445 (best baseline 0.9269).

Slices at the threshold:

| Slice | Rows | Final model |
|---|---:|---:|
| Recall, bare URLs | 11,233 | 70.37% |
| Recall, deep URLs | 3,598 | 95.00% |
| Recall, phishing on hosting platforms | 1,975 | 99.65% |
| Recall, phishing elsewhere | 12,856 | 72.77% |
| Recall, largest phishing domain (`weeblysite.com`) left out | 11,942 | 70.62% |
| FPR, legitimate bare URLs from PhiUSIIL | 20,145 | 0.69% |
| FPR, legitimate bare URLs from Mendeley | 304 | 3.62% |
| FPR, legitimate deep URLs from GDELT (news) | 4,273 | 0.59% |
| FPR, legitimate deep URLs from Mendeley (mixed pages) | 604 | 12.75% |
| FPR, legitimate URLs with a query string | 267 | 5.62% |
| FPR, legitimate URLs with a subdomain | 932 | 12.12% |

The union keeps the strength of both families (99.65% recall on unseen hosting platforms, like the
structural baselines; B3 had 38%), but on unusual legitimate links it sits between them, not at the
better end: 12.75% false positives on mixed legitimate pages (B3 7.28%, B2 22.68%).

### 5.1 Error analysis on validation

Every error is assigned to one pattern by simple rules on its features (first matching rule; code in
`evaluate._patterns`). The 25 most confidently wrong URLs of each kind are listed, defanged, in
`reports/validation_analysis.md`; the head of each list is quoted below, cut to 70 characters.

**False positives: 253 legitimate URLs called phishing**

| Pattern | Count | Share | One concrete idea |
|---|---:|---:|---|
| Legitimate bare domain whose name or ending the model distrusts (`www.maslo.top`, `www.smartdnsproxy.com`) | 103 | 40.71% | Learn the weight of each top-level domain against a larger legitimate sample per ending (registry or crawl lists), so that an ending alone cannot push a bare domain over the threshold. |
| Legitimate deep page on a subdomain (`everything.explained.today/...`, `es-file-explorer.en.uptodown.com/android`) | 58 | 22.92% | Add legitimate deep URLs from subdomain-heavy sites (documentation hosts, wikis, app catalogues) to the supplement; the model has seen almost none. |
| Legitimate home page on a subdomain (`www.qr.startech.su`, `www.shop.huyendinh.com`) | 29 | 11.46% | Sample legitimate *hosts* from a host-level popularity list, not registered domains, so that a subdomain stops being rare in the legitimate class. |
| Legitimate deep page (`steamcommunity.com/app/238960`) | 23 | 9.09% | More non-news deep pages (shops, forums, applications) among the legitimate URLs. |
| Legitimate page with sign-in or account words (`login.microsoftonline.com/.../oauth2/authorize?...`, `back.dog/auth/login`) | 19 | 7.51% | Collect real sign-in URLs of many services as legitimate training examples; until then the reasons shown to the user name the word, so the alarm can be judged. |
| Legitimate site on a hosting platform (`exifviewer.herokuapp.com`, `phpsecurity.readthedocs.io/...`) | 11 | 4.35% | Replace the single platform flag by one learned rate per platform, estimated from public lists of legitimate projects on each. |
| Legitimate URL with a query string (`www.parfumuri-timisoara.ro/?SID=...`) | 10 | 3.95% | A source of legitimate URLs with long queries; the GDELT pool had only 1,968. |

Head of the list (probability, source, URL): 0.998 mendeley `login[.]microsoftonline[.]com/dc046083-.../oauth2/authorize?client_id=...`;
0.998 mendeley `www[.]idevaffiliate[.]com/32700/login[.]php`; 0.996 mendeley `back[.]dog/auth/login`;
0.993 mendeley `es-file-explorer[.]en[.]uptodown[.]com/android`; 0.992 mendeley
`everything[.]explained[.]today/bit_error/`; 0.991 phiusiil `www[.]qr[.]startech[.]su`; 0.989 phiusiil
`www[.]maslo[.]top`; 0.985 mendeley `exifviewer[.]herokuapp[.]com`.

**False negatives: 3,508 phishing URLs called legitimate**

| Pattern | Count | Share | One concrete idea |
|---|---:|---:|---|
| Bare ordinary-looking domain, nothing after the host, no subdomain (`www.vistavineyard.co.uk`, `www.torchmusic.fm`) | 3,113 | 88.74% | None inside the URL: once the scheme is ignored these are indistinguishable from legitimate home pages. They need information from outside the text (domain age, page content, a reputation feed), which this project excludes by design. They are 21% of all validation phishing and set the ceiling for recall. |
| Bare host with a subdomain (`www.library.arihantmbainstitute.ac.in`, `www.yellowblog.flnet.org`) | 208 | 5.93% | A list of dynamic-DNS and free-subdomain providers that are not in the public suffix list would catch part of them. |
| Deep URL on an ordinary-looking domain (`coolraccoon.com/wp-content/uploads/2018/12/...`) | 180 | 5.13% | Features for paths inside a compromised site (upload and include folders of content-management systems followed by an unrelated page). |
| Phishing on a hosting platform | 7 | 0.20% | No action; 99.65% of this group is caught. |

Head of the list: 0.004 `www[.]les[.]nyc`; 0.004 `www[.]culturasmetropolitanas[.]org`; 0.005
`www[.]vistavineyard[.]co[.]uk`; 0.007 `www[.]torchmusic[.]fm`; 0.009 `www[.]thinknik[.]ca`; 0.009
`www[.]eduscore[.]org` (all phiusiil). 1,026 of the 3,508 are at least Medium risk.

### 5.2 Was a cheap feature worth a loop back to Phase 2?

The prompt allows one loop if a cheap feature would clearly fix a large error group. Result: no.

- The largest group by far (88.74% of the misses) has no signal in the text.
- Some missed domains look random (`sirtggp.com`, `ndcqchc.com`). Character bigrams are the cheap
  way to catch that; two variants were measured (section 4.2): +0.28 and -0.05 points of recall.
  Not a clear gain.
- The most visible false positives are real sign-in pages. No feature can be *learned* for them
  because legitimate sign-in URLs are almost absent from the training data. A hand-written
  allow-list of official hosts would be a rule outside the model, and by registered domain it would
  wave through the phishing that is hosted on Google, Microsoft and Amazon platforms (894 phishing
  rows on `google.com` alone). It was not added; the failure is listed in `docs/MODEL_CARD.md`.
- Brand home pages were checked separately because the n-grams learn brand names from phishing
  URLs: `paypal.com`, `apple.com`, `microsoft.com`, `amazon.com`, `google.com` and 19 other brand
  or news home pages all came out legitimate (two at Medium, the rest Low). No fix needed there.

## 6. Challenge set (hand-made)

`tests/fixtures/challenge_urls.csv`: 76 URLs written by hand, none taken from a phishing feed. The 32
phishing entries are invented (documentation IP ranges, made-up host names, look-alike spellings);
the 44 legitimate entries are on well-known sites. Scored with the saved model after it was chosen;
nothing was changed afterwards.

**60 of 76 correct (78.95%). Phishing 32 of 32. Legitimate 28 of 44.**

| Category | Rows | Correct | | Category | Rows | Correct |
|---|---:|---:|---|---|---:|---:|
| phishing: IP host | 6 | 6 | | legitimate: home page | 3 | 3 |
| phishing: `@` trick | 2 | 2 | | legitimate: deep page | 8 | 8 |
| phishing: brand in subdomain | 7 | 7 | | legitimate: university | 5 | 5 |
| phishing: brand in domain | 2 | 2 | | legitimate: government | 3 | 3 |
| phishing: look-alike spelling | 5 | 5 | | legitimate: long query | 12 | 6 |
| phishing: punycode | 3 | 3 | | legitimate: real sign-in or account page | 9 | 2 |
| phishing: homograph (Cyrillic letter) | 2 | 2 | | legitimate: link shortener | 4 | 1 |
| phishing: free hosting | 3 | 3 | | | | |
| phishing: suspicious words | 2 | 2 | | | | |

The 16 misses, all legitimate URLs called phishing (probability in brackets):

- Long queries and identifiers (6): `accounts[.]google[.]com/signin/v2/identifier?...` (1.000),
  `outlook[.]office[.]com/mail/inbox/id/...` (0.993), `docs[.]google[.]com/document/d/.../edit?usp=sharing`
  (0.991), `login[.]microsoftonline[.]com/common/oauth2/v2[.]0/authorize?...` (0.981),
  `www[.]youtube[.]com/watch?v=...&list=...` (0.728), `www[.]ebay[.]com/itm/...?hash=...` (0.723).
- Real sign-in and account pages (7): `appleid[.]apple[.]com/account/manage` (0.997),
  `www[.]netflix[.]com/login` (0.987), `myaccount[.]google[.]com/security-checkup` (0.969),
  `store[.]steampowered[.]com/app/730/...` (0.968), `www[.]bankofamerica[.]com/online-banking/sign-in/`
  (0.947), `www[.]paypal[.]com/signin` (0.890), `github[.]com/login` (0.851).
- Link shorteners (3): `tinyurl[.]com/app` (0.999), `bit[.]ly/` (0.995), `aka[.]ms/MFASetup` (0.924).

Reading: the model recognises every phishing construction it was designed for, including the
look-alike and punycode cases the data could not teach. On legitimate links it is reliable for home
pages, articles, documentation, universities and government pages, and unreliable for sign-in pages,
long identifiers and shorteners. The last two youtube and ebay misses are just above the threshold
(0.69).

## 7. Final evaluation on the test split (run once)

Command: `phishguard evaluate --what model` (exit 0), run once after section 5 and 6 were complete
and the model, calibration and thresholds were frozen. Generated: `reports/final_evaluation.md`.
41,064 URLs (15,816 phishing, 25,248 legitimate) from 27,982 registered domains, none of which occurs
in training or validation.

| | PR-AUC | ROC-AUC | Threshold | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Final model on test | **0.9505** | 0.9556 | 0.6899 (from validation) | 97.77% | **77.09%** | 86.21% | **1.10%** | 12,193 | 278 | 3,623 | 24,970 |
| Same model on validation | 0.9445 | 0.9522 | 0.6899 | 97.81% | 76.35% | 85.76% | 1.00% | 11,323 | 253 | 3,508 | 25,073 |

The threshold transferred: the false-positive rate moved from 1.00% to 1.10%, inside the 2%
allowance of the exit criterion.

![ROC on test](../reports/figures/test_roc.png)

![Precision and recall on test](../reports/figures/test_pr.png)

![Confusion matrix on test](../reports/figures/test_confusion_matrix.png)

![Reliability on test](../reports/figures/test_reliability.png)

Risk levels on test: legitimate URLs 94.97% Low, 3.93% Medium, 1.10% High; phishing URLs 15.76% Low,
7.14% Medium, 77.09% High.

| Slice (test) | Rows | Result |
|---|---:|---:|
| Recall, bare URLs | 10,585 | 67.61% |
| Recall, deep URLs | 5,231 | 96.29% |
| Recall, phishing from PhiUSIIL | 15,059 | 76.59% |
| Recall, phishing from Mendeley | 757 | 87.19% |
| Recall, phishing on hosting platforms | 4,927 | 99.92% |
| Recall, phishing elsewhere | 10,889 | 66.76% |
| Recall, largest phishing domain (`repl.co`) left out | 12,233 | 70.38% |
| FPR, legitimate bare URLs from PhiUSIIL | 20,143 | 0.87% |
| FPR, legitimate bare URLs from Mendeley | 252 | 3.97% |
| FPR, legitimate deep URLs from GDELT (news) | 4,388 | 0.66% |
| FPR, legitimate deep URLs from Mendeley (mixed pages) | 465 | 13.55% |
| FPR, legitimate URLs with a query string | 315 | 5.08% |
| FPR, legitimate URLs with a subdomain | 852 | 11.15% |

Test errors by pattern (listed for the record; the 25 worst of each kind are in
`reports/final_evaluation.md`; nothing was changed after seeing them):

| False positives (278) | Count | Share | | False negatives (3,623) | Count | Share |
|---|---:|---:|---|---|---:|---:|
| Bare domain the model distrusts | 125 | 44.96% | | Bare ordinary-looking domain | 3,127 | 86.31% |
| Deep page | 40 | 14.39% | | Bare host with a subdomain | 298 | 8.23% |
| Deep page on a subdomain | 33 | 11.87% | | Deep URL on an ordinary-looking domain | 194 | 5.35% |
| Site on a hosting platform | 31 | 11.15% | | On a hosting platform | 4 | 0.11% |
| Home page on a subdomain | 23 | 8.27% | | | | |
| Sign-in or account words | 14 | 5.04% | | | | |
| Query string | 12 | 4.32% | | | | |

The test split confirms the validation picture: the same patterns in nearly the same proportions.
Almost a third of the test phishing (4,927 URLs) sits on hosting platforms that never occur in
training, `repl.co` first, and 99.92% of it is caught: the public-suffix feature does generalise.

![What drives the score on test](../reports/figures/test_feature_importance.png)

Largest weights. Top-level domains raising the score: `cf` +6.40, `ml` +5.83, `ga` +5.44, `gq` +5.23,
`top` +4.73, `page` +4.21, `xyz` +3.72; lowering it: `edu` -5.32, `gov` -5.01, `mil` -4.73, `ac.uk`
-3.97, `gov.uk` -3.54. Character n-grams raising it: `dns`, `mail`, `prox`, `/wp`, `.php` at the end
of the URL, `host`, `nft`; lowering it: `/20`, `/2023`, `/news`, `.pdf` at the end, `en.` at the
start. The year fragments are an artefact of the news supplement (section 9 of `docs/DATA_CARD.md`).

## 8. Explanations (Phase 5)

How a reason is produced (`src/phishguard/explain.py`). The model is a logistic regression, so its
decision value (the log-odds of phishing before calibration) is an exact sum: a constant plus one
term per input, coefficient x value. Calibration is a strictly increasing function of that sum, so
it changes neither the sign nor the order of the terms.

- **Numeric features**: the term of a standardised feature is positive or negative depending on
  whether the URL is above or below the training average. Features describing the same thing (for
  example path length, slashes, path depth and path entropy) are summed into one topic and worded
  by the feature that contributes most in the topic's direction.
- **Top-level domain**: the weight of its category.
- **Character n-grams**: the term of every n-gram present is spread evenly over the characters it
  covers; the contiguous stretch with the largest positive sum is quoted as text that "resembles
  phishing addresses", the one with the largest negative sum as text that "resembles legitimate
  addresses". Quoted text is widened to whole words.
- The reasons are ranked by absolute weight and the top five are returned (at least three), each
  with `increases` or `decreases`. A red flag that fires and raises the risk (IP host, `@`, brand
  impostor, punycode, shortener, embedded address, e-mail address) is always kept in the list.
- `shap` was not needed: for a linear model these terms are the exact attribution (decision D-034).

Tests (`tests/test_explain.py`, 32 tests): the terms add up to the model's decision value within
1e-5; the character scores add up to the n-gram term and every n-gram is located in the text; an
IP-host URL lists the IP reason; a brand look-alike lists the brand reason; an `@` URL lists the `@`
reason; quoted text occurs in the URL; reasons are never empty for valid input; every reason has a
direction that matches the sign of its weight.

### Five examples (real model, weights are contributions to the log-odds)

Command: `predict_many` on the five URLs below (output pasted unchanged, URLs defanged).

**1. `hxxp://192[.]168[.]1[.]10/paypal/login[.]php` -> phishing, probability 1.000, High**

| Direction | Weight | Reason |
|---|---:|---|
| increases | +3.32 | The text 'paypal/login.php' resembles phishing addresses in the training data |
| increases | +2.94 | The host name contains 9 digit(s) |
| increases | +2.72 | The part after the host uses a wide mix of characters |
| increases | +2.26 | Uses a raw IP address instead of a domain name |
| increases | +1.50 | A well-known brand name appears in the path of an unrelated domain |

**2. `hxxps://www[.]wikipedia[.]org/` -> legitimate, probability 0.001, Low**

| Direction | Weight | Reason |
|---|---:|---|
| decreases | -3.81 | The text 'wikipedia.org' resembles legitimate addresses in the training data |
| decreases | -1.97 | The address ends in '.org', an ending that leans towards legitimate sites in the training data |
| decreases | -0.99 | Nothing follows the host name (no path) |
| decreases | -0.71 | Has no subdomain |
| increases | +0.50 | The URL is short (13 characters) |

**3. `hxxps://paypal[.]com[.]secure-login[.]xyz/` -> phishing, probability 1.000, High**

| Direction | Weight | Reason |
|---|---:|---|
| increases | +3.73 | Has 2 subdomain level(s) in front of the registered domain |
| increases | +3.72 | The address ends in '.xyz', an ending that leans towards phishing in the training data |
| increases | +2.84 | A well-known brand name appears in the subdomain, but the site belongs to a different domain |
| increases | +2.46 | The host name contains 2 word(s) typical of phishing, such as login, verify or secure |
| increases | +1.90 | The text 'com.secure-login.xyz' resembles phishing addresses in the training data |

**4. `hxxps://www[.]bbc[.]co[.]uk/news/technology-12345678` -> legitimate, probability 0.012, Low**

| Direction | Weight | Reason |
|---|---:|---|
| increases | +2.98 | The part after the host uses a wide mix of characters |
| decreases | -2.51 | The text 'bbc.co.uk/news/technology-12345678' resembles legitimate addresses in the training data |
| decreases | -1.47 | Contains a run of 8 digit(s) |
| decreases | -1.39 | The address ends in '.co.uk', an ending that leans towards legitimate sites in the training data |
| decreases | -0.93 | Contains 1 hyphen(s) |

**5. `hxxps://github[.]com/login` -> phishing, probability 0.851, High (a false alarm)**

| Direction | Weight | Reason |
|---|---:|---|
| increases | +2.01 | The path contains 1 word(s) typical of phishing, such as login, verify or update |
| increases | +1.86 | The part after the host uses a wide mix of characters |
| decreases | -1.58 | The text 'github.com' resembles legitimate addresses in the training data |
| increases | +0.94 | The text 'com/login' resembles phishing addresses in the training data |
| decreases | -0.87 | The address ends in '.com', an ending that leans towards legitimate sites in the training data |

### What was checked by hand, and what was not

Checked: (1) every stated fact is true of the URL: 192.168.1.10 has 9 digits and is an IP address;
`paypal.com.secure-login.xyz` has two subdomain levels, the words "secure" and "login" in the host
and a brand in the subdomain of a domain that is not PayPal's; the BBC path has one hyphen and a run
of 8 digits; (2) every quoted text occurs in the URL; (3) the direction of each reason agrees with
the sign of its weight; (4) in the four correct cases the listed reasons point the same way as the
verdict, and in the false alarm the first reason names its cause, the word "login" in the path;
(5) the wording was changed after the first run because it said things the feature does not measure
("the path looks random" for `/login`; '.com' "is rare among phishing addresses").

Two reasons are faithful to the model but not intuitive: a short URL *raises* the score slightly and
a run of 8 digits *lowers* it. Both come from the news articles in the legitimate class (long
addresses with numeric article identifiers), not from anything true about links in general.

Whether a non-technical reader finds these sentences clear and convincing: **NOT VERIFIED** (human
judgement; no user was asked).

## 9. Robustness, security and speed (Phase 7)

### 9.1 How hostile or odd input is treated

Each line is a decision with a test in `tests/test_security.py` (94 tests, all passing).

| Input | Treatment | Why |
|---|---|---|
| 100,000 characters, or anything over 8,192 | Rejected with "too long"; three such inputs are handled in under a second; the echoed URL is cut | Longest training URL is 6,097 characters; nothing is gained by analysing megabytes |
| Null bytes and other control characters | Rejected with a clear error | Never valid in a URL |
| RTL override, zero-width space, isolates, byte-order mark | Rejected, and the message says this is a known spoofing trick | Invisible characters never belong in a URL; an explicit warning is more honest than a score from a model that has never seen them |
| Look-alike brand spellings: Cyrillic letters, full-width letters, punycode, digits for letters | Analysed; the brand features fire through a look-alike "skeleton" of the host | The data has 4 non-ASCII URLs, so this cannot be learned; it feeds the ordinary brand features instead |
| Percent-encoded host (`%70%61%79...`) | Decoded before analysis, like a browser does | Otherwise encoding would hide the host from every feature |
| Full stops of other scripts (U+3002, U+FF0E, U+FF61) in the host | Read as dots, like a browser does | Same reason |
| Upper-case scheme or host | Same result as lower case | Scheme is dropped, host is lower-cased |
| Defanged URL (`hxxp://`, `[.]`, `(.)`, `[://]`) | Re-fanged and analysed; the input is echoed as typed | People paste URLs from security reports; nothing is visited, so re-fanging is safe |
| Backslashes after the scheme | Read as slashes when finding the host | Browsers do the same; attackers rely on it |
| `javascript:`, `data:`, `file:`, `ftp:` and other non-web schemes | Refused, never scored | The model was trained on http(s) addresses only |
| Very long labels, hundreds of dots or parameters, invalid punycode, absurd ports, 2,000 slashes | Analysed or refused, never an exception | 14 such inputs are tested |

### 9.2 No network access

- `test_predict_never_touches_the_network`, `test_the_cli_and_the_web_api_never_touch_the_network`:
  with `socket.socket.connect`, `connect_ex`, `sendto`, `socket.create_connection`, `getaddrinfo`,
  `gethostbyname` and friends replaced by a function that raises, the model is loaded and eight
  URLs (valid and invalid) are analysed through `predict`, the CLI and the web API.
- `test_a_fresh_process_can_import_and_predict_with_sockets_disabled`: a new Python process blocks
  the same calls before importing anything from the package, then imports it, loads the model and
  predicts. So nothing connects at import time or on first use either (the public-suffix list is the
  snapshot bundled with tldextract; live fetch and cache directory are switched off, also tested).
- `test_the_downloader_refuses_any_url_that_is_not_a_configured_dataset_file`: the one function that
  can download refuses everything except the eight pinned dataset files, over https.
- `test_network_code_exists_only_in_the_dataset_downloader` reads every source file: no `socket`,
  `requests`, `http.client` or `urlopen` outside `data.py`.

### 9.3 Model integrity

A model file with one flipped byte, a re-saved copy of the same model (different bytes), metadata
without a hash and broken metadata are all refused before unpickling: `ModelIntegrityError`, CLI exit
code 2, web status 503. The only `joblib.load` call in the code base sits after the hash comparison
(checked by a test). Limit: someone who can rewrite both `metadata.json` and the model file can still
substitute a model; the check is against corruption and accidental swaps, not against an attacker
with write access to the folder.

### 9.4 Source hygiene

Tests read all 15 source files: no bare `except`, no `eval`/`exec`, no `os.system` or `shell=True`,
no absolute paths, no hard-coded secrets, no `0.0.0.0`, no `debug=True`. A search for
`except Exception`, `TODO` and `FIXME` in `src/` finds nothing.

### 9.5 Dependencies

`pip-audit 2.10.1`, run from a separate virtual environment on the 38 pinned packages of
`requirements.txt`: **"No known vulnerabilities found"**, exit code 0 (`reports/pip_audit.txt`).

### 9.6 Speed

Command: `.venv\Scripts\python.exe -I scripts\benchmark.py` (exit 0), `reports/performance.md`.
20,000 URLs sampled from the validation split; every result includes its reasons. Machine: desktop
Intel Core i7-14700K, CPU only.

| Measurement | Result | Target |
|---|---:|---:|
| Model load (hash check + unpickle) | 0.50 s | - |
| First `predict` call after loading | 334.5 ms | - |
| Single URL, median of 500 calls | 11.59 ms | < 50 ms |
| Single URL, 95th percentile | 12.93 ms | < 50 ms |
| Single URL, slowest of 500 | 54.06 ms | - |
| Batch (`predict_many`, chunks of 2,000) | 2,775 URLs per second | > 1,000 |

Time per URL in batch: validation 5.5 microseconds, feature extraction 48.6, model 48.7, reasons 236.3.

Both targets were already met in the first measurement (13.28 ms median, 1,756 URLs per second), but
writing the reasons took 450 microseconds per URL, 80% of the batch time. The profile showed two
causes: locating every n-gram with `str.find` plus one numpy slice update per occurrence, and
wording a sentence for every feature topic although only five are shown. Both were fixed once (one
scan of the text with a difference array; sentences built only for the reasons that are kept):
reasons now take 236 microseconds and throughput rose by 58%. On a laptop CPU the numbers will be
lower; that is **NOT VERIFIED** (no laptop was available).

## 10. v1.1: evaluation plan (frozen on 2026-12-02, before any model change)

v1.1 has to stop false alarms on real sign-in pages without weakening the detection of look-alikes
and of phishing on free hosting platforms. The test split of section 7 has been used once, so this
plan says how v1.1 is judged without fooling ourselves. It was written, and every set below was
built and frozen, before the model code was touched (`docs/PROGRESS.md`, v1.1 Phase A).

**Roles of the data**

| Set | Rows | Role in v1.1 |
|---|---:|---|
| train (plus the additions of Phase B) | 190,709 + additions | fitting |
| validation | 40,157 | all tuning, calibration and the thresholds |
| v1.0 test split | 41,064 | reported once more for comparison only, labelled "second use, slightly optimistic"; nothing is tuned on it |
| fresh hold-out, `data/processed/holdout.csv` | 12,000 | scored once, at the end of Phase D, after everything is frozen |
| `tests/fixtures/legit_signin.csv` | at least 150 | real sign-in, account, password and verification URLs of well-known services |
| `tests/fixtures/lookalike_tricks.csv` | 118 | invented phishing-style URLs: brand in subdomain, typosquats, homographs, punycode, `@`, IP hosts, random subdomains, brand and sign-in words on unrelated domains |
| `tests/fixtures/hosted_phishing.csv` | 78 | invented phishing-style URLs on 30 kinds of user-content platforms, share links and shorteners |
| `tests/fixtures/challenge_urls.csv` | 76 | the hand-made set of section 6, unchanged |

The three targeted sets and the challenge set are never used for fitting or for choosing a number.
They are scored after each phase to see where the work stands; the registered domains of the
legitimate sign-in set are kept out of every training addition, so that set measures whether the
fix carries over to services the model was never shown.

**How the targets are read.** "Flagged High" is the risk level High, which is the label `phishing`.
"Flagged as phishing at all" is Medium or High. "Caught" is the label `phishing`.

| Target | Limit |
|---|---|
| Legitimate sign-in set, flagged High | at most 5% |
| Legitimate sign-in set, flagged at all (Medium or High) | at most 10% |
| Look-alike set, caught | at least 95% and not below v1.0 |
| Hosted-phishing set, caught | not below v1.0 |
| Validation false-positive rate at the operating threshold | at most 1% |
| Validation recall | at most 2 points below v1.0 (76.35%) |
| Fresh hold-out PR-AUC | reported; within 0.02 of validation |
| Existing tests | all pass; a changed expectation is listed with its reason |

**The fresh hold-out.** Sources that play no part in training: phishing links of the
Phishing.Database snapshot of 2 October 2026 (corrected in v1.2: that is the day of the pinned
commit; the file of links itself was last changed on 22 December 2025, so its links are older than
"October 2026" suggests); pages that Common Crawl fetched successfully in
November 2026, taken from index blocks chosen at random; news articles from two GDELT days of 2026.
Rules: no registered domain that occurs in train or validation; a registered domain never carries
both labels; at most 3 phishing URLs per site (each customer subdomain of a hosting platform is a
site); legitimate home pages only from sites that show at least 5 crawled pages; duplicates judged
on the normalised URL. The class ratio, the share of bare URLs in each class and the share of news
among legitimate deep URLs are copied from validation, so that a difference in score reflects new
data and not a different mix. The crawl sample was preferred to a popularity list because v1.1 adds
a reputation signal: legitimate URLs drawn from a ranking would flatter it. Two known limits: the
labels of crawled pages are presumed, not verified, and the sample holds far more unranked long-tail
sites than validation does. Results are therefore also reported for ranked and unranked domains.

**Shortcut check for the reputation signal.** Popularity may only lower the risk of a URL whose
registered domain is widely used *and* is not a platform where anyone can publish. Whether the
signal turned "unranked" into "phishing" is checked on validation: the false-positive rate of
legitimate URLs on unranked domains must not rise above its v1.0 value.

### 10.1 Baseline: v1.0 on every set (measured 2026-12-02, before any model change)

Command: `.venv\Scripts\python.exe -I scripts\freeze_baseline.py` (exit 0). Full output:
`reports/v10_baseline_scorecard.json`; headline numbers frozen in `tests/fixtures/v10_baseline.json`.
Model: v1.0, SHA-256 `57891bcf...abef8`, thresholds 0.6899 (High) and 0.3994 (Medium).

| Set | Rows | v1.0 result |
|---|---:|---|
| Legitimate sign-in set | 440 | **374 at High (85.00%)**, 28 at Medium, 38 at Low; Medium or High 91.36% |
| Look-alike set | 118 | 117 caught (99.15%); `chasse[.]com/logon` is Medium (0.680) |
| Hosted-phishing set | 78 | 78 caught (100%) |
| Challenge set | 76 | 60 correct (32 of 32 phishing, 28 of 44 legitimate) |
| Validation | 40,157 | PR-AUC 0.9445, ROC-AUC 0.9522, recall 76.35%, precision 97.81%, FPR 1.00% |
| Test (first and only use so far) | 41,064 | PR-AUC 0.9505, ROC-AUC 0.9556, recall 77.09%, precision 97.77%, FPR 1.10% |
| Fresh hold-out | 12,000 | PR-AUC 0.9193, ROC-AUC 0.9379, recall 76.26%, precision 90.40%, **FPR 4.74%** |

The sign-in set by kind of URL (High / Medium / Low):

| | High | Medium | Low | | | High | Medium | Low |
|---|---:|---:|---:|---|---|---:|---:|---:|
| sign-in pages | 251 | 19 | 18 | | main host (`www.` or none) | 120 | 12 | 16 |
| password pages | 65 | 5 | 10 | | sign-in host (`login.`, `accounts.`, ...) | 52 | 4 | 6 |
| account pages | 51 | 3 | 10 | | other official subdomain | 202 | 12 | 16 |
| verification pages | 7 | 1 | 0 | | with a query string | 112 | 7 | 6 |
| on a top-1,000 domain | 159 | 8 | 13 | | government | 16 of 31 at High | | |
| on a top-10,000 domain | 181 | 19 | 23 | | university | 37 of 65 at High | | |
| on a top-100,000 domain | 34 | 1 | 2 | | every other category | 86% to 100% at High | | |

Popularity of the registered domain (Tranco list `JZYLY`, top 1M) at the v1.0 threshold:

| | Validation | Test | Hold-out |
|---|---:|---:|---:|
| Legitimate, ranked domain: flagged | 144 of 11,124 (1.29%) | 149 of 11,097 (1.34%) | 36 of 1,300 (2.77%) |
| Legitimate, unranked domain: flagged | 109 of 14,202 (0.77%) | 129 of 14,151 (0.91%) | 323 of 6,268 (5.15%) |
| Phishing, ranked domain: caught | 6,213 of 6,358 (97.72%) | 6,779 of 7,008 (96.73%) | 553 of 575 (96.17%) |
| Phishing, unranked domain: caught | 5,110 of 8,473 (60.31%) | 5,414 of 8,808 (61.47%) | 2,827 of 3,857 (73.30%) |

Hold-out against validation, slice by slice (v1.0):

| Slice | Validation | Hold-out |
|---|---:|---:|
| FPR, legitimate home pages | 0.74% (20,449) | 5.06% (6,111 crawled home pages) |
| FPR, legitimate news articles | 0.59% (4,273, GDELT 2023) | 1.33% (1,277, GDELT 2026) |
| FPR, legitimate mixed pages | 12.75% (604, Mendeley) | 18.33% (180, crawled pages) |
| FPR, legitimate URLs with a subdomain | 12.12% (932) | 50.16% (309) |
| Recall, bare phishing URLs | 70.37% (11,233) | 71.02% (3,357) |
| Recall, deep phishing URLs | 95.00% (3,598) | 92.65% (1,075) |
| Recall, phishing on hosting platforms | 99.65% (1,975) | 100.00% (443) |

Reading:

- The false-alarm problem is as bad as reported: 85% of real sign-in pages of well-known services are
  called phishing, 91% get a warning. It is not limited to one pattern: main hosts, sign-in hosts and
  other official subdomains are all hit, with and without a query string. Only government and
  university pages do better, because their endings (`.gov`, `.edu`, `.ac.uk`) carry weight.
- All 440 URLs sit on domains of the top 100,000, 403 of them in the top 10,000. On validation the
  same picture shows in small: legitimate URLs on ranked domains are flagged more often (1.29%) than
  on unranked ones (0.77%), because well-known sites are where deep links and sign-in pages occur.
- Detection of look-alikes and hosted phishing is nearly perfect in v1.0, which sets the bar for
  "no drop": at least 117 of 118 and 78 of 78.
- The fresh hold-out shows something validation could not: on home pages of ordinary crawled sites
  the false-positive rate is 5.06%, seven times the validation figure, and 50% when the home page is
  on a subdomain. Phishing recall is the same as on validation. So the v1.0 threshold does not hold
  its 1% on long-tail legitimate sites, and the hold-out PR-AUC of v1.0 is already 0.025 below its
  validation PR-AUC. Two cautions: the legitimate labels of crawled pages are presumed (some flagged
  sites may deserve it), and 97% of these home pages are on unranked domains, where a reputation
  signal cannot help. Nothing in v1.1 is tuned on the hold-out; this gap is the reference against
  which the v1.1 gap must be read.

## 11. v1.1: results

Model 1.1, SHA-256 `ca4d954781b9a459bdd5f96264ad6fac00d3044712135ddea91e65916a6b8dcb`, trained on
192,679 URLs (the v1.0 training split plus 1,970 legitimate sign-in-style URLs) in 199 s. Logistic
regression on 50 hand-made features, the top-level domain and character n-grams, C = 3, sigmoid
calibration. High risk (the label `phishing`) from a probability of 0.7166, Medium from 0.4104; both
chosen on validation. Everything below is written by `phishguard evaluate`
(`reports/v11_scorecard.md`, `.json`; every hold-out error is in the `.json`).

### 11.1 The targets

| # | Target | v1.0 | v1.1 | Verdict |
|---|---|---|---|---|
| 1 | Legitimate sign-in set flagged High: at most 5% | 85.00% (374 of 440) | 3.41% (15 of 440) | PASS |
| 2 | Legitimate sign-in set flagged at all (Medium or High): at most 10% | 91.36% (402 of 440) | 6.14% (27 of 440) | PASS |
| 3 | Look-alike and brand-trick set caught: at least 95% and no drop | 99.15% (117 of 118) | 100.00% (118 of 118) | PASS |
| 4 | Hosted-phishing set caught: no drop | 100.00% (78 of 78) | 100.00% (78 of 78) | PASS |
| 5 | Validation FPR at the operating threshold: at most 1% | 1.00% (253 of 25,326) | 1.00% (253 of 25,326) | PASS |
| 6 | Validation recall: no more than 2 points below v1.0 | 76.35% | 75.70% (-0.65 points) | PASS |
| 7 | Fresh hold-out PR-AUC: reported, within 0.02 of validation | 0.9193 (validation 0.9445, 0.0252 apart) | 0.9208 (validation 0.9465, 0.0257 apart) | **FAIL** |
| 8 | All existing tests pass | 492 passed | 918 passed (834 when this table was first filled, before the tests of phases E and F); no v1.0 test changed its expectation | PASS |

Target 7 fails and is reported as a fail (decision D-061). The reading was fixed before the model
was trained: v1.1's own two numbers decide, and v1.0's gap is context, not excuse. The context: v1.0
misses the same target on the same set by almost the same amount, and on the hold-out v1.1 is ahead
of v1.0 in PR-AUC, precision and false alarms and 1.01 points behind in recall (table below).
Nothing was changed after the hold-out was scored; `reports/v11_holdout_uses.json` lists the one
model that has seen it.

### 11.2 Every labelled set

| Set | Release | PR-AUC | ROC-AUC | Recall | Precision | FPR | FPR at Medium or High | TP | FP | FN | TN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Validation (40,157) | v1.0 | 0.9445 | 0.9522 | 76.35% | 97.81% | 1.00% | 5.00% | 11,323 | 253 | 3,508 | 25,073 |
| | v1.1 | 0.9465 | 0.9551 | 75.70% | 97.80% | 1.00% | 5.00% | 11,227 | 253 | 3,604 | 25,073 |
| Test split of v1.0 (41,064), **second use, slightly optimistic** | v1.0 | 0.9505 | 0.9556 | 77.09% | 97.77% | 1.10% | 5.03% | 12,193 | 278 | 3,623 | 24,970 |
| | v1.1 | 0.9512 | 0.9571 | 75.38% | 98.14% | 0.90% | 4.54% | 11,922 | 226 | 3,894 | 25,022 |
| Fresh hold-out (12,000), scored once | v1.0 | 0.9193 | 0.9379 | 76.26% | 90.40% | 4.74% | 13.52% | 3,380 | 359 | 1,052 | 7,209 |
| | v1.1 | 0.9208 | 0.9399 | 75.25% | 91.34% | 4.18% | 13.39% | 3,335 | 316 | 1,097 | 7,252 |

How far each set can be trusted:

- **Validation** chose everything (C, calibration, thresholds, the design of the reputation rule).
  Its numbers are the least independent.
- **The test split** is more than "slightly optimistic" in one respect. A first model 1.1 was scored
  on it, lost 2.86 points of recall there (74.23%), and its vouching rule was then revised (section
  11.5). The choice between the candidate rules was made on validation, but the test split is what
  set the revision off, so it is no longer an untouched second look.
- **The fresh hold-out** was built and frozen in Phase A, before any model change, and scored once
  after every choice was made. It is the independent number. Its limits are those of section 10:
  the legitimate labels of crawled pages are presumed, not verified, and it holds far more long-tail
  sites than validation.

Ranked and unranked domains (Tranco top 1M). The question was whether "not on the list" turned into
a reason to flag; it did not, legitimate URLs on unranked domains are flagged less often than by
v1.0 on all three sets:

| Set | Release | Legitimate, ranked: flagged | Legitimate, unranked: flagged | Phishing, ranked: caught | Phishing, unranked: caught |
|---|---|---:|---:|---:|---:|
| Validation | v1.0 | 144 of 11,124 (1.29%) | 109 of 14,202 (0.77%) | 6,213 of 6,358 (97.72%) | 5,110 of 8,473 (60.31%) |
| | v1.1 | 149 of 11,124 (1.34%) | 104 of 14,202 (0.73%) | 6,177 of 6,358 (97.15%) | 5,050 of 8,473 (59.60%) |
| Test split | v1.0 | 149 of 11,097 (1.34%) | 129 of 14,151 (0.91%) | 6,779 of 7,008 (96.73%) | 5,414 of 8,808 (61.47%) |
| | v1.1 | 109 of 11,097 (0.98%) | 117 of 14,151 (0.83%) | 6,627 of 7,008 (94.56%) | 5,295 of 8,808 (60.12%) |
| Hold-out | v1.0 | 36 of 1,300 (2.77%) | 323 of 6,268 (5.15%) | 553 of 575 (96.17%) | 2,827 of 3,857 (73.30%) |
| | v1.1 | 33 of 1,300 (2.54%) | 283 of 6,268 (4.51%) | 545 of 575 (94.78%) | 2,790 of 3,857 (72.34%) |

Where the popularity credit goes. Every URL falls into exactly one group, decided by the vouching
rule (`reputation.vouch`). The first row is the price of the credit: phishing pages that really sit
on the main host of a widely used domain.

| Group | Validation: legitimate flagged | Validation: phishing caught | Test: legitimate flagged | Test: phishing caught | Hold-out: legitimate flagged | Hold-out: phishing caught |
|---|---:|---:|---:|---:|---:|---:|
| Main or sign-in host of a popular domain (credit) | 1 of 3,921 | 3 of 38 | 0 of 3,940 | 87 of 181 | 0 of 533 | 2 of 3 |
| Another subdomain of a popular domain (no credit) | 50 of 703 | 78 of 106 | 36 of 680 | 940 of 1,144 | 11 of 51 | 47 of 64 |
| User-content platform or shortener | 50 of 77 | 5,821 of 5,829 | 33 of 37 | 5,281 of 5,284 | 0 of 0 | 446 of 446 |
| IP address, look-alike, impostor or redirect | 5 of 6 | 132 of 132 | 0 of 18 | 282 of 283 | 9 of 9 | 37 of 37 |
| Domain outside the top 100,000 | 147 of 20,619 | 5,193 of 8,726 | 157 of 20,573 | 5,332 of 8,924 | 296 of 6,975 | 2,803 of 3,882 |

Reading: the credit is nearly free for legitimate URLs (1 flagged of 8,394 across the three sets)
and costs phishing recall where a phishing page sits on a popular main host: 35 of 38 missed on
validation, 94 of 181 on the test split, 1 of 3 on the hold-out. "Another subdomain" is the group the
revised rule is about. On the test split it holds 1,144 phishing URLs, eleven times as many as on
validation; they are caught at 82% because they get no credit. Legitimate pages on user-content
platforms are mostly flagged (50 of 77, 33 of 37): a personal blog at `<name>.wordpress.com` looks to
the model like any other page on a platform where anyone can publish.

### 11.3 The targeted sets and the challenge set

| Set | Rows | v1.0: High / Medium / Low | v1.1: High / Medium / Low |
|---|---:|---:|---:|
| Legitimate sign-in pages | 440 | 374 / 28 / 38 | 15 / 12 / 413 |
| Look-alike and brand-trick phishing | 118 | 117 / 1 / 0 | 118 / 0 / 0 |
| Phishing on hosting platforms | 78 | 78 / 0 / 0 | 78 / 0 / 0 |

The sign-in set by kind of URL (High / Medium / Low):

| | v1.0 | v1.1 | | | v1.0 | v1.1 |
|---|---:|---:|---|---|---:|---:|
| main host (`www.` or none), 148 | 120 / 12 / 16 | 0 / 0 / 148 | | sign-in pages, 288 | 251 / 19 / 18 | 9 / 7 / 272 |
| sign-in host (`login.`, `accounts.`, ...), 62 | 52 / 4 / 6 | 0 / 0 / 62 | | password pages, 80 | 65 / 5 / 10 | 4 / 5 / 71 |
| other official subdomain, 230 | 202 / 12 / 16 | 15 / 12 / 203 | | account pages, 64 | 51 / 3 / 10 | 0 / 0 / 64 |
| with a query string, 125 | 112 / 7 / 6 | 3 / 4 / 118 | | verification pages, 8 | 7 / 1 / 0 | 2 / 0 / 6 |
| on a top-1,000 domain, 180 | 159 / 8 / 13 | 2 / 5 / 173 | | banks, 49 | 47 / 1 / 1 | 6 / 4 / 39 |
| on a top-10,000 domain, 223 | 181 / 19 / 23 | 8 / 5 / 210 | | government, 31 | 16 / 2 / 13 | 4 / 0 / 27 |
| on a top-100,000 domain, 37 | 34 / 1 / 2 | 5 / 2 / 30 | | universities, 65 | 37 / 11 / 17 | 0 / 0 / 65 |

Every one of the 27 URLs that is still not Low sits on an "other official subdomain", the group that
earns no popularity credit: `events.<bank>.com/forgot.php`, `verified.<bank>.com/auth/`,
`developer.<shop>.com/login/login?r=...`, `api.id.me/oauth/authorize?...&redirect_uri=...`. The full
list is in `reports/v11_scorecard.md`. Main hosts and sign-in hosts are all Low.

Challenge set: 70 of 76 (v1.0: 60). All 32 phishing URLs are caught, as before. Of the 16 legitimate
URLs that v1.0 called phishing, 11 are fixed (among them `github.com/login`, `www.paypal.com/signin`,
`accounts.google.com/signin/v2/identifier?...`, `login.microsoftonline.com/common/oauth2/...`). Five
stay wrong: a Google Docs link, `outlook.office.com/mail/...`, `store.steampowered.com/app/...`,
`bit.ly/` and `tinyurl.com/app`. One that v1.0 got right is now wrong: a Dropbox share link, because
`dropbox.com` is on the list of platforms where anyone can publish.

### 11.4 The hold-out: slices and error analysis

| Slice | v1.0 | v1.1 |
|---|---:|---:|
| Recall, bare phishing URLs (3,357) | 71.02% | 70.00% |
| Recall, deep phishing URLs (1,075) | 92.65% | 91.63% |
| Recall, phishing on hosting platforms (443 by the v1.0 definition, 446 by the v1.1 one) | 100.00% | 100.00% |
| FPR, legitimate home pages (6,111, Common Crawl) | 5.06% | 4.35% |
| FPR, legitimate news articles (1,277, GDELT 2026) | 1.33% | 1.25% |
| FPR, legitimate mixed pages (180, Common Crawl) | 18.33% | 18.89% |
| FPR, legitimate URLs with a query string (25) | 16.00% | 12.00% |
| FPR, legitimate URLs with a subdomain (309) | 50.16% | 37.54% |

Risk levels on the hold-out (v1.1): legitimate 86.61% Low, 9.21% Medium, 4.18% High; phishing 13.49%
Low, 11.26% Medium, 75.25% High. At Medium or High the recall is 86.51% and the FPR 13.39%.

**False positives: 316 (v1.0: 359).** 300 are crawled pages, 16 are news articles.

| Pattern | Count | Example (defanged) |
|---|---:|---|
| bare domain whose name or ending the model distrusts | 164 | `hxxps://xn--80adafbhdud4a3c0a[.]xn--p1ai/` |
| home page on a subdomain | 99 | `hxxps://487[.]484448[.]xyz/` |
| deep page | 30 | `hxxps://www[.]brics-info[.]org/ae8846e3d26a51f16f6d8b1332121fde/` |
| deep page on a subdomain | 15 | `hxxps://so[.]joestudy[.]net/doc/doc_1793694238131_9c4ahl` |
| page with sign-in or account words | 5 | `hxxps://thecareerwallet[.]us/` |
| URL with a query string | 3 | `hxxps://download[.]arefly[.]com/chrome/?C=N&O=D` |

What the 25 most confident ones show (list in `reports/v11_scorecard.md`):

- Internationalised names. Nine are Cyrillic names written in punycode under `.xn--p1ai`
  (the Russian `.рф`). All nine legitimate URLs of that kind in the hold-out are flagged, at 0.998
  or more. The model has learned that punycode means a look-alike; for an ordinary non-Latin site
  that is wrong. This is the clearest single defect the hold-out shows.
- Numbers as names (`4008005888[.]cn`, `480048[.]xyz`, `181[.]cx`): 15 of the 316 have a name made
  of digits only, 125 have a digit in the host.
- Subdomains under cheap endings (`.cc`, `.live`, `.online`). Endings of all 316: `.com` 113, `.cn`
  52, `.ru` 18, `.ir` 12, `.cc` 10.

**False negatives: 1,097 (v1.0: 1,052).** All from Phishing.Database.

| Pattern | Count | Example (defanged) |
|---|---:|---|
| bare ordinary-looking domain (nothing after the host, no subdomain) | 897 | `hxxps://obloga[.]hr` |
| bare host with a subdomain | 110 | `hxxp://unimolofe[.]blogspot[.]cz` |
| deep URL on an ordinary-looking domain | 90 | `hxxps://www[.]unitek-products[.]com/products/...` |

- 82% are bare domains that give nothing away (`tarshis[.]org`, `littlebirdstyle[.]com`): hacked or
  short-lived sites listed by their host name only. No URL-only detector can catch these, and they
  were the largest group in v1.0 as well.
- 14 of the 110 are on country domains of Blogspot (`.blogspot.cz`, `.ca`, `.ie`, `.sk`, `.tw`,
  `.dk`, `.mx`, `.hu`, `.co.il`). Neither the hosting list nor the public suffix list of this build
  knows them, so they look like an ordinary host with a subdomain. This is the "platform nobody
  listed" of section 11.5, seen on fresh data.
- Half of the misses have a probability below 0.38; a quarter are between 0.55 and the threshold.

**Compared with v1.0** on the same 12,000 URLs: 43 fewer false alarms and 45 more misses. The gain is
on legitimate URLs with a subdomain (155 flagged before, 116 now) and on home pages (309 before, 266
now); the loss is spread evenly over bare and deep phishing URLs (about one point each). Both
releases catch every phishing URL on a hosting platform.

**Why the gap to validation stays.** On validation 0.81% of legitimate home pages are flagged, on the
hold-out 4.35%. Validation's legitimate URLs come from PhiUSIIL, Mendeley and news, mostly well-known
sites; the hold-out's are a random sample of the web, 97% of them on domains outside the top 1M. The
reputation signal says nothing about those, and the training data holds few sites like them. Closing
the gap needs long-tail legitimate home pages in training and then a new hold-out (first item for a
v1.2 in `docs/HANDOFF.md`). The news slice, the one kind of legitimate URL both sets share, behaves
alike: 0.44% on validation, 1.25% on the hold-out.

### 11.5 The revision before the hold-out: who earns the popularity credit

The first model 1.1 gave credit to every subdomain of a popular domain, with weights of its own. It
met all targets on validation and the targeted sets (4 of 440 sign-in pages at High) and lost 2.86
points of recall on the test split. The cause is a leak that validation cannot show: the list of
user-content platforms was built with what train and validation showed, so validation contains no
platform that the list does not know. On real data such platforms exist, and their tenants look
exactly like "another subdomain of a popular domain".

The check that shows it on validation alone (`scripts/compare_subdomain_credit.py`,
`reports/subdomain_credit.md`): take the 16 list entries off whose only evidence is validation
(`sharepoint.com`, `windows.net`, `webnode.com`, `page.link` and 12 more; 3,710 validation phishing
rows sit on them), recompute the features, refit, and judge on validation.

| Hosting list | Who earns the tiers | PR-AUC | Recall | vs v1.0 (points) | Phishing on the removed platforms caught | Sign-in set High / Medium or High | Look-alikes | Hosted |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| full | main and every other subdomain (first build) | 0.9476 | 76.21% | -0.13 | 3,709 of 3,710 | 4 / 11 | 118 | 78 |
| full | main only; sign-in words count on other subdomains | 0.9462 | 75.40% | -0.94 | 3,708 | 36 / 81 | 108 | 77 |
| full | **main only (released)** | 0.9465 | 75.70% | -0.65 | 3,708 | 15 / 27 | 118 | 78 |
| training evidence only | main and every other subdomain (first build) | 0.9415 | 72.90% | **-3.45** | 3,218 | 4 / 11 | 118 | 78 |
| training evidence only | main only; sign-in words count on other subdomains | 0.9454 | 74.65% | -1.69 | 3,597 | 36 / 81 | 108 | 77 |
| training evidence only | **main only (released)** | 0.9450 | 74.84% | -1.50 | 3,574 | 15 / 27 | 118 | 78 |

The released rule: only the main host and the sign-in hosts of a popular domain earn a tier. Any
other subdomain earns none, and its sign-in words are not held against it either (decision D-059).
The price is 11 more sign-in pages at High (15 instead of 4), inside the target. The first build
would have been outside the recall target on any data with unlisted platforms. On the test split the
released model loses 1.71 points against v1.0 where the first build lost 2.86, at a lower FPR than
v1.0 (0.90% against 1.10%).

The comparison of the two reputation designs of Phase C was repeated under the released rule
(`reports/reputation.md`): popularity as model features 0.9465 PR-AUC / 75.70% recall / sign-in set
15 and 27; popularity after the model, with the sign-in-word feature inside, 0.9462 / 75.69% / 15 and
23; after the model without that feature 0.9462 / 75.23% / 34 and 77 with 10 look-alikes lost; no
popularity at all 0.9437 / 75.30% / 44 and 97. The first two are a tie, and the single model with
exact explanations stays.

**How fine these comparisons are.** The optimiser stops near the optimum, not on it. The same fit
with the numeric columns in another order gives PR-AUC 0.94651 / 0.94642 / 0.94641 and recall 75.70% /
75.60% / 75.54% (`scripts/fit_noise.py`, `reports/fit_noise.md`). Differences below about 0.0002 of
PR-AUC or 0.2 points of recall are therefore not read as differences anywhere in this section
(decision D-060).

## 12. v1.1: the explanations after the clean-up (Phase E)

Only the wording changed. The model file is the one of section 11 (`ca4d9547...`), and the feature
tables the model was trained and judged on are bit-identical to what the code computes now (checked
for train, the additions, validation and test, 273,900 rows).

Two rules, both enforced by tests (`tests/test_explain_reasons.py`):

**One fact, one reason.**

- Sign-in and account words are one reason. The model has three inputs for them (in the host, in
  the path, and "on an address nothing vouches for") with opposite signs; before the clean-up a URL
  showed "+10.62 Contains 3 sign-in word(s)" next to "-4.94 The host name contains 2 word(s) typical
  of phishing". Now it shows their net effect once, and names the words:
  "+2.02 Contains 3 sign-in or account words ('secure', 'login', 'signin'), on an address that is not
  known to belong to a widely used site".
- A fact that makes other features fire is reported once, with all of their contributions added:
  an IP address takes in its digits, dots, letters share, host length and "no subdomain"; a punycode
  label takes in its hyphens and digits; an e-mail address takes in its `@` (unless there is text
  before an `@` in the host part, which is a fact of its own); a hosting platform or a shortener says
  once that its popularity does not count. Digits and the share of letters are one reason
  ("what the URL is made of").
- Example from the brief: `hxxp://192[.]168[.]1[.]10/paypal/login[.]php` used to list "+2.64 Uses a
  raw IP address" and "+2.32 The host name contains 9 digit(s)". It now lists "+5.47 Uses a raw IP
  address instead of a domain name" and nothing about digits.

**No sentence against its arrow.**

- Every sentence is a plain fact. For each one the code knows how a reader takes it (a warning sign,
  or reassuring). When the model's effect agrees, the fact stands alone. When the model reads the
  fact the other way, the sentence says so: "..., which counts in its favour here" or "..., which
  counts as a sign of phishing here". A judgement such as "which hides the destination" is only
  added when the arrow agrees with it.
- This holds for any retrained model, because the wording follows the sign of the effect instead of
  assuming it. In model 1.1, 13 of the 50 features are read against the reader's expectation (more
  hyphens, a longer URL, a port number and a run of digits all lower the risk); the table at the end
  of this section lists every feature.
- Example from the brief: for `hxxps://www[.]wikipedia[.]org/` v1.0 showed "[+] The URL is short (13
  characters)". The same fact now reads "The URL is short (13 characters), which counts as a sign of
  phishing here" (weight +0.11; it is no longer among the five strongest reasons).
- The popularity sentence no longer calls a widely used site unknown: "chase.com is widely used, but
  only its main and sign-in addresses are given credit for that".

**What was checked, and how.**

| Check | Result |
|---|---|
| Unit tests for the two rules (23 wording cases, 11 sign-in sentences, 7 popularity sentences, 7 groupings) | PASS |
| Every candidate reason of 410 URLs with a test model: one reason per fact, weights add up to the model's decision value, sentence agrees with arrow | PASS |
| Released model on the 720 URLs of the Definition of Done, the three targeted sets and the challenge set: no fact twice, no sentence against its arrow | PASS |
| The 38 URLs below, read one by one: is each sentence true of the URL, and is any fact said twice? | PASS (all true, none twice; three remarks below) |
| Would a reader without a technical background understand the sentences? | NOT VERIFIED (no reader was asked) |

Remarks from reading the 38:

1. "The part after the host uses a wide mix of characters" is true by the definition of the measure
   (entropy per character) and awkward for a short path such as `/login`. It is the one sentence a
   reader is likely to stumble over. Left as it is: it has been in every explanation since v1.0, and
   the path features carry real weight (+1.2 to +2.6 on these URLs).
2. The word list holds more than sign-in words (`wallet`, `billing`, `invoice`, `suspended`), so the
   sentence says "sign-in or account words" and names the ones found.
3. `hxxps://discountify[.]id[.]me/auth` is a legitimate page called phishing (one of the 15 in
   section 11.3). Its reasons are true statements about the URL and show why: a subdomain, an ending
   and a text pattern that lean towards phishing, and no credit for a subdomain that is not a
   sign-in host.

The reasons, as written by `scripts/reasons_examples.py` (`reports/reasons_examples.md`):

### The eight URLs of the Definition of Done

`hxxps://github[.]com/login` -> **legitimate**, Low risk, probability 0.0003

    [-] -3.81  Contains the sign-in or account word 'login', on a widely used domain, where that is expected
    [-] -2.19  github.com is a widely used site (top 1,000)
    [-] -2.07  The text 'github.com/login' resembles legitimate addresses in the training data
    [+] +1.41  The part after the host uses a wide mix of characters
    [-] -0.79  The address ends in '.com', an ending that leans towards legitimate sites in the training data

`hxxps://accounts[.]google[.]com/signin` -> **legitimate**, Low risk, probability 0.0000

    [-] -6.96  Contains 2 sign-in or account words ('account', 'signin'), on a widely used domain, where that is expected
    [-] -3.12  The text 'accounts.google.com/signin' resembles legitimate addresses in the training data
    [-] -2.19  google.com is a widely used site (top 1,000)
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.23  The part after the host uses a wide mix of characters

`hxxps://www[.]paypal[.]com/signin` -> **legitimate**, Low risk, probability 0.0005

    [-] -3.81  Contains the sign-in or account word 'signin', on a widely used domain, where that is expected
    [-] -2.19  paypal.com is a widely used site (top 1,000)
    [-] -1.27  The text 'paypal.com/signin' resembles legitimate addresses in the training data
    [+] +1.23  The part after the host uses a wide mix of characters
    [-] -0.79  The address ends in '.com', an ending that leans towards legitimate sites in the training data

`hxxp://paypal[.]com[.]secure-login[.]xyz/signin` -> **phishing**, High risk, probability 1.0000

    [+] +3.44  The address ends in '.xyz', an ending that leans towards phishing in the training data
    [+] +2.87  Has 2 subdomain level(s) in front of the registered domain
    [+] +2.54  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [+] +2.02  Contains 3 sign-in or account words ('secure', 'login', 'signin'), on an address that is not known to belong to a widely used site
    [+] +1.23  The part after the host uses a wide mix of characters

`hxxps://paypa1[.]com/login` -> **phishing**, High risk, probability 0.9977

    [+] +4.32  A name in the host is one typing error away from a well-known brand
    [+] +1.60  Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site
    [+] +1.41  The part after the host uses a wide mix of characters
    [-] -0.89  The text 'com/login' resembles legitimate addresses in the training data
    [-] -0.79  The address ends in '.com', an ending that leans towards legitimate sites in the training data

`hxxps://random-verify-acc[.]github[.]io/paypal/login` -> **phishing**, High risk, probability 1.0000

    [+] +2.67  Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted
    [+] +2.03  The part after the host uses a wide mix of characters
    [+] +1.87  A well-known brand name appears in the path of an unrelated domain
    [+] +1.61  Contains 2 sign-in or account words ('verify', 'login'), on an address that is not known to belong to a widely used site
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain

`hxxp://192[.]168[.]1[.]10/paypal/login[.]php` -> **phishing**, High risk, probability 1.0000

    [+] +5.47  Uses a raw IP address instead of a domain name
    [+] +2.00  The part after the host uses a wide mix of characters
    [+] +1.87  A well-known brand name appears in the path of an unrelated domain
    [+] +1.69  The text 'login.php' resembles phishing addresses in the training data
    [+] +1.60  Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site

`hxxps://www[.]wikipedia[.]org/` -> **legitimate**, Low risk, probability 0.0001

    [-] -3.69  The text 'wikipedia.org' resembles legitimate addresses in the training data
    [-] -2.19  wikipedia.org is a widely used site (top 1,000)
    [-] -1.82  The address ends in '.org', an ending that leans towards legitimate sites in the training data
    [-] -0.75  Nothing follows the host name (no path)
    [-] -0.56  Has no subdomain

### Legitimate sign-in pages (`tests/fixtures/legit_signin.csv`)

`hxxps://www[.]americanexpress[.]com/account/login?Face=ch_HK` -> **legitimate**, Low risk, probability 0.0000

    [-] -6.03  Contains 2 sign-in or account words ('account', 'login'), on a widely used domain, where that is expected
    [-] -3.16  The text 'americanexpress.com/account/login?fac...' resembles legitimate addresses in the training data
    [-] -2.51  americanexpress.com is a widely used site (top 10,000)
    [+] +2.27  The part after the host uses a wide mix of characters
    [-] -0.79  The address ends in '.com', an ending that leans towards legitimate sites in the training data

`hxxps://wallet[.]coinbase[.]com/sign-in` -> **legitimate**, Low risk, probability 0.0057

    [-] -6.96  Contains 2 sign-in or account words ('wallet', 'sign-in'), on a widely used domain, where that is expected
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.41  The text 'wallet.coinbase.com' resembles phishing addresses in the training data
    [+] +1.29  The part after the host uses a wide mix of characters
    [-] -0.91  Contains 1 hyphen(s), which counts in its favour here

`hxxps://www[.]adobe[.]com/login` -> **legitimate**, Low risk, probability 0.0020

    [-] -3.81  Contains the sign-in or account word 'login', on a widely used domain, where that is expected
    [-] -2.19  adobe.com is a widely used site (top 1,000)
    [+] +1.42  The text 'adobe' resembles phishing addresses in the training data
    [+] +1.41  The part after the host uses a wide mix of characters
    [-] -1.06  The text '.com/login' resembles legitimate addresses in the training data

`hxxps://stackoverflow[.]com/users/account-recovery` -> **legitimate**, Low risk, probability 0.0000

    [-] -6.03  Contains 2 sign-in or account words ('account', 'recover'), on a widely used domain, where that is expected
    [-] -3.23  The text 'stackoverflow.com/users/account-recovery' resembles legitimate addresses in the training data
    [-] -2.19  stackoverflow.com is a widely used site (top 1,000)
    [+] +1.99  The part after the host uses a wide mix of characters
    [-] -0.91  Contains 1 hyphen(s), which counts in its favour here

`hxxps://ads[.]nextdoor[.]com/v2/login?utm_version=2&utm_medium=owned&utm_source=nd-business&utm_campaign=AMER_US_2024_alwayson_content_nam_signupfree` -> **legitimate**, Low risk, probability 0.0437

    [-] -3.81  Contains the sign-in or account word 'login', on a widely used domain, where that is expected
    [+] +2.57  The part after the host uses a wide mix of characters
    [+] +1.68  The query string is long (111 characters)
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [-] -1.16  The text 'source=nd-business&utm_campaign=amer_...' resembles legitimate addresses in the training data

`hxxps://discountify[.]id[.]me/auth` -> **phishing**, High risk, probability 0.9962

    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.41  The text 'discountify.id.me/auth' resembles phishing addresses in the training data
    [+] +1.37  The part after the host uses a wide mix of characters
    [+] +0.99  The address ends in '.me', an ending that leans towards phishing in the training data
    [-] -0.42  Not hosted on a platform where anyone can publish pages

`hxxps://canvas[.]upenn[.]edu/login` -> **legitimate**, Low risk, probability 0.0001

    [-] -5.60  The address ends in '.edu', an ending that leans towards legitimate sites in the training data
    [-] -3.81  Contains the sign-in or account word 'login', on a widely used domain, where that is expected
    [-] -2.13  The text 'canvas.upenn.edu/login' resembles legitimate addresses in the training data
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.41  The part after the host uses a wide mix of characters

`hxxps://www[.]coursera[.]org/reset` -> **legitimate**, Low risk, probability 0.0033

    [-] -2.51  coursera.org is a widely used site (top 10,000)
    [-] -1.94  The text 'coursera.org/reset' resembles legitimate addresses in the training data
    [-] -1.82  The address ends in '.org', an ending that leans towards legitimate sites in the training data
    [+] +1.28  The part after the host uses a wide mix of characters
    [-] -0.56  Has no subdomain

`hxxps://substack[.]com/account/login?redirect=%2Fsettings` -> **legitimate**, Low risk, probability 0.0000

    [-] -6.03  Contains 2 sign-in or account words ('account', 'login'), on a widely used domain, where that is expected
    [-] -2.77  The text 'com/account/login?redirect=%2fsettings' resembles legitimate addresses in the training data
    [+] +2.29  The part after the host uses a wide mix of characters
    [-] -2.19  substack.com is a widely used site (top 1,000)
    [-] -0.79  The address ends in '.com', an ending that leans towards legitimate sites in the training data

`hxxps://parcelsend[.]royalmail[.]com/Account/ForgotPassword` -> **legitimate**, Low risk, probability 0.0018

    [-] -6.03  Contains 2 sign-in or account words ('account', 'password'), on a widely used domain, where that is expected
    [-] -3.56  The text 'com/account/forgotpassword' resembles legitimate addresses in the training data
    [+] +2.04  The part after the host uses a wide mix of characters
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.05  The text 'parcelsend.royalmail.com' resembles phishing addresses in the training data

### Look-alike and brand-trick phishing (`tests/fixtures/lookalike_tricks.csv`)

`hxxps://amazon[.]co[.]uk[.]order-problem[.]online/ap/signin` -> **phishing**, High risk, probability 1.0000

    [+] +3.76  Has 3 subdomain level(s) in front of the registered domain
    [+] +2.54  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [+] +2.46  The address ends in '.online', an ending that leans towards phishing in the training data
    [+] +2.00  The part after the host uses a wide mix of characters
    [+] +1.60  Contains the sign-in or account word 'signin', on an address that is not known to belong to a widely used site

`hxxp://outlook[.]office[.]com[.]mail-quota[.]xyz/owa/auth/logon[.]aspx` -> **phishing**, High risk, probability 1.0000

    [+] +3.76  Has 3 subdomain level(s) in front of the registered domain
    [+] +3.44  The address ends in '.xyz', an ending that leans towards phishing in the training data
    [+] +2.54  Has many slashes (3)
    [+] +2.54  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [-] -1.67  The text 'auth/logon.aspx' resembles legitimate addresses in the training data

`hxxp://amaz0n[.]co/ap/signin` -> **phishing**, High risk, probability 0.9999

    [+] +4.32  A name in the host is one typing error away from a well-known brand
    [+] +2.00  The part after the host uses a wide mix of characters
    [+] +1.60  Contains the sign-in or account word 'signin', on an address that is not known to belong to a widely used site
    [+] +1.26  The address ends in '.co', an ending that leans towards phishing in the training data
    [-] -0.82  The text 'ap/signin' resembles legitimate addresses in the training data

`hxxps://www[.]githuub[.]com/login` -> **phishing**, High risk, probability 0.9446

    [+] +2.52  A name in the host is one typing error away from a well-known brand
    [-] -1.60  The text 'githuub.com/login' resembles legitimate addresses in the training data
    [+] +1.60  Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site
    [+] +1.41  The part after the host uses a wide mix of characters
    [-] -0.79  The address ends in '.com', an ending that leans towards legitimate sites in the training data

`hxxp://nеtflix[.]com/login` -> **phishing**, High risk, probability 0.9999

    [+] +4.32  A name in the host is one typing error away from a well-known brand
    [+] +3.91  Contains non-ASCII characters, which can imitate ordinary letters
    [+] +1.60  Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site
    [+] +1.41  The part after the host uses a wide mix of characters
    [-] -0.87  The text 'com/login' resembles legitimate addresses in the training data

`hxxps://login[.]microsoftonline[.]com@203[.]0[.]113[.]80/common/login` -> **phishing**, High risk, probability 1.0000

    [+] +6.03  Contains '@', which can hide the real destination
    [+] +4.65  Uses a raw IP address instead of a domain name
    [+] +1.97  The part after the host uses a wide mix of characters
    [+] +1.60  Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site
    [-] -1.41  The text 'microsoftonline.com@203.0.113.80/comm...' resembles legitimate addresses in the training data

`hxxps://203[.]0[.]113[.]45/apple-id/verify` -> **phishing**, High risk, probability 1.0000

    [+] +5.61  Uses a raw IP address instead of a domain name
    [+] +2.09  The part after the host uses a wide mix of characters
    [+] +1.87  A well-known brand name appears in the path of an unrelated domain
    [+] +1.60  Contains the sign-in or account word 'verify', on an address that is not known to belong to a widely used site
    [+] +1.09  The text '113.45/apple-id/verify' resembles phishing addresses in the training data

`hxxp://a8f3k2j9d7x1q5z0[.]c4m8n2b6v0[.]secure-update[.]xyz/login` -> **phishing**, High risk, probability 1.0000

    [+] +4.52  The host name contains 13 digit(s)
    [+] +3.44  The address ends in '.xyz', an ending that leans towards phishing in the training data
    [+] +2.87  Has 2 subdomain level(s) in front of the registered domain
    [+] +2.02  Contains 3 sign-in or account words ('secure', 'update', 'login'), on an address that is not known to belong to a widely used site
    [+] +1.41  The part after the host uses a wide mix of characters

`hxxps://apple-id-unlock[.]support-desk[.]online/signin` -> **phishing**, High risk, probability 1.0000

    [+] +2.54  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [+] +2.46  The address ends in '.online', an ending that leans towards phishing in the training data
    [+] +1.90  The host name contains 3 hyphen(s)
    [+] +1.61  Contains 2 sign-in or account words ('unlock', 'signin'), on an address that is not known to belong to a widely used site
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain

`hxxp://login-microsoftonline[.]net-secure[.]com/common/oauth2` -> **phishing**, High risk, probability 1.0000

    [+] +3.56  Contains 2 sign-in or account words ('login', 'secure'), on an address that is not known to belong to a widely used site
    [+] +2.54  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [+] +2.04  The part after the host uses a wide mix of characters
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.57  The host name contains 2 hyphen(s)

### Phishing on hosting platforms (`tests/fixtures/hosted_phishing.csv`)

`hxxps://acc-review-team[.]github[.]io/instagram/appeal-form` -> **phishing**, High risk, probability 0.9997

    [+] +2.67  Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted
    [+] +2.05  The part after the host uses a wide mix of characters
    [+] +1.87  A well-known brand name appears in the path of an unrelated domain
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [-] -1.14  The text 'acc-review-team.github.io/instagram/a...' resembles legitimate addresses in the training data

`hxxps://secure-login-7f3a2[.]web[.]app/` -> **phishing**, High risk, probability 1.0000

    [+] +3.56  Contains 2 sign-in or account words ('secure', 'login'), on an address that is not known to belong to a widely used site
    [+] +2.67  Hosted on a platform where anyone can publish pages (web.app); its popularity is not counted
    [+] +2.53  The text 'secure-login-7f3a2.web.app' resembles phishing addresses in the training data
    [+] +1.94  The host name contains 3 digit(s)
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain

`hxxps://fancy-otter-381a2c[.]netlify[.]app/microsoft/login` -> **phishing**, High risk, probability 1.0000

    [+] +2.67  Hosted on a platform where anyone can publish pages (netlify.app); its popularity is not counted
    [+] +2.08  The part after the host uses a wide mix of characters
    [+] +1.87  A well-known brand name appears in the path of an unrelated domain
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.60  Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site

`hxxps://paypal-limit-removal[.]pages[.]dev/` -> **phishing**, High risk, probability 0.9991

    [+] +2.67  Hosted on a platform where anyone can publish pages (pages.dev); its popularity is not counted
    [+] +2.54  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.57  The host name contains 2 hyphen(s)
    [-] -0.75  Nothing follows the host name (no path)

`hxxps://netflix-free-renewal[.]blogspot[.]com/p/billing[.]html` -> **phishing**, High risk, probability 1.0000

    [+] +2.67  Hosted on a platform where anyone can publish pages (blogspot.com); its popularity is not counted
    [+] +2.54  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [+] +2.06  The part after the host uses a wide mix of characters
    [-] -1.92  The text 'renewal.blogspot.com/p/billing' resembles legitimate addresses in the training data
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain

`hxxps://admin-notice[.]wixsite[.]com/password-expiry` -> **phishing**, High risk, probability 0.9980

    [+] +2.67  Hosted on a platform where anyone can publish pages (wixsite.com); its popularity is not counted
    [-] -1.66  The text 'password-expiry' resembles legitimate addresses in the training data
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.60  Contains the sign-in or account word 'password', on an address that is not known to belong to a widely used site
    [+] +1.43  The part after the host uses a wide mix of characters

`hxxps://secure-signin-portal[.]glitch[.]me/` -> **phishing**, High risk, probability 0.9999

    [+] +3.56  Contains 2 sign-in or account words ('secure', 'signin'), on an address that is not known to belong to a widely used site
    [+] +2.67  Hosted on a platform where anyone can publish pages (glitch.me); its popularity is not counted
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.57  The host name contains 2 hyphen(s)
    [+] +0.99  The address ends in '.me', an ending that leans towards phishing in the training data

`hxxps://4f3e2d1c[.]ngrok[.]io/facebook/login[.]php` -> **phishing**, High risk, probability 1.0000

    [+] +2.67  Hosted on a platform where anyone can publish pages (ngrok.io); its popularity is not counted
    [+] +2.26  The host name contains 4 digit(s)
    [+] +2.12  The part after the host uses a wide mix of characters
    [+] +1.87  A well-known brand name appears in the path of an unrelated domain
    [+] +1.66  The text 'login.php' resembles phishing addresses in the training data

`hxxps://forms[.]office[.]com/Pages/ResponsePage[.]aspx?id=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-verify` -> **phishing**, High risk, probability 0.9921

    [+] +2.67  Hosted on a platform where anyone can publish pages (forms.office.com); its popularity is not counted
    [+] +2.42  The part after the host uses a wide mix of characters
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.60  Contains the sign-in or account word 'verify', on an address that is not known to belong to a widely used site
    [-] -1.44  The text 'pages/responsepage.aspx?id=' resembles legitimate addresses in the training data

`hxxps://secure-doc-view[.]notion[.]site/Microsoft-365-Login-a1b2c3d4e5f6` -> **phishing**, High risk, probability 1.0000

    [+] +3.75  The address ends in '.site', an ending that leans towards phishing in the training data
    [+] +2.67  Hosted on a platform where anyone can publish pages (notion.site); its popularity is not counted
    [+] +1.87  A well-known brand name appears in the path of an unrelated domain
    [+] +1.61  Contains 2 sign-in or account words ('secure', 'login'), on an address that is not known to belong to a widely used site
    [+] +1.60  Has 1 subdomain level(s) in front of the registered domain

### Automatic checks

- URLs: 38
- URLs with two shown reasons about the same fact: 0
- URLs with a sentence that reads against its arrow: 0

### Every feature: what a reader expects and what this model does

The weight is the coefficient of the standardised feature. "Reader" is how the sentence for a high value is taken (warning or reassuring); "model" is what a high value does to the risk in this model. Where the two differ, the reason is worded as shown in the last column, so that it cannot be read against its arrow.

| Feature | Fact it belongs to | Weight | Reader | Model | Sentence for a high value in this model |
|---|---|---:|---|---|---|
| `url_length` | url_size | -2.11 | warning | lowers the risk | The URL is long (N characters), which counts in its favour here |
| `host_length` | host_size | -0.16 | warning | lowers the risk | The host name is long (N characters), which counts in its favour here |
| `domain_length` | host_size | +1.12 | warning | raises the risk | The domain name itself is long (N characters) |
| `path_length` | path | -3.92 | warning | lowers the risk | The path is long (N characters), which counts in its favour here |
| `query_length` | query | +1.43 | warning | raises the risk | The query string is long (N characters) |
| `longest_token_length` | url_size | +4.04 | warning | raises the risk | Contains a long unbroken string of N letters or digits |
| `n_dots` | dots | -0.55 | warning | lowers the risk | Contains many dots (N), which counts in its favour here |
| `n_hyphens` | hyphens | -9.09 | warning | lowers the risk | Contains N hyphen(s), which counts in its favour here |
| `n_underscores` | underscores | -0.55 | warning | lowers the risk | Contains N underscore(s), which counts in its favour here |
| `n_slashes` | path | +5.93 | warning | raises the risk | Has many slashes (N) |
| `n_question_marks` | query | -1.70 | warning | lowers the risk | Contains N question mark(s), which counts in its favour here |
| `n_equals` | query | +0.42 | warning | raises the risk | Contains N '=' sign(s), i.e. parameters |
| `n_ampersands` | query | +0.83 | warning | raises the risk | Contains N '&' separator(s) |
| `n_at` | at_sign | +2.31 | warning | raises the risk | Contains '@', which can hide the real destination |
| `n_percent` | encoding | +0.06 | warning | raises the risk | Contains N percent-encoded character(s) |
| `n_tildes` | tilde | +0.19 | warning | raises the risk | Contains '~' |
| `n_digits` | characters | +4.81 | warning | raises the risk | Contains many digits (N) |
| `n_letters` | url_size | -0.76 | warning | lowers the risk | Contains many letters (N), which counts in its favour here |
| `n_other_special` | punctuation | +0.44 | warning | raises the risk | Contains N unusual punctuation character(s) |
| `digit_ratio` | characters | +0.28 | warning | raises the risk | A large share of the URL is digits (N%) |
| `letter_ratio` | characters | -2.60 | reassuring | lowers the risk | Almost entirely made of letters (N%) |
| `host_n_hyphens` | hyphens | +6.68 | warning | raises the risk | The host name contains N hyphen(s) |
| `host_n_digits` | characters | +4.36 | warning | raises the risk | The host name contains N digit(s) |
| `host_is_ip` | ip_host | +0.86 | warning | raises the risk | Uses a raw IP address instead of a domain name |
| `n_subdomains` | subdomains | +7.50 | warning | raises the risk | Has N subdomain level(s) in front of the registered domain |
| `has_punycode` | punycode | +0.42 | warning | raises the risk | The host uses punycode ('xn--'), which can disguise look-alike characters |
| `has_non_ascii` | non_ascii | +0.10 | warning | raises the risk | Contains non-ASCII characters, which can imitate ordinary letters |
| `has_port` | port | -0.41 | warning | lowers the risk | Specifies a port number, which counts in its favour here |
| `is_hosting_platform` | hosting_platform | +7.14 | warning | raises the risk | Hosted on a platform where anyone can publish pages (<platform>) |
| `has_userinfo` | at_sign | +0.06 | warning | raises the risk | Has text before an '@' in the host part, which hides the real destination |
| `double_slash_in_path` | double_slash | +0.45 | warning | raises the risk | Contains '//' inside the path |
| `http_token` | embedded_http | +0.43 | warning | raises the risk | Contains 'http' inside the host or path, i.e. an embedded address |
| `brand_in_subdomain` | brand | +1.67 | warning | raises the risk | A well-known brand name appears in the subdomain, but the site belongs to a different domain |
| `brand_in_domain` | brand | +1.02 | warning | raises the risk | The domain name imitates a well-known brand without being its official domain |
| `brand_in_path` | brand_path | +1.32 | warning | raises the risk | A well-known brand name appears in the path of an unrelated domain |
| `is_shortener` | shortener | +1.45 | warning | raises the risk | Uses a link-shortening service, which hides the destination |
| `email_in_url` | email | +2.07 | warning | raises the risk | Contains an e-mail address |
| `n_suspicious_words_host` | sign_in_words | -3.07 | warning | lowers the risk | (one reason for the three inputs, see the examples above) |
| `n_suspicious_words_path` | sign_in_words | -5.32 | warning | lowers the risk | (one reason for the three inputs, see the examples above) |
| `host_entropy` | host_randomness | +0.00 | warning | raises the risk | The host name uses an unusually wide mix of characters |
| `path_entropy` | path | +6.30 | warning | raises the risk | The part after the host uses a wide mix of characters |
| `consonant_vowel_ratio` | host_randomness | +0.98 | warning | raises the risk | The host name has few vowels, so it looks machine-generated |
| `longest_digit_run` | characters | -6.75 | warning | lowers the risk | Contains a run of N digit(s), which counts in its favour here |
| `path_depth` | path | +1.17 | warning | raises the risk | The path is N level(s) deep |
| `uppercase_ratio` | case | -0.82 | warning | lowers the risk | Mixes upper- and lower-case letters in the path (N% upper case), which counts in its favour here |
| `brand_typo` | brand | +1.16 | warning | raises the risk | A name in the host is one typing error away from a well-known brand |
| `popular_main_1k` | popularity | -1.01 | reassuring | lowers the risk | <domain> is a widely used site (top 1,000) |
| `popular_main_10k` | popularity | -2.40 | reassuring | lowers the risk | <domain> is a widely used site (top 10,000) |
| `popular_main_100k` | popularity | -5.09 | reassuring | lowers the risk | <domain> is a widely used site (top 100,000) |
| `sign_in_words_unvouched` | sign_in_words | +8.21 | warning | raises the risk | (one reason for the three inputs, see the examples above) |

13 of 50 features are read by this model against the reader's expectation.

## 13. v1.1: robustness, safety and speed re-checked

The checks of section 9 are tests and were run again with model 1.1 (whole suite, see the final
audit in `docs/PROGRESS.md`). What is new or different:

| Property | v1.1 | Status |
|---|---|---|
| No network access at prediction time | The popularity of a domain comes from a file read when the model is loaded. The socket-blocking tests of section 9.2 run unchanged and pass | PASS |
| Downloads | `data.fetch_url` accepts only the 13 pinned files; `data.fetch_range` accepts only the block table and the `cdx-*.gz` files of the Common Crawl index and is called by the one-time snapshot builder, not by a build. Tests cover both refusals | PASS |
| Model integrity | The reference list is checked like the model: SHA-256 recorded in `models/metadata.json`; a changed list is refused (exit code 2), a missing one reported | PASS |
| Frozen evaluation inputs | Hold-out, three targeted sets, the v1.0 baseline and its slice tables are pinned by SHA-256 in `config.py`; tests fail if a file was edited | PASS |
| The hold-out as a first look | `reports/v11_holdout_uses.json` lists what has been scored on it, by recipe (a hash of the training and validation tables as the model sees them, the list and the settings). A test fails unless it holds the released model's recipe and nothing else. A rebuild of the same recipe that comes out with other bytes is noted, not counted as a second use | PASS |
| Reports never contain a working link | `defang` also rewrites an address carried inside a URL (`?redirect_uri=hxxps://...`) | PASS |

Speed (`scripts\benchmark.py`, 20,000 validation URLs, every result with its reasons, desktop CPU):

| Measurement | v1.0 (one run) | v1.1 (seven runs) | Target |
|---|---:|---:|---:|
| Single URL, median of 500 calls | 11.6 ms | 6.6 to 13.9 ms | < 50 ms |
| Batch, `predict_many` in chunks of 2,000 | 2,775 URLs per second | 1,403 to 3,369 URLs per second | > 1,000 |

Both targets hold in every run. **Whether 1.1 is faster or slower than 1.0 is NOT VERIFIED.** The
build machine is shared with other work, and the same benchmark of the same code gave 6.6 ms and
3,369 URLs per second in a quiet minute and 12.4 to 13.9 ms and 1,403 to 1,499 URLs per second two
minutes later, when the machine as a whole was at 41% load. The seven runs, in order: 11.9 ms /
1,750; pinned to one performance core 12.2 ms / 1,731; pinned to one efficiency core 12.4 ms /
1,610; then 6.6 ms / 3,369; performance core 12.4 ms / 1,479; efficiency core 13.9 ms / 1,499;
12.5 ms / 1,403. Writing the reasons took between 202 and 464 microseconds per URL (v1.0: 236 in its
one run); in the four runs where the other stages were noted, feature extraction took 35 to 87 and
the model 35 to 58. `reports/performance.md` holds the last run. On a laptop CPU the numbers will be lower; that is **NOT VERIFIED** too (no laptop was
available).

One consequence for the tests: the throughput check in `tests/test_security.py` failed once while a
second copy of the whole suite was running on the machine. It now takes the best of three runs.

The reports of the v1.0 side scripts that sections 4.1 and 4.2 quote (`candidates.md`,
`experiments.md`) are kept as they were in `reports/archive/v1.0/`. Running the scripts again
compares the candidates on the v1.1 features and training data and gives other numbers.

## 14. v1.2: evaluation plan (frozen on 2026-12-03, before any model change)

v1.1 failed one target: on its fresh hold-out the PR-AUC lay 0.0257 below validation, because 4.18%
of the legitimate URLs there were flagged where the threshold promises 1%. v1.2 is about that gap
(`docs/BRIEF_V1_2.md`). This section says how it is judged. It was written, and every set below was
built and frozen, before anything that feeds the model was touched (`docs/PROGRESS.md`, v1.2
Phase A).

**Roles of the data**

| Set | Rows | Role in v1.2 |
|---|---:|---|
| train, with the sign-in additions of v1.1 and the long-tail additions of v1.2 | 192,679 + additions | fitting |
| validation split | 40,157 | tuning, calibration, the thresholds |
| long-tail validation set: the hold-out of v1.1, `data/processed/holdout.csv` | 12,000 | tuning, calibration, the long-tail guard of the thresholds. It was scored and its errors were read in v1.1, so no number on it is a first look any more |
| v1.0 test split | 41,064 | reported for continuity, labelled "third look"; nothing is tuned on it |
| fresh hold-out of v1.2, `data/processed/holdout_v12.csv` | 12,000 | scored once, at the end of Phase D |
| `legit_signin.csv`, `lookalike_tricks.csv`, `hosted_phishing.csv`, `challenge_urls.csv` | 440, 118, 78, 76 | unchanged |
| `tests/fixtures/legit_idn.csv` (new) | 437 | real home pages of sites whose registered domain is an internationalised name |
| `tests/fixtures/blogspot_country.csv` (new) | 40 | invented phishing-style URLs on Blogspot's country domains |

The targeted sets and the challenge set are never used for fitting or for choosing a number.

**The targets.** "Flagged High" is the risk level High, the label `phishing`. "Caught" is the label
`phishing`. The limits were fixed before model 1.1 was scored on the new sets; one reading was
amended afterwards and is marked.

| # | Target | Limit |
|---|---|---|
| 1 | New hold-out: legitimate URLs flagged High | at most 2.5% |
| 2 | New hold-out: crawled legitimate home pages flagged High | at most 2.5% |
| 3 | New hold-out: PR-AUC | no more than 0.02 below the validation split (amended, see below) and at least 0.015 above v1.1 on the same set |
| 4 | New hold-out: recall at the operating threshold | at least 5 points above the recall v1.1 reaches there with the same number of false alarms |
| 5 | Validation split: FPR at the operating threshold | at most 1% |
| 6 | Validation split: recall | no more than 2 points below v1.0 (at least 74.35%) |
| 7 | Legitimate internationalised names flagged High | at most 10% |
| 8 | Look-alike set caught | at least 95% and at least 117 of 118 |
| 9 | Hosted-phishing set caught | no drop: 78 of 78 |
| 10 | Blogspot country-domain set caught | at least 95% |
| 11 | Legitimate sign-in set flagged High; Medium or High | at most 5%; at most 10% |
| 12 | Existing tests | all pass; a changed expectation is listed with its reason |

Why these numbers: decision D-070. Target 4 exists because a release could meet targets 1 and 2 by
raising its threshold and nothing else. The comparison is made at an equal number of false alarms:
the trade-off curve of model 1.1 on the new hold-out is frozen with the baseline
(`tests/fixtures/v11_baseline.json`), and v1.2's recall at its own threshold is compared with what
v1.1 catches when it may flag as many legitimate URLs.

**The fresh hold-out of v1.2.** The recipe of the v1.1 hold-out (`holdout.build_holdout`), from
sources and time windows that play no part in training v1.2:

- phishing: `phishing-links-ACTIVE/phishing-links-ACTIVE1.txt` of Phishing.Database at the pinned
  commit, restricted to registered domains that the older file does not list. The older file
  (`phishing-links-ACTIVE.txt`, the phishing source of the v1.1 hold-out and of the v1.2 training
  additions) was last changed on 22 December 2025; the newer one was updated until 2 October 2026.
  Every phishing URL of the new hold-out is therefore on a domain that was first listed after
  everything a v1.2 model learns from;
- legitimate home pages and mixed pages: pages that Common Crawl fetched successfully in October
  2026 (`CC-MAIN-2026-43`), from 700 index blocks chosen at random. Training uses November;
- legitimate news articles: GDELT of 14 July and 10 November 2026.

Rules: no registered domain that occurs in the training split, the training additions of v1.1, the
validation split, the v1.1 hold-out or the older phishing file; a registered domain never carries
both labels; at most 3 phishing URLs per site; home pages only from sites that show at least 5
crawled pages; class ratio, share of bare URLs per class and share of news among legitimate deep
URLs copied from validation. Every training addition of v1.2 is chosen later and excludes its
registered domains.

How the two hold-outs compare (composition only; both have 12,000 rows in the same five strata:
3,357 bare and 1,075 deep phishing URLs, 6,111 crawled home pages, 1,277 news articles, 180 crawled
mixed pages; they share no registered domain and no URL):

| | Hold-out of v1.1 | Hold-out of v1.2 |
|---|---:|---:|
| Registered domains | 10,899 | 11,298 |
| Phishing on a raw IP address | 17 | 445 |
| Phishing on a user-content platform or shortener | 446 | 9 |
| Phishing on any other host | 3,969 | 3,978 |
| Phishing under `.top`, `.xyz`, `.cc`, `.shop` or `.vip` | 539 (12.2%) | 918 (20.7%) |
| Phishing on a domain of the Tranco top 1M | 13.0% | 1.0% |
| Legitimate URLs on a domain of the Tranco top 1M | 17.2% | 14.3% |
| Legitimate URLs with a subdomain other than `www` | 309 | 274 |
| Legitimate internationalised sites | 9 | 14 |
| Rows on a registered domain of the v1.0 test split | 1,203 | 462 |

The phishing part differs, and by construction. A platform such as `pages.dev` is a registered
domain that the older phishing file knows, so its tenants cannot enter the new set; what enters
instead is phishing on raw IP addresses, each of which is a "domain" nobody has listed before. Both
kinds are caught by every release (table in 14.1), so about a tenth of each set is decided before
the model is asked. Two limits stay from v1.1: the legitimate labels of crawled pages are presumed,
not verified, and pages on user-content platforms are absent from the legitimate part.

**The operating threshold of v1.2** (the one rule that changes, decision D-069). High risk starts
at the lowest calibrated probability at which all three hold: at most 1% of the legitimate URLs of
the validation split are flagged; legitimate validation URLs on domains outside the Tranco top 1M
are flagged no more often than by v1.0; and, new, at most 2% of the legitimate URLs of the long-tail
validation set are flagged. Medium likewise: 5% on validation, 10% on the long-tail set. If the new
guard and target 6 conflict, the guard wins and target 6 is reported as FAIL.

**The amendment to target 3** (decision D-072). The target first read "within 0.02 of the
validation split" and tested the absolute difference. That was the target v1.1 failed on its own
hold-out. On the new hold-out v1.1 no longer fails it (0.9462 against 0.9465, table below), and a
v1.2 that gained more than 0.02 would have failed it for being too good. It is now read as what it
is for: the hold-out may be no more than 0.02 below validation. The half that is demanding, at
least 0.015 above v1.1 (0.9612), was not touched. The change was made before any v1.2 model
existed, and after seeing the baseline, which is why it is written down here.

### 14.1 Baseline: v1.1 on every set (measured 2026-12-03, before any model change)

Command: `.venv\Scripts\python.exe -I scripts\freeze_baseline_v12.py` (exit 0). Full output:
`reports/v11_baseline_scorecard.json`; what the targets and tables need is frozen in
`tests/fixtures/v11_baseline.json` (totals, slices and the trade-off curve; no URL of the new
hold-out). Model 1.1, SHA-256 `ca4d9547...8dcb`, thresholds 0.7166 (High) and 0.4104 (Medium).

| Set | Rows | v1.1 result |
|---|---:|---|
| Legitimate sign-in set | 440 | 15 at High (3.41%), 12 at Medium, 413 at Low |
| Look-alike set | 118 | 118 caught |
| Hosted-phishing set | 78 | 78 caught |
| **Legitimate internationalised names** | 437 | **432 at High (98.86%)**, 5 at Medium, none at Low |
| **Blogspot country domains** | 40 | **21 caught (52.50%)**, 2 at Medium, 17 at Low |
| Challenge set | 76 | 70 correct |
| Validation split | 40,157 | PR-AUC 0.9465, ROC-AUC 0.9551, recall 75.70%, precision 97.80%, FPR 1.00% |
| Long-tail validation set (hold-out of v1.1) | 12,000 | PR-AUC 0.9208, ROC-AUC 0.9399, recall 75.25%, precision 91.34%, FPR 4.18% |
| Test split (third look) | 41,064 | PR-AUC 0.9512, ROC-AUC 0.9571, recall 75.38%, precision 98.14%, FPR 0.90% |
| **Fresh hold-out of v1.2** | 12,000 | PR-AUC 0.9462, ROC-AUC 0.9597, recall 83.21%, precision 91.86%, **FPR 4.32%** |

The internationalised names by alphabet (High / Medium / Low): accented Latin 105 / 5 / 0 of 110,
Cyrillic 106 of 106 at High, Chinese, Japanese and Korean 93 of 93, Hebrew 60 of 60, Thai 33 of 33,
Indian scripts 16 of 16, Armenian and Georgian 10 of 10, Greek 7 of 7, Arabic 2 of 2. The five that
are not High are accented Latin names with probabilities between 0.57 and 0.69. The Blogspot set:
of the 20 bare blog addresses 3 are caught, of the 20 with a page 18.

The two hold-outs slice by slice (model 1.1 at its threshold):

| Slice | Validation | Hold-out of v1.1 | Hold-out of v1.2 |
|---|---:|---:|---:|
| FPR, legitimate home pages | 0.81% (20,449) | 4.35% (6,111) | 4.63% (6,111) |
| FPR, legitimate news articles | 0.44% (4,273) | 1.25% (1,277) | 0.55% (1,277) |
| FPR, legitimate mixed pages | 11.26% (604, Mendeley) | 18.89% (180) | 20.56% (180) |
| FPR, legitimate URLs with a subdomain | 12.98% (932) | 37.54% (309) | 34.31% (274) |
| FPR, legitimate URLs on unranked domains | 0.73% (14,202) | 4.51% (6,268) | 4.61% (6,487) |
| Recall, bare phishing URLs | 69.77% (11,233) | 70.00% (3,357) | 80.04% (3,357) |
| Recall, deep phishing URLs | 94.22% (3,598) | 91.63% (1,075) | 93.12% (1,075) |
| Recall, phishing on an IP address | | 17 of 17 | 445 of 445 |
| Recall, phishing on a user-content platform or shortener | 5,821 of 5,829 | 446 of 446 | 9 of 9 |
| Recall, phishing on any other host | | 72.36% (3,969) | 81.30% (3,978) |
| ... of those, hosts without a subdomain | | 61.20% (2,536) | 73.16% (2,586) |

The trade-off of model 1.1 on the new hold-out, which target 4 will be read against: with at most
75 false alarms (1.0%) it catches 67.76% of the phishing URLs, with 151 (2.0%) 76.65%, with 189
(2.5%) 78.86%, with 227 (3.0%) 80.82%, and at its own threshold, with 327 (4.32%), 83.21%.

Reading:

- **The false-alarm problem is real and it is stable.** On pages of another crawl month, on
  domains that neither hold-out shares, v1.1 flags the same share of legitimate URLs: 4.32% against
  4.18%, home pages 4.63% against 4.35%, crawled mixed pages one in five, home pages on a subdomain
  one in three. This is the gap v1.2 has to close, and the new set measures it as the old one did.
- **The phishing part of the new hold-out is easier for v1.1**, and not only through its mix. On
  ordinary hosts (no IP address, no platform) v1.1 catches 81.30% where it caught 72.36%, on hosts
  without a subdomain 73.16% against 61.20%. The newer listings sit more often under endings that
  the model already distrusts (20.7% against 12.2% under `.top`, `.xyz`, `.cc`, `.shop` or `.vip`);
  whether that is the whole reason was not looked into, because it would mean reading rows of the
  new set. The consequence is that v1.1's PR-AUC on the new set, 0.9462,
  equals its validation PR-AUC: the target v1.1 failed on its own hold-out would pass here without
  any work. That is why target 3 asks for a gain over v1.1 and why its other half was amended. It
  also means that the recall numbers of the two hold-outs must not be compared with each other;
  each release is compared with the other release on the same set.
- **Internationalised names are worse than nine examples suggested.** 432 of 437 real home pages
  are called phishing, in every alphabet. The training data of v1.1 holds 115 phishing URLs and one
  legitimate URL with such a name.
- **Blogspot country domains** are caught when the address carries a page with tell-tale words and
  missed when it is a bare blog address (3 of 20).
- Not measured before v1.2 is final: anything row by row on the new hold-out. The baseline holds
  totals only. One slip: a composition script printed the six largest registered domains of each
  class of the new hold-out (twelve names). They were not used for anything.

## 15. v1.2: results

Model 1.2, SHA-256 `7a39565073087466a12567c950891ad1f2afc3061941908be16a15b437232e2f`, trained on
2026-12-03 in 257 s on 227,659 URLs (the training split, 1,970 sign-in additions of v1.1, 34,980
long-tail additions of v1.2). Same model family and settings as v1.1 (logistic regression on 50
features, the ending and character n-grams; C = 3 chosen by grouped cross-validation; sigmoid
calibration). High risk from a probability of 0.7637, Medium from 0.4543. All numbers below are in
`reports/v12_scorecard.md`, written by `phishguard evaluate`; the v1.1 column is the baseline of
section 14.1.

The fresh hold-out of v1.2 was scored by this model once (`reports/v12_holdout_uses.json`: one
entry, recipe `2f54bc2e...`), after every choice had been made and after it had been written down
that the one loop-back the brief allows would not be used (`docs/PROGRESS.md`, v1.2, Phase D).
Nothing that feeds the model was changed afterwards; a test recomputes the recipe from the tables
and fails if that stops being true.

### 15.1 The targets

| # | Target | v1.1 | v1.2 | Verdict |
|---|---|---|---|---|
| 1 | New hold-out, legitimate URLs flagged High: at most 2.5% | 4.32% (327 of 7,568) | 2.30% (174) | PASS |
| 2 | New hold-out, crawled legitimate home pages flagged High: at most 2.5% | 4.63% (283 of 6,111) | 2.65% (162) | **FAIL** |
| 3 | New hold-out PR-AUC: no more than 0.02 below validation and at least 0.015 above v1.1 | 0.9462 | 0.9569 (0.0120 above validation; 0.0107 above v1.1) | **FAIL** |
| 4 | New hold-out recall: at least 5 points above v1.1 at the same number of false alarms | 78.27% at 174 false alarms | 81.84% (+3.56 points) | **FAIL** |
| 5 | Validation false-positive rate: at most 1% | 1.00% | 0.72% | PASS |
| 6 | Validation recall: at least 74.35% | 75.70% | 73.71% | **FAIL** |
| 7 | Legitimate internationalised names flagged High: at most 10% | 98.86% (432 of 437) | 7.09% (31) | PASS |
| 8 | Look-alikes caught: at least 95% and at least 117 | 118 of 118 | 118 of 118 | PASS |
| 9 | Hosted phishing caught: no drop | 78 of 78 | 78 of 78 | PASS |
| 10 | Blogspot country-domain set caught: at least 95% | 52.50% (21 of 40) | 75.00% (30) | **FAIL** |
| 11 | Sign-in set at High at most 5%, at Medium or High at most 10% | 3.41% and 6.14% | 2.27% (10 of 440) and 5.23% (23) | PASS |
| 12 | All tests pass | 918 | 1,200 passed, none skipped | PASS |

Seven of twelve. The five failures, each as it is:

- **2 (home pages, 2.65% against 2.5%).** Ten pages too many out of 6,111. The threshold lets 2.00%
  of the legitimate long-tail validation URLs through to High; on the new hold-out the same
  threshold gives 2.30% overall and 2.65% on home pages. The limit of 2.5% was "2% plus two standard
  errors" (D-070), and the result landed 0.15 points outside it. v1.1 stood at 4.63%.
- **3 (PR-AUC, +0.0107 where +0.015 was asked).** The half that failed in v1.1 passes clearly (the
  hold-out is 0.0120 above validation, not below it). The half that asks for progress over v1.1 on
  the same set is missed by 0.004.
- **4 (recall at equal false alarms, +3.56 points where +5 was asked).** At v1.2's 174 false alarms
  v1.1 catches 78.27% and v1.2 81.84%. The gain is larger at a stricter point and smaller at a
  looser one (table in 15.3).
- **6 (validation recall, 73.71% against 74.35%).** Expected since Phase B and decided in advance
  (D-069): the long-tail limit sets the threshold, and the validation split then has 0.72% false
  alarms instead of 1.00%. At the threshold that the validation split alone would give (0.7212) the
  model has 74.82% recall at 0.96% false alarms, inside the standing limit; a regression test holds
  that (D-077).
- **10 (Blogspot country set, 30 of 40).** Every URL with a page is caught and half of the bare blog
  addresses. A bare blog address with a harmless name is read by its name (D-075).

Targets 3 and 4 were set at half of what a trial before the plan had shown (+0.030 and +9 points).
That trial's training pages were alphabetical neighbours of the pages it was judged on; with pages
from elsewhere the gain is about a third of the trial's. The targets were not changed when that
became clear in Phase B.

### 15.2 Every labelled set

| Set | Release | PR-AUC | ROC-AUC | Recall | Precision | FPR | Medium or High: recall / FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| Validation split (40,157) | v1.1 | 0.9465 | 0.9551 | 75.70% | 97.80% | 1.00% | 83.18% / 5.00% |
| | v1.2 | 0.9448 | 0.9534 | 73.71% | 98.35% | 0.72% | 81.74% / 3.77% |
| Long-tail validation set (12,000) | v1.1 | 0.9208 | 0.9399 | 75.25% | 91.34% | 4.18% | 86.51% / 13.39% |
| | v1.2 | 0.9471 | 0.9572 | 77.73% | 95.80% | 2.00% | 88.49% / 9.99% |
| Test split of v1.0, third look (41,064) | v1.1 | 0.9512 | 0.9571 | 75.38% | 98.14% | 0.90% | 83.54% / 4.54% |
| | v1.2 | 0.9484 | 0.9548 | 72.51% | 98.66% | 0.62% | 81.61% / 3.88% |
| **Fresh hold-out of v1.2 (12,000)** | v1.1 | 0.9462 | 0.9597 | 83.21% | 91.86% | 4.32% | 91.29% / 13.79% |
| | v1.2 | 0.9569 | 0.9660 | 81.84% | 95.42% | 2.30% | 91.02% / 10.02% |

How to read it:

- On the new hold-out v1.2 raises 174 false alarms where v1.1 raised 327, and catches 3,627 phishing
  URLs where v1.1 caught 3,688. At its own threshold it trades 61 catches for 153 fewer false
  alarms; at an equal number of false alarms it catches more (15.3).
- On the validation split and the test split, which hold famous sites and news as legitimate URLs,
  v1.2 is a little worse at an equal threshold rule: PR-AUC 0.0017 and 0.0028 lower. That is the
  price of the long-tail data and was held to at most 0.002 on validation when the data was sized
  (D-073). At an equal number of validation false alarms recall is 73.71% against 74.01%.
- The long-tail validation set is not a result: its legitimate rows set the thresholds and its
  phishing comes from the file that training now draws on.
- Risk levels on the new hold-out: of the legitimate URLs 89.98% are Low, 7.72% Medium and 2.30%
  High; of the phishing URLs 8.98% Low, 9.18% Medium and 81.84% High.

### 15.3 The new hold-out in detail

Recall at an equal number of false alarms (each release with its threshold moved until it flags that
many legitimate URLs):

| False alarms allowed | v1.1 | v1.2 | Gain |
|---|---:|---:|---:|
| 75 (1.0% of the legitimate URLs) | 67.76% | 73.06% | +5.30 |
| 151 (2.0%) | 76.65% | 80.14% | +3.49 |
| 174 (where v1.2 operates) | 78.27% | 81.88% | +3.61 |
| 189 (2.5%) | 78.86% | 82.33% | +3.47 |
| 227 (3.0%) | 80.82% | 83.37% | +2.55 |

(The line for 174 shows the most v1.2 can catch with 174 false alarms, 81.88%; its threshold catches
81.84%, the number in the target table.)

Slices:

| Slice | v1.1 | v1.2 |
|---|---:|---:|
| Legitimate home pages flagged (6,111) | 4.63% | 2.65% |
| Legitimate URLs with a subdomain flagged (274) | 34.31% | 15.69% |
| Legitimate deep pages of crawled sites flagged (180) | 20.56% | 5.56% |
| Legitimate news articles flagged (1,277) | 0.55% | 0.16% |
| Legitimate URLs on Tranco-ranked domains flagged (1,081) | 2.59% | 1.39% |
| Legitimate URLs on unranked domains flagged (6,487) | 4.61% | 2.45% |
| Phishing caught, bare URLs (3,357) | 80.04% | 78.88% |
| Phishing caught, URLs with a path or query (1,075) | 93.12% | 91.07% |
| Phishing caught, on unranked domains (4,388) | 83.27% | 81.95% |

Row by row, each release at its own threshold (the verdicts of model 1.1 were frozen in Phase C,
before v1.2 changed how any URL is read):

| | v1.1 | v1.2 | repaired | kept | new |
|---|---:|---:|---:|---:|---:|
| False alarms | 327 | 174 | 168 | 159 | 15 |
| Misses | 744 | 805 | 65 | 679 | 126 |

More than half of v1.1's false alarms are gone and 15 new ones appeared. On the phishing side 126
URLs that v1.1 caught are now missed and 65 that it missed are caught: the stricter threshold costs
more than the new training data wins back at that threshold.

Error analysis of v1.2 on the new hold-out (`reports/v12_scorecard.md` lists the 25 most confident
errors of each kind; all were read):

- **False alarms (174).** 119 are bare domains whose name or ending the model distrusts, 39 home
  pages on a subdomain, 7 deep pages, 5 pages with a sign-in or account word, 4 others. Of the 25
  most confident, 11 are bare domains whose name is a number or a number with a word, under `.vip`,
  `.cn` or `.cyou` (`168bigbet.vip`, `70361.cn`), and two more are the `m.` hosts of such domains.
  Their "legitimate" label means that a crawler fetched the page and no phishing list used here
  knows the domain; whether a user should be warned about them is not something this data can say.
  Most of the others are hosts with a subdomain (`link.`, `game.`, `ci.`, `tg.`, `verify.`), among
  them one long service host name.
- **Misses (805).** 628 are bare, ordinary-looking domains without a subdomain
  (`adventureroseville.org`, `annafalcini.co.uk`): the address holds no sign. 96 are deep URLs on
  such domains and 81 bare hosts with a subdomain. The three most confident misses are pages on
  `graph.org` with short paths of one pattern, as a publishing platform has them; the hosting list
  does not have that domain. That was found on the hold-out and is therefore left for the next
  release.
- The largest phishing domain of the set is `framer.ai` (7 of 4,432 rows); leaving it out changes
  recall by 0.03 points.

### 15.4 Targeted sets and challenge set

| Set | Rows | v1.1: High / Medium / Low | v1.2: High / Medium / Low |
|---|---:|---:|---:|
| Legitimate sign-in pages | 440 | 15 / 12 / 413 | 10 / 13 / 417 |
| Look-alike and brand-trick phishing | 118 | 118 / 0 / 0 | 118 / 0 / 0 |
| Phishing on hosting platforms | 78 | 78 / 0 / 0 | 78 / 0 / 0 |
| Legitimate sites with internationalised names | 437 | 432 / 5 / 0 | 31 / 59 / 347 |
| Phishing on Blogspot country domains | 40 | 21 / 2 / 17 | 30 / 8 / 2 |

Challenge set: 70 of 76, as v1.1, with the same six misses (three shared-document links with long
identifiers, a store page on a brand subdomain, two own pages of link shorteners).

Internationalised names by alphabet, at High / Medium / Low in the last trial of Phase C, which has
the thresholds and totals of the saved model: accented Latin 5 / 23 / 82, Cyrillic 6 / 14 / 86, East
Asian 18 / 19 / 56, Hebrew 0 / 3 / 57, South-East Asian 1 / 0 / 32, Indic 0 / 0 / 16, Georgian and
Armenian 0 / 0 / 10, Greek 0 / 0 / 7, Arabic 1 / 0 / 1. Most of the 31 at High sit under endings that
the model distrusts for any site (`.site`, `.xyz`, `.top`, `.online`, `.club`, `.shop`, `.biz`). The
count on this set moved by about 20 between trials that differed in nothing concerning it, so it
is "inside the limit", not "seven percent".

### 15.5 What v1.2 is, in one paragraph

A user who pastes the address of an ordinary small site gets a High warning about half as often as
with v1.1 (2.30% against 4.32% on sites the model has never seen; 2.65% against 4.63% for home
pages), and a site with a name in another alphabet is no longer called phishing for its alphabet
(7% against 99%). The price at the chosen threshold is 1.4 points of recall on new phishing (81.84%
against 83.21%) and 2 points on the validation split. At an equal false-alarm rate v1.2 catches 2.5
to 5 points more phishing than v1.1 on the new hold-out. Three of the four hold-out targets ask for
more than that and are missed, by 0.15 points of false alarms on home pages, 0.004 of PR-AUC and
1.4 points of recall. The remaining false alarms are small sites under distrusted endings and hosts
with a subdomain; the remaining misses are phishing pages on ordinary-looking domains, which a
detector that reads only the address cannot see.

## 16. v1.2: the explanations after Phase E

The model was not touched in Phase E; the recipe test of section 15 still passes. What changed is
what the reasons say about the two kinds of address that v1.2 reads differently.

- **A name in another alphabet is stated as a fact.** v1.1 told every such host that it "uses
  punycode, which can disguise look-alike characters". Now the reason names the alphabet and the
  name as written, and says in words which way the model counts it: "The host name is written with
  accented letters ('fäaschtbänkler.ch'), which counts as a sign of phishing here". The fact is
  listed only when it is among the strongest reasons; it is no longer a red flag that is always
  shown.
- **A name that mixes alphabets is called that**, and so is a name written in Latin look-alike
  letters under a Latin ending: "A name in the host mixes letters of two alphabets
  ('xn--pypal-4ve.com' shows as 'pаypal.com'), which is how look-alike addresses are made". This one
  is always listed when it raises the risk. The model has no weight of its own for it (no training
  row is of that kind, D-076): the sentence states the fact and carries the small weight that the
  model gives any name in another alphabet. What makes such an address High is the brand feature.
- **Text shown as it is sent comes with its written form.** The n-grams read the wire spelling, so
  a quoted piece can be `xn--80aswg`; the reason then adds "(сайт.рф is sent as
  xn--80aswg.xn--p1ai; the model compares the text as sent)". Endings and the popularity sentence
  show the written form too ('.рф', "сайт.рф is not among the ... most widely used sites").
- **Hyphens and digits are those of the name.** "The host name contains 1 hyphen(s)" for
  `опытный-адвокат.москва` is now true; until v1.1 the hyphens and digits of the encoding were
  folded into the punycode reason. The randomness of the host stays inside the reason about the
  name, because its sentences speak of Latin letters.
- **Non-ASCII text after the host** is called that, without "which can imitate ordinary letters":
  since Phase C the feature no longer covers the host.
- **A Blogspot country blog** is told which address was typed and which was read: "Hosted on a
  platform where anyone can publish pages (blogspot.cz, read here as the same address on
  blogspot.com)". Quoted text in its other reasons is from the address as read.

`scripts/reasons_examples.py` writes the reasons of 61 fixed URLs to `reports/reasons_examples.md`:
the eight URLs of the v1.1 Definition of Done, the three of v1.2 and ten of each of the five
targeted sets (every n-th row). Its two automatic checks: no URL with two shown reasons about the
same fact (0 of 61), no sentence against its arrow (0 of 61). The 23 below were read one by one.

Remarks from reading them:

1. `xn--pypal-4ve.com`: the brand reason says "one typing error away from a well-known brand". That
   is true of the name as sent (`pypal`) and not the real mechanism, which the last reason states
   (two alphabets). Both features fire; the sentence follows the one with the larger weight.
2. A Thai name gets "Its longest word is short (4 characters)": the count stops at vowel and tone
   marks. The feature value is part of the released model and was left alone.
3. A name whose text matches both ways gets two quotes, each with the note about its written form.
   Repetitive, and each line can be read on its own.
4. "..., which counts as a sign of phishing here" after "written with accented letters" reads
   harder than the +0.38 it stands for; the verdict of that address is Low. The wording is the
   fixed phrase for any fact that the model counts against an address.
5. The two bare blog addresses of the Blogspot sample are Medium, not High: the platform reason
   (+3.12) and the name read as an ordinary site (-2.44, -3.40) nearly cancel (D-075).

Whether a reader understands these sentences was not tested with a reader.

### The three URLs of the Definition of Done of v1.2

`hxxps://xn--80aswg[.]xn--p1ai/` -> **legitimate**, Low risk, probability 0.3552

    [+] +1.53  The address ends in '.рф' (sent as '.xn--p1ai'), an ending that leans towards phishing in the training data
    [-] -0.56  The text 'xn--80aswg' resembles legitimate addresses in the training data (сайт.рф is sent as xn--80aswg.xn--p1ai; the model compares the text as sent)
    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.42  Not hosted on a platform where anyone can publish pages
    [-] -0.40  The host name is short (7 characters)

`hxxps://xn--pypal-4ve[.]com/signin` -> **phishing**, High risk, probability 0.9977

    [+] +4.83  A name in the host is one typing error away from a well-known brand
    [+] +1.58  Contains the sign-in or account word 'signin', on an address that is not known to belong to a widely used site
    [+] +1.03  The part after the host uses a wide mix of characters
    [-] -0.88  The text '-pypal-4ve.com/signin' resembles legitimate addresses in the training data (pаypal.com is sent as xn--pypal-4ve.com; the model compares the text as sent)
    [+] +0.54  A name in the host mixes letters of two alphabets ('xn--pypal-4ve.com' shows as 'pаypal.com'), which is how look-alike addresses are made

`hxxps://secure-update-acc[.]blogspot[.]cz/login` -> **phishing**, High risk, probability 0.9995

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.cz, read here as the same address on blogspot.com); its popularity is not counted
    [-] -2.78  The text 'blogspot.com/login' resembles legitimate addresses in the training data
    [+] +2.27  Contains 3 sign-in or account words ('secure', 'update', 'login'), on an address that is not known to belong to a widely used site
    [+] +2.00  The text 'secure-update-acc.' resembles phishing addresses in the training data
    [+] +1.38  The host name contains 2 hyphen(s)

### Legitimate sites with internationalised names (`tests/fixtures/legit_idn.csv`)

`hxxp://xn----8sbahj1alsige0bj9ic[.]xn--80adxhks/` -> **legitimate**, Low risk, probability 0.1953

    [+] +0.97  The host name contains 1 hyphen(s)
    [-] -0.90  The text '8sbahj1alsige0bj9ic.xn--80adxhks' resembles legitimate addresses in the training data (опытный-адвокат.москва is sent as xn----8sbahj1alsige0bj9ic.xn--80adxhks; the model compares the text as sent)
    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.42  Not hosted on a platform where anyone can publish pages
    [-] -0.34  Has no subdomain

`hxxp://xn--gartenunser-dbling-p3b[.]info/` -> **legitimate**, Medium risk, probability 0.6313

    [-] -1.06  The text 'gartenunser-dbling-p3b' resembles legitimate addresses in the training data (gartenunser-döbling.info is sent as xn--gartenunser-dbling-p3b.info; the model compares the text as sent)
    [+] +0.97  The host name contains 1 hyphen(s)
    [-] -0.56  Nothing follows the host name (no path)
    [+] +0.45  The text 'xn--gartenunser' resembles phishing addresses in the training data (gartenunser-döbling.info is sent as xn--gartenunser-dbling-p3b.info; the model compares the text as sent)
    [-] -0.42  Not hosted on a platform where anyone can publish pages

`hxxps://www[.]xn--12cfj9ezb8h6b1e[.]xn--o3cw4h/` -> **legitimate**, Low risk, probability 0.1874

    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.53  Its longest word is short (4 characters)
    [-] -0.42  Not hosted on a platform where anyone can publish pages
    [+] +0.34  The text 'xn--12cfj9ezb8h6b1e' resembles phishing addresses in the training data (ครูแบงก์.ไทย is sent as xn--12cfj9ezb8h6b1e.xn--o3cw4h; the model compares the text as sent)
    [-] -0.34  Has no subdomain

`hxxps://www[.]xn--faschtbnkler-gcbg[.]ch/` -> **legitimate**, Low risk, probability 0.0477

    [-] -2.92  The address ends in '.ch', an ending that leans towards legitimate sites in the training data
    [-] -0.58  The text 'xn--faschtbnkler' resembles legitimate addresses in the training data (fäaschtbänkler.ch is sent as xn--faschtbnkler-gcbg.ch; the model compares the text as sent)
    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.42  Not hosted on a platform where anyone can publish pages
    [+] +0.38  The host name is written with accented letters ('fäaschtbänkler.ch'), which counts as a sign of phishing here

`hxxps://xn-----7kcbab1abvc5agjt7t[.]xn--80adxhks/` -> **legitimate**, Low risk, probability 0.2152

    [-] -1.42  The text 'xn-----7kcbab1abvc5agjt7t.xn--80adxhks' resembles legitimate addresses in the training data (мебель-на-заказ.москва is sent as xn-----7kcbab1abvc5agjt7t.xn--80adxhks; the model compares the text as sent)
    [+] +1.38  The host name contains 2 hyphen(s)
    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.45  Its longest word is short (6 characters)
    [-] -0.42  Not hosted on a platform where anyone can publish pages

`hxxps://xn--4dbclbpca4j[.]xn--4dbrk0ce/` -> **legitimate**, Low risk, probability 0.2777

    [-] -0.56  Nothing follows the host name (no path)
    [+] +0.44  The text 'xn--4dbclbpca4j' resembles phishing addresses in the training data (איירובוט.ישראל is sent as xn--4dbclbpca4j.xn--4dbrk0ce; the model compares the text as sent)
    [-] -0.42  Not hosted on a platform where anyone can publish pages
    [-] -0.34  Has no subdomain
    [-] -0.27  Contains no digits

`hxxps://xn--80ahcbbelfmpoap4a6a4c[.]xn--90ais/` -> **legitimate**, Low risk, probability 0.2927

    [-] -0.59  The text 'xn--80ahcbbelfmpoap4a6a4c.xn-' resembles legitimate addresses in the training data (ценникодержатели.бел is sent as xn--80ahcbbelfmpoap4a6a4c.xn--90ais; the model compares the text as sent)
    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.42  Not hosted on a platform where anyone can publish pages
    [+] +0.39  Contains a long unbroken string of 16 letters or digits
    [-] -0.34  Has no subdomain

`hxxps://xn--c1aejaoeo2c6f[.]xn--c1avg/` -> **legitimate**, Low risk, probability 0.4020

    [+] +0.64  The text 'xn--c1aejaoeo2c6f' resembles phishing addresses in the training data (гемофилия.орг is sent as xn--c1aejaoeo2c6f.xn--c1avg; the model compares the text as sent)
    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.42  Not hosted on a platform where anyone can publish pages
    [-] -0.34  The text 'c6f.xn-' resembles legitimate addresses in the training data (гемофилия.орг is sent as xn--c1aejaoeo2c6f.xn--c1avg; the model compares the text as sent)
    [-] -0.34  Has no subdomain

`hxxps://xn--jebscf[.]xn--4dbrk0ce/` -> **legitimate**, Low risk, probability 0.1304

    [-] -0.78  The text 'jebscf.xn--4dbrk0ce' resembles legitimate addresses in the training data (מרקש.ישראל is sent as xn--jebscf.xn--4dbrk0ce; the model compares the text as sent)
    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.42  Not hosted on a platform where anyone can publish pages
    [-] -0.34  Has no subdomain
    [-] -0.29  Its longest word is short (5 characters)

`hxxps://xn--schneebar-hrhausen-n3b[.]ch/` -> **legitimate**, Low risk, probability 0.0613

    [-] -2.92  The address ends in '.ch', an ending that leans towards legitimate sites in the training data
    [+] +0.97  The host name contains 1 hyphen(s)
    [-] -0.79  The text 'schneebar-hrhausen-n3b' resembles legitimate addresses in the training data (schneebar-hörhausen.ch is sent as xn--schneebar-hrhausen-n3b.ch; the model compares the text as sent)
    [-] -0.56  Nothing follows the host name (no path)
    [-] -0.42  Not hosted on a platform where anyone can publish pages

### Phishing on Blogspot country domains (`tests/fixtures/blogspot_country.csv`)

`hxxps://zimtorkalen[.]blogspot[.]ca/` -> **legitimate**, Medium risk, probability 0.7512

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.ca, read here as the same address on blogspot.com); its popularity is not counted
    [-] -2.44  The text 'zimtorkalen.blogspot.com' resembles legitimate addresses in the training data
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.70  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.56  Nothing follows the host name (no path)

`hxxps://ordevanik[.]blogspot[.]dk/` -> **legitimate**, Medium risk, probability 0.4847

    [-] -3.40  The text 'ordevanik.blogspot.com' resembles legitimate addresses in the training data
    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.dk, read here as the same address on blogspot.com); its popularity is not counted
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.70  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.56  Nothing follows the host name (no path)

`hxxps://account-review-7731[.]blogspot[.]in/` -> **phishing**, High risk, probability 0.9976

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.in, read here as the same address on blogspot.com); its popularity is not counted
    [+] +2.30  Contains the sign-in or account word 'account', on an address that is not known to belong to a widely used site
    [-] -2.25  The text 'blogspot.com' resembles legitimate addresses in the training data
    [+] +1.38  The host name contains 2 hyphen(s)
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain

`hxxps://webmail-quota-upgrade[.]blogspot[.]it/` -> **phishing**, High risk, probability 0.9856

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.it, read here as the same address on blogspot.com); its popularity is not counted
    [+] +2.30  The text 'webmail-quota-upgrade' resembles phishing addresses in the training data
    [-] -1.59  The text 'upgrade.blogspot.com' resembles legitimate addresses in the training data
    [+] +1.38  The host name contains 2 hyphen(s)
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain

`hxxps://minside-innlogging[.]blogspot[.]no/` -> **phishing**, High risk, probability 0.7651

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.no, read here as the same address on blogspot.com); its popularity is not counted
    [-] -3.00  The text 'minside-innlogging.blogspot.com' resembles legitimate addresses in the training data
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [+] +0.97  The host name contains 1 hyphen(s)
    [-] -0.70  The address ends in '.com', an ending that leans towards legitimate sites in the training data

`hxxps://netflix-ananeosi[.]blogspot[.]gr/p/billing[.]html` -> **phishing**, High risk, probability 0.9999

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.gr, read here as the same address on blogspot.com); its popularity is not counted
    [+] +2.90  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [-] -2.39  The text 'ananeosi.blogspot.com/p/billing' resembles legitimate addresses in the training data
    [+] +1.75  The part after the host uses a wide mix of characters
    [+] +1.58  Contains the sign-in or account word 'billing', on an address that is not known to belong to a widely used site

`hxxps://hsbc-ebanking-alert[.]blogspot[.]hk/p/verify[.]html` -> **phishing**, High risk, probability 1.0000

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.hk, read here as the same address on blogspot.com); its popularity is not counted
    [+] +2.90  A well-known brand name appears in the subdomain, but the site belongs to a different domain
    [+] +1.86  The part after the host uses a wide mix of characters
    [-] -1.83  The text 'blogspot.com' resembles legitimate addresses in the training data
    [+] +1.78  Contains 2 sign-in or account words ('banking', 'verify'), on an address that is not known to belong to a widely used site

`hxxps://sars-efiling-update[.]blogspot[.]co[.]za/p/login[.]html` -> **phishing**, High risk, probability 0.9988

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.co.za, read here as the same address on blogspot.com); its popularity is not counted
    [-] -2.27  The text 'sars-efiling-update.blogspot.com/p/login' resembles legitimate addresses in the training data
    [+] +1.83  The part after the host uses a wide mix of characters
    [+] +1.78  Contains 2 sign-in or account words ('update', 'login'), on an address that is not known to belong to a widely used site
    [+] +1.38  The host name contains 2 hyphen(s)

`hxxps://bca-klik-verifikasi[.]blogspot[.]co[.]id/p/masuk[.]html` -> **phishing**, High risk, probability 0.9983

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.co.id, read here as the same address on blogspot.com); its popularity is not counted
    [-] -1.93  The text 'blogspot.com' resembles legitimate addresses in the training data
    [+] +1.83  The part after the host uses a wide mix of characters
    [+] +1.38  The host name contains 2 hyphen(s)
    [+] +1.32  The text 'k-verifikasi.' resembles phishing addresses in the training data

`hxxps://gosuslugi-vhod[.]blogspot[.]ru/p/vhod[.]html` -> **phishing**, High risk, probability 0.9846

    [+] +3.12  Hosted on a platform where anyone can publish pages (blogspot.ru, read here as the same address on blogspot.com); its popularity is not counted
    [-] -2.47  The text 'gosuslugi-vhod.blogspot.com/p/vhod' resembles legitimate addresses in the training data
    [+] +1.82  The part after the host uses a wide mix of characters
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [+] +0.97  The host name contains 1 hyphen(s)

## 17. v1.3: evaluation plan (frozen on 2026-12-03, before any model change)

v1.2 failed five of its twelve targets. v1.3 takes up the six items that the v1.2 handoff listed
(`docs/BRIEF_V1_3.md`). This section says how it is judged. It was written, and every set below was
built and frozen, before anything that feeds the model was touched (`docs/PROGRESS.md`, v1.3
Phase A). The hold-out of v1.2 is called **H12** here: it was scored and its errors were read in
v1.2, so it is validation data now and no number on it is a first look any more.

**Roles of the data**

| Set | Rows | Role in v1.3 |
|---|---:|---|
| train, with the additions of v1.1, v1.2 and v1.3 | 227,659 + additions | fitting |
| validation split (V) | 40,157 | tuning, calibration, the thresholds |
| long-tail validation set (L): the hold-out of v1.1, `data/processed/holdout.csv` | 12,000 | tuning, the long-tail guard of the thresholds |
| second long-tail validation set (H12): the hold-out of v1.2, `data/processed/holdout_v12.csv` | 12,000 | tuning, the long-tail guard, the numbers behind targets 3 to 5; never fitted on |
| v1.0 test split | 41,064 | reported for continuity, labelled "fourth look"; nothing is tuned on it |
| fresh hold-out of v1.3, `data/processed/holdout_v13.csv` | 12,000 | scored once, at the end of Phase D |
| `legit_signin.csv`, `lookalike_tricks.csv`, `hosted_phishing.csv`, `legit_idn.csv`, `blogspot_country.csv`, `challenge_urls.csv` | 440, 118, 78, 437, 40, 76 | unchanged |
| `tests/fixtures/tenant_names.csv` (new) | 80 | invented phishing-style addresses of tenants on 20 user-content platforms that the list of v1.2 knows: 40 bare with a name without meaning, 20 bare with tell-tale words, 20 with a sign-in page |
| `tests/fixtures/lookalike_unlisted.csv` (new) | 128 | invented look-alikes of 41 well-known names that are on no brand list, each bare and with a sign-in path: a foreign letter (28), a digit for a letter (24), two letters for one (20), one typing error (40), and made-up names with one foreign letter (16) |

The targeted sets and the challenge set are never used for fitting or for choosing a number.

**The targets.** "Flagged High" is the risk level High, the label `phishing`. "Caught" is the label
`phishing`. The limits were fixed before model 1.2 was scored on any new set (decision D-080); the
table code is `scorecard_v13.targets`, with a test for every limit.

| # | Target | Limit |
|---|---|---|
| 1 | New hold-out: legitimate URLs flagged High | at most the long-tail limit of the model plus 0.5 points (2.5% while the limit is 2%) |
| 2 | New hold-out: crawled legitimate home pages flagged High | the same number (target 2 of v1.2, retried) |
| 3 | New hold-out: PR-AUC | no more than 0.02 below the validation split, and above v1.2 by at least half of what the final model gains on H12 (never below 0) |
| 4 | New hold-out: recall at an equal number of false alarms | above v1.2 by at least half of the gain, in points, on H12 (never below 0) |
| 5 | New hold-out: legitimate URLs on a host with a subdomain flagged High | below v1.2 by at least half of the reduction, in points, on H12 (never above v1.2) |
| 6 | Validation split: FPR at the operating threshold | at most 1% |
| 7 | Validation split: recall at the operating threshold | at least 74.35% (2 points below v1.0) |
| 8 | Legitimate sign-in set flagged High; Medium or High | at most 5%; at most 10% |
| 9 | Look-alike set caught | at least 95% and at least 117 of 118 |
| 10 | Hosted-phishing set caught | no drop: 78 of 78 |
| 11 | Legitimate internationalised names flagged High | at most 10% |
| 12 | Blogspot country set | at least 29 of the 30 URLs with a page or tell-tale words caught; none of the 10 bare addresses with a name without meaning at Low |
| 13 | Tenant set | URLs with a page or a tell-tale name caught: at least 95%; bare addresses with a name without meaning at Medium or High: at least 95% |
| 14 | Look-alikes of names on no brand list caught | at least 90% |
| 15 | Hosting list against the newer phishing file | of the registered domains in the top 100,000 with at least five phishing hosts in that file, at least 90% recognised as a platform (a domain counts when at least half of those hosts are read as user content) |
| 16 | The long-tail limit | a table of options on validation data, and the model built with the limit that the rule of the brief chooses |
| 17 | Existing tests | all pass; a changed expectation is listed with its reason |

Why half of H12 for targets 3 to 5: the choices of v1.3 are tuned by looking at H12, so what the
final model shows there is the optimistic estimate of its gain, and the hold-out is asked for half
of it. The three numbers follow from the scorecard (the model on H12 against the frozen curve and
slices of model 1.2 on H12) and are written down before the hold-out is scored. Target 12 replaces
target 10 of v1.2, which asked for something the training data does not support (decision D-081).

**The fresh hold-out of v1.3.** The recipe of both earlier hold-outs (`holdout.build_holdout`), from
material that nothing else uses:

- phishing: the newer link file of Phishing.Database at the pinned commit, restricted to registered
  domains that no table uses and that the older file does not list. This is the list H12's phishing
  came from; 16,559 of its links on 13,699 domains were left. There is no newer public snapshot
  (the repository's last commit is still that of 2 October 2026);
- legitimate home pages and mixed pages: pages that Common Crawl fetched successfully in September
  2026 (`CC-MAIN-2026-39`), from 800 index blocks chosen at random. Training uses November and
  August, H12 used October;
- legitimate news articles: GDELT of 21 April, 16 June, 18 August, 22 September, 13 October and
  24 November 2026. Two days were planned; they gave 610 articles on unused domains where 1,277 are
  needed, so four more Tuesdays were added before the set was frozen.

Rules: no registered domain that occurs in any existing table (the three splits, both sets of
training additions, both earlier hold-outs), in a targeted set or the challenge set of v1.1 and
v1.2, or in the older phishing file; a registered domain never carries both labels; at most 3
phishing URLs per site; home pages only from sites that show at least 5 crawled pages; class
ratio, share of bare URLs per class and share of news among legitimate deep URLs copied from the
validation split. Every training addition of v1.3 is chosen later and excludes its registered
domains.

What it is not: later in time than the validation data. Its phishing half is a second draw from
the list of H12's phishing (other registered domains, the same months), so a campaign can have
domains in both sets. No phishing of that list is trained on, only legitimate rows of H12 take
part in a threshold, and targets 3 to 5 ask for half. As in v1.2, the legitimate labels of crawled
pages are presumed, and a platform that an earlier table or the older phishing file knows cannot
occur in either class: the hold-out says little about items 1 and 2 of the scope.

**The operating threshold of v1.3.** The three limits of v1.2, the third measured on both
long-tail validation sets together (L and H12, 15,136 legitimate URLs; decision D-082). The limit
itself, `config.LONG_TAIL_FPR`, is the subject of item 5: a table of options with the final model,
and a rule of choice that was written before any v1.3 model existed (section 4 of the brief).

### 17.1 Baseline: v1.2 on every set (measured 2026-12-03, before any model change)

Command: `.venv\Scripts\python.exe -I scripts\freeze_baseline_v13.py` (exit 0). Full output:
`reports/v12_baseline_scorecard.json`; what the targets and tables need is frozen in
`tests/fixtures/v12_baseline.json` (totals, slices and two trade-off curves; no URL of the new
hold-out, no domain of the newer phishing file). Model 1.2, SHA-256 `7a395650...2e2f`, thresholds
0.7637 (High) and 0.4543 (Medium). Its verdicts on the new hold-out row by row, without a URL, are
in `tests/fixtures/v12_baseline_scores.csv`.

| Set | Rows | v1.2 result |
|---|---:|---|
| Legitimate sign-in set | 440 | 10 at High (2.27%), 13 at Medium, 417 at Low |
| Look-alike set | 118 | 118 caught |
| Hosted-phishing set | 78 | 78 caught |
| Legitimate internationalised names | 437 | 31 at High (7.09%), 59 at Medium, 347 at Low |
| Blogspot country domains | 40 | 30 caught; with a page or tell-tale words 30 of 30; bare with a name without meaning 0 High, 8 Medium, **2 Low** |
| **Tenant set (new)** | 80 | with a page or a tell-tale name 40 of 40 caught; bare with a name without meaning 36 High, 1 Medium, **3 Low** (92.5% not Low) |
| **Look-alikes on no brand list (new)** | 128 | **49 caught (38.28%)**, 29 at Medium, 50 at Low |
| Challenge set | 76 | 70 correct |
| Validation split | 40,157 | PR-AUC 0.9448, ROC-AUC 0.9534, recall 73.71%, precision 98.35%, FPR 0.72% |
| Long-tail validation set (L) | 12,000 | PR-AUC 0.9471, ROC-AUC 0.9572, recall 77.73%, precision 95.80%, FPR 2.00% |
| Second long-tail validation set (H12) | 12,000 | PR-AUC 0.9569, ROC-AUC 0.9660, recall 81.84%, precision 95.42%, FPR 2.30% |
| Test split (fourth look) | 41,064 | PR-AUC 0.9484, ROC-AUC 0.9548, recall 72.51%, precision 98.66%, FPR 0.62% |
| **Fresh hold-out of v1.3** | 12,000 | PR-AUC 0.9486, ROC-AUC 0.9612, recall 81.72%, precision 93.98%, **FPR 3.07%** (232 of 7,568) |
| **Hosting list against the newer phishing file** | 133 domains | **104 recognised (78.2%)**; 8,669 of their 9,799 hosts |

The unlisted look-alikes by kind (High / Medium / Low): a foreign letter 11 / 8 / 9 of 28, a digit
for a letter 8 / 7 / 9 of 24, two letters for one 4 / 5 / 11 of 20, one typing error 13 / 7 / 20 of
40, made-up names with a foreign letter 13 / 2 / 1 of 16. Of the 64 bare look-alike addresses 6 are
caught, of the 64 with a sign-in path 43: what is caught today is caught for its path or its ending,
not for the trick.

The three sets built by the hold-out recipe, slice by slice (model 1.2 at its threshold):

| Slice | L (November) | H12 (October) | New hold-out (September) |
|---|---:|---:|---:|
| FPR, all legitimate URLs (7,568) | 2.00% | 2.30% | 3.07% |
| FPR, legitimate home pages (6,111) | 2.32% | 2.65% | 3.55% |
| FPR, legitimate news articles (1,277) | 0.16% | 0.16% | 0.55% |
| FPR, legitimate mixed pages (180) | 3.89% | 5.56% | 4.44% |
| FPR, legitimate URLs with a subdomain | 17.48% (309) | 15.69% (274) | 18.63% (322) |
| FPR, legitimate URLs on domains of the Tranco top 1M | 0.85% (1,300) | 1.39% (1,081) | 3.35% (924) |
| FPR, legitimate URLs on unranked domains | 2.23% (6,268) | 2.45% (6,487) | 3.03% (6,644) |
| Recall, bare phishing URLs (3,357) | 73.61% | 78.88% | 77.75% |
| Recall, deep phishing URLs (1,075) | 90.60% | 91.07% | 94.14% |
| Recall with at most 151 false alarms (2.0%) | 77.73% | 80.14% | 77.59% |
| Recall with at most 174 false alarms | | 81.88% | 78.72% |
| Recall with at most 189 false alarms (2.5%) | | 82.33% | 79.47% |

The trade-off of model 1.2 on the new hold-out, which target 4 will be read against: with at most
75 false alarms (1.0%) it catches 69.49% of the phishing URLs, with 151 (2.0%) 77.59%, with 189
(2.5%) 79.47%, with 227 (3.0%) 81.57%, and at its own threshold, with 232 (3.07%), 81.72%.

Reading:

- **Model 1.2 does not keep its false-alarm promise on the new set.** Its threshold was set so that
  2.00% of L's legitimate URLs are flagged. On H12 that became 2.30%, on the new hold-out it is
  3.07% (home pages 3.55%). Model 1.2 would fail targets 1 and 2 of v1.3 by a wide margin; v1.3
  starts from there.
- **The phishing halves of H12 and the new hold-out behave alike**, as two draws from one list
  should: recall 81.84% and 81.72% at the model's threshold. The difference between the two sets
  is in the legitimate half.
- **What differs in the legitimate half** (aggregates only, `scratch\tools\v13_holdout_composition.py`;
  no row was read). Of the 6,291 crawled legitimate pages, 9.03% lie under endings that the training
  data holds mostly as phishing (H12 7.73%, L 6.90%), and model 1.2 flags 23.4% of those (H12
  16.5%, L 18.9%): 133 of its 225 false alarms on crawled pages. `.com` holds 41.6% of the pages
  (H12 45.5%, L 50.5%). Under other endings and without a subdomain the three sets are close
  (0.92%, 0.84%, 0.53% flagged). So the September sample holds more of the sites the model
  distrusts for their ending, and the limit set on one sample does not carry to another. Two causes
  are possible and were not separated: index blocks are runs of alphabetical neighbours, so a
  sample of 800 blocks is a sample of clusters; and every new hold-out is drawn from sites that no
  earlier table took, which thins out large sites.
- **Because of that number one choice was made**: Phase B also reads pages of a second crawl
  month (August) for training, and decides on H12 whether they help (decision D-084). September
  stays out of training and no row of the new hold-out was read.
- **The unlisted look-alikes are the largest gap of a targeted set**: 49 of 128. A bare look-alike
  of a name that is not on the brand list is mostly Low or Medium today.
- **Tenant names**: every address with a page or a tell-tale name is caught already; of the bare
  addresses with a meaningless name five are Low (2 of 10 on Blogspot country domains; 3 of 40 in
  the new set, one on `blogspot.com` and two on `tumblr.com`). Those are the two platforms of which
  the training data holds many legitimate tenants: 127 of its 650 bare Blogspot addresses and 56 of
  its 70 bare Tumblr addresses are legitimate.
- Not measured before v1.3 is final: anything row by row on the new hold-out, and which domains
  the hosting list does not recognise in the newer phishing file.

## 18. v1.3: results

Model 1.3, SHA-256 `459f814752cf091a0144d91423b4ae9de659adadfed6273d45e676ca2f0e1c7c`, trained on
2026-12-03 in 240 s on the 227,659 URLs that model 1.2 was trained on: v1.3 adds no training row
(section 18.6). Same model family and settings (logistic regression on 50 features, the ending and
character n-grams; C = 3 chosen by grouped cross-validation; sigmoid calibration). What changed is
how some hosts are read (the hosting list, the name of a tenant, look-alike spellings;
`docs/DATA_CARD.md`, section 13.4, and `CHANGELOG.md`) and one limit of the threshold (section
18.2). High risk from a probability of 0.8258, Medium from
0.4539. All numbers below are in `reports/v13_scorecard.md`, written by `phishguard evaluate`; the
v1.2 column is the baseline of section 17.1, frozen before any v1.3 model existed.

The fresh hold-out of v1.3 was scored by this model once (`reports/v13_holdout_uses.json`: one
entry, recipe `c9618295...`). Before that, every choice had been made, the reasons of the final
model had been read (section 18.7; release 1.2 read them afterwards and found two it could no
longer fix), and it had been written down that the one loop-back the brief allows would not be used
(`docs/PROGRESS.md`, v1.3, Phase D). Nothing that feeds the model was changed afterwards; a test
recomputes the recipe from the tables and fails if that stops being true. One sentence of the
reasons was corrected after the run (section 18.7); the explanation code does not feed the model.

### 18.1 The targets

| # | Target | v1.2 | v1.3 | Verdict |
|---|---|---|---|---|
| 1 | New hold-out, legitimate URLs flagged High: at most 2.0% (the long-tail limit of 1.5% plus half a point) | 3.07% (232 of 7,568) | 2.15% (163) | **FAIL** |
| 2 | New hold-out, crawled legitimate home pages flagged High: at most 2.0% | 3.55% (217 of 6,111) | 2.52% (154) | **FAIL** |
| 3 | New hold-out PR-AUC: no more than 0.02 below validation, and at least 0.0001 above v1.2 (half of what H12 showed) | 0.9486 | 0.9482 (0.0036 above validation; 0.0004 below v1.2) | **FAIL** |
| 4 | New hold-out recall at the same number of false alarms: at least 0.02 points above v1.2 (half of what H12 showed) | 78.20% at 163 false alarms | 78.32% (+0.11 points) | PASS |
| 5 | New hold-out, legitimate URLs on a host with a subdomain flagged High: at least 2.01 points below v1.2 (half of what H12 showed) | 18.63% (60 of 322) | 14.29% (46), 4.35 points below | PASS |
| 6 | Validation false-positive rate: at most 1% | 0.72% | 0.55% | PASS |
| 7 | Validation recall: at least 74.35% | 73.71% | 71.50% | **FAIL** |
| 8 | Sign-in set at High at most 5%, at Medium or High at most 10% | 2.27% (10 of 440) and 5.23% (23) | 2.05% (9) and 4.77% (21) | PASS |
| 9 | Look-alikes caught: at least 95% and at least 117 | 118 of 118 | 118 of 118 | PASS |
| 10 | Hosted phishing caught: no drop | 78 of 78 | 78 of 78 | PASS |
| 11 | Legitimate internationalised names flagged High: at most 10% | 7.09% (31 of 437) | 6.41% (28) | PASS |
| 12 | Blogspot country set: at least 29 of the 30 URLs with a page or tell-tale words caught; none of the 10 bare addresses with a name without meaning at Low | 30 of 30; 8 of 10 not Low | 30 of 30; 10 of 10 not Low | PASS |
| 13 | Tenant set: at least 95% of the URLs with a page or a tell-tale name caught; at least 95% of the bare addresses with a name without meaning at Medium or High | 40 of 40; 37 of 40 | 40 of 40; 38 of 40 | PASS |
| 14 | Look-alikes of names that are on no brand list caught: at least 90% | 38.28% (49 of 128) | 74.22% (95) | **FAIL** |
| 15 | Hosting list against the newer phishing file: at least 90% of the ranked domains with five or more phishing hosts recognised | 78.20% (104 of 133) | 95.49% (127) | PASS |
| 16 | The long-tail limit: a table of options on validation data, and the model built with the limit that the rule chooses | no table | six options; the rule chooses 1.5%, the model is built with 1.5% | PASS |
| 17 | All tests pass | 1,244 | 1,548 passed, none skipped (1,535 when the hold-out was scored; 13 came with the repair of section 18.8) | PASS |

Twelve of seventeen. The five failures, each as it is:

- **1 and 2 (legitimate URLs and home pages of the hold-out at High, 2.15% and 2.52% against
  2.0%).** 12 URLs and 32 home pages too many. The threshold lets 1.50% of the legitimate URLs of
  the two long-tail validation sets through to High (1.37% of the November pages, 1.63% of the
  October pages); on the September pages of the hold-out the same threshold gives 2.15%, 1.4 times
  as many. Model 1.2 shows the same step: 2.00% where its threshold was set, 3.07% here, 1.5 times.
  Half a point of margin does not cover the difference between one crawl month and another. Against
  model 1.2 the hold-out has 69 fewer false alarms (163 instead of 232) and 63 fewer on home pages.
- **3 (PR-AUC, 0.0004 below v1.2 where 0.0001 above was asked).** H12 had shown +0.0002. The 95%
  interval of the difference on the hold-out is -0.0012 to +0.0001 (2,000 paired resamples of its
  rows, `reports/v13_holdout_intervals.json`), and the difference is above zero in 7% of the
  resamples: model 1.3 probably ranks the hold-out a shade worse than model 1.2, by an amount that
  no user would notice, and the target asked for a shade better. The half of the target that failed
  in v1.1 passes clearly (0.0036 above validation, not below it).
- **7 (validation recall, 71.50% against 74.35%).** Decided in advance, twice: the long-tail limit
  sets the threshold (D-069), and v1.3 made that limit stricter by its rule (D-094, section 18.2).
  At the threshold that the validation split alone would give (0.7194) the model has 74.92% recall
  at 0.96% false alarms, inside the standing limit; a regression test holds that.
- **14 (look-alikes of names on no brand list, 95 of 128 where 116 were asked).** Of the 88 entries
  made with a letter of another alphabet, with digits, with a pair of letters or by mixing
  alphabets, 86 are caught (model 1.2: 36); the two others are bare addresses at Medium. Of the 40
  made by a typing error, 9 are caught (model 1.2: 13, at its looser threshold). No rule tells a
  typing error of an unlisted name from an ordinary name: measured on training data, every such rule
  fired on about as many legitimate as phishing names (D-087). The target was set before that was
  measured and was not changed.

Two targets pass for reasons that should be said next to them:

- **4 (recall at an equal number of false alarms, +0.11 points).** The interval is -0.40 to +0.51
  points and the difference is above zero in 62% of the resamples. The two models are level at
  equal false alarms; that was the expectation, written down before the run, and it is all this
  PASS says.
- **5 (hosts with a subdomain, 4.35 points fewer at High).** The interval is 2.22 to 6.71 points,
  so the reduction is real. It is the stricter threshold at work, not a model that reads such hosts
  better: with the threshold of model 1.3 moved until it raises as many false alarms as model 1.2,
  the two flag about the same hosts.

### 18.2 The long-tail limit (item 5 of the scope): the table and the choice

`config.LONG_TAIL_FPR` is the share of the legitimate URLs of the long-tail validation data that may
reach High. v1.2 set it to 2% by judgement (D-069). v1.3 reads it on both long-tail validation sets
together (L and H12, 15,136 legitimate URLs, D-082), shows what every option means, and chooses by a
rule that the brief fixed before any v1.3 model existed. The table for the model fitted with 2.0%
(first fit, SHA-256 `819011f6...`; nothing is fitted for a line of the table, the thresholds follow
from the probabilities of that model):

| Limit | High from | Decided by | V recall | V FPR | L+H12 flagged | H12 flagged | H12 home pages | H12 recall | Price around it |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 1.0% | 0.8714 | the long-tail limit | 69.41% | 0.43% | 1.00% (151) | 1.06% | 75 of 6,111 (1.23%) | 74.39% | 6.6 |
| 1.5% | 0.8258 | the long-tail limit | 71.50% | 0.55% | 1.50% (227) | 1.63% | 114 (1.87%) | 78.36% | 3.5 |
| 2.0% (built with) | 0.7841 | the long-tail limit | 73.14% | 0.66% | 2.00% (302) | 2.11% | 149 (2.44%) | 80.78% | 2.5 |
| 2.5% | 0.7418 | the long-tail limit | 74.33% | 0.84% | 2.50% (378) | 2.60% | 184 (3.01%) | 82.56% | 1.6 |
| 3.0% | 0.7194 | the validation split | 74.92% | 0.96% | 2.91% (440) | 3.04% | 216 (3.53%) | 83.48% | 1.2 |
| no limit | 0.7194 | the validation split | 74.92% | 0.96% | 2.91% (440) | 3.04% | 216 (3.53%) | 83.48% | - |

"Price around it": phishing URLs of H12 caught per additional false alarm on H12 when the limit
moves from half a point below the option to half a point above it. Targeted sets at each option
(High / Medium / Low):

| Limit | Sign-in pages | Look-alikes of v1.1 | Hosted phishing | Internationalised names | Blogspot | Tenant set | Unlisted look-alikes |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1.0% | 8 / 13 / 419 | 118 / 0 / 0 | 78 / 0 / 0 | 22 / 88 / 327 | 24 / 16 / 0 | 76 / 2 / 2 | 93 / 14 / 21 |
| 1.5% | 9 / 12 / 419 | 118 / 0 / 0 | 78 / 0 / 0 | 28 / 82 / 327 | 30 / 10 / 0 | 76 / 2 / 2 | 95 / 12 / 21 |
| 2.0% | 10 / 11 / 419 | 118 / 0 / 0 | 78 / 0 / 0 | 35 / 75 / 327 | 30 / 10 / 0 | 76 / 2 / 2 | 99 / 8 / 21 |
| 2.5% | 11 / 10 / 419 | 118 / 0 / 0 | 78 / 0 / 0 | 43 / 67 / 327 | 30 / 10 / 0 | 76 / 2 / 2 | 99 / 8 / 21 |
| 3.0% and no limit | 12 / 9 / 419 | 118 / 0 / 0 | 78 / 0 / 0 | 45 / 65 / 327 | 31 / 9 / 0 | 76 / 2 / 2 | 100 / 7 / 21 |

**The rule** (brief, section 4): D-069 put the limit where a false alarm on a small site should cost
as many phishing URLs as a false alarm at the 1% point of the validation split, where the threshold
of v1.0 and v1.1 stood. The limit stays unless the price around it and the price around that point
differ by more than a factor of 1.5; then it moves one step of 0.5 points towards the option whose
price is closest.

- Price at the 1% point of the validation split (from 0.5% to 1.5% of its legitimate URLs): 4.1
  phishing URLs per false alarm.
- Price around 2.0% of the long-tail sets: 2.5. A factor of 1.62.
- **Choice: 1.5%** (price 3.5, a factor of 1.17). The model was retrained with it: the same data and
  settings give the same weights, and only the High threshold differs (0.8258 instead of 0.7841).
  The table of the retrained model (`reports/v13_long_tail_options.md`) says that the limit stays.
  Decision D-094.

What the step buys and costs, on validation data: on H12 37 fewer legitimate URLs at High (160 to
123) and 107 fewer phishing URLs caught (80.78% to 78.36%). How firm it is: the direction is clear,
a false alarm buys less phishing at 2% of the long tail than at 1% of the validation split; the
size is not, 1.62 against a line at 1.5 from a window of about 75 false alarms. The rule was
written before the numbers so that this would not be a judgement call. Nobody has approved it. A
user who weighs a missed phishing URL more than 3.5 false alarms on small sites sets
`LONG_TAIL_FPR` back to 0.02 and retrains; the table says what every value means.

### 18.3 Every labelled set

| Set | Release | PR-AUC | ROC-AUC | Recall | Precision | FPR | FPR at Medium or High | TP | FP | FN | TN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Validation split (40,157) | v1.2 | 0.9448 | 0.9534 | 73.71% | 98.35% | 0.72% | 3.77% | 10,932 | 183 | 3,899 | 25,143 |
| | v1.3 | 0.9446 | 0.9532 | 71.50% | 98.71% | 0.55% | 3.83% | 10,604 | 139 | 4,227 | 25,187 |
| Long-tail validation set L (12,000) | v1.2 | 0.9471 | 0.9572 | 77.73% | 95.80% | 2.00% | 9.99% | 3,445 | 151 | 987 | 7,417 |
| | v1.3 | 0.9470 | 0.9571 | 74.77% | 96.96% | 1.37% | 9.90% | 3,314 | 104 | 1,118 | 7,464 |
| Second long-tail validation set H12 (12,000) | v1.2 | 0.9569 | 0.9660 | 81.84% | 95.42% | 2.30% | 10.02% | 3,627 | 174 | 805 | 7,394 |
| | v1.3 | 0.9571 | 0.9665 | 78.36% | 96.58% | 1.63% | 10.10% | 3,473 | 123 | 959 | 7,445 |
| Test split of v1.0, fourth look (41,064) | v1.2 | 0.9484 | 0.9548 | 72.51% | 98.66% | 0.62% | 3.88% | 11,468 | 156 | 4,348 | 25,092 |
| | v1.3 | 0.9512 | 0.9569 | 72.27% | 99.23% | 0.35% | 3.86% | 11,431 | 89 | 4,385 | 25,159 |
| **Fresh hold-out of v1.3 (12,000)** | v1.2 | 0.9486 | 0.9612 | 81.72% | 93.98% | 3.07% | 11.30% | 3,622 | 232 | 810 | 7,336 |
| | v1.3 | 0.9482 | 0.9609 | 78.32% | 95.51% | 2.15% | 11.24% | 3,471 | 163 | 961 | 7,405 |

How to read it:

- **On the hold-out v1.3 raises 163 false alarms where v1.2 raised 232, and catches 3,471 phishing
  URLs where v1.2 caught 3,622.** At its own threshold it trades 151 catches for 69 fewer false
  alarms. That is the long-tail limit, chosen by the rule of section 18.2, and not a better or a
  worse model: at an equal number of false alarms the two are level (section 18.4).
- **Ranking is unchanged on the long tail**: PR-AUC moves by 0.0001 to 0.0004 on V, L, H12 and the
  hold-out, in both directions.
- **On the test split of v1.0 v1.3 is ahead**: PR-AUC 0.0028 higher, 89 false alarms instead of
  156, 37 fewer catches. The reason is the hosting list. The test split holds 1,009 phishing URLs
  on tenant domains that v1.3 found (`myportfolio.com` 227, `usrfiles.com` 160, `myhuaweicloud.com`
  105, `work.gd` 83, ...), and model 1.3 catches 1,008 of them; of the phishing URLs of the test
  split on domains of the Tranco top million it catches 6,765 of 7,008 where model 1.2 caught 6,491. The hold-outs
  cannot show this: by their recipe they hold no domain that an earlier table or the older phishing
  file knows, so they hold no such platform. It is a fourth look at that split, and the tenant
  domains were found in a phishing file of other origin than the split, not in the split.
- Risk levels on the new hold-out: of the legitimate URLs 88.76% are Low, 9.09% Medium and 2.15%
  High; of the phishing URLs 9.70% Low, 11.98% Medium and 78.32% High.
- The long-tail validation sets are not results: their legitimate rows set the thresholds.

Where the legitimate URLs at High sit, on the three sets built by the hold-out recipe:

| Set | Release | Crawled pages | Crawled home pages | Hosts with a subdomain |
|---|---|---:|---:|---:|
| L (November) | v1.2 | 149 of 6,291 (2.37%) | 142 of 6,111 (2.32%) | 54 of 309 (17.48%) |
| | v1.3 | 101 (1.61%) | 95 (1.55%) | 37 (11.97%) |
| H12 (October) | v1.2 | 172 (2.73%) | 162 (2.65%) | 43 of 274 (15.69%) |
| | v1.3 | 122 (1.94%) | 114 (1.87%) | 32 (11.68%) |
| Fresh hold-out (September) | v1.2 | 225 (3.58%) | 217 (3.55%) | 60 of 322 (18.63%) |
| | v1.3 | 160 (2.54%) | 154 (2.52%) | 46 (14.29%) |

### 18.4 The new hold-out in detail

Recall at an equal number of false alarms (each release with its threshold moved until it flags that
many legitimate URLs; a line gives the most phishing URLs a release can catch with that many false
alarms):

| False alarms allowed on the hold-out | v1.2 | v1.3 |
|---|---:|---:|
| 75 (1.0% of the legitimate URLs) | 69.49% | 70.78% |
| 151 (2.0%) | 77.59% | 77.46% |
| 163 (where v1.3 operates) | 78.20% | 78.34% |
| 189 (2.5%) | 79.47% | 79.76% |
| 227 (3.0%) | 81.57% | 81.11% |
| 232 (where v1.2 operates) | 81.72% | 81.54% |

Ahead at three points, behind at three, never by more than 1.3 points. The differences behind
targets 3 to 5, with intervals from 2,000 paired resamples of the 12,000 rows (seed 20261203, fixed
in the plan of Phase D before the run; `scripts/holdout_intervals_v13.py`):

| Difference, v1.3 against v1.2 | On H12 (validation) | On the hold-out | 95% interval | Above zero in |
|---|---:|---:|---:|---:|
| PR-AUC | +0.0002 | -0.0004 | -0.0012 to +0.0001 | 7% of the resamples |
| Recall at v1.3's number of false alarms | +0.05 points | +0.11 points | -0.40 to +0.51 points | 62% |
| Flagged share of legitimate hosts with a subdomain, v1.2 minus v1.3 | 4.01 points | 4.35 points | 2.22 to 6.71 points | 100% |

The resamples draw rows, not sites; the hold-out has 12,000 rows on 11,367 registered domains, so
the intervals are a little too narrow rather than too wide.

Row by row, each release at its own threshold (the verdicts of model 1.2 were frozen before v1.3
changed how any URL is read):

| | v1.2 | v1.3 | repaired | kept | new |
|---|---:|---:|---:|---:|---:|
| False alarms (legitimate URLs at High) | 232 | 163 | 70 | 162 | 1 |
| Misses (phishing URLs below High) | 810 | 961 | 2 | 808 | 153 |

- **The 70 repaired false alarms** have a probability between 0.70 and 0.83 under model 1.3; 60 of
  them lie above the old threshold (0.7637) and below the new one. 14 are on a host with a
  subdomain, 30 under an ending the model distrusts.
- **The one new false alarm** is `senior-inf0rmati0n[.]net`, a crawled home page that no phishing
  list used here knows: its name reads as "information" once two digits are read as letters, and
  the look-alike rule raises it from 0.68 to 1.00. Whether that label is right, nobody has checked.
- **Of the 153 new misses, 126 are the price of the limit**: model 1.3 would catch them if its
  threshold raised as many false alarms as that of model 1.2. 27 lie below even that looser
  threshold (0.7625; the lowest of them at 0.70): those are read differently. With the looser
  threshold model 1.3 would catch 3,614 phishing URLs, 8 fewer than model 1.2.
- **The two repaired misses** are look-alikes of names that are on no brand list: `allegr0[.]pl`
  (0.69 to 1.00) and `changenovv[.]net` (0.52 to 0.99).
- A look-alike spelling (the fact behind the feature that used to mean "one typing error away") is
  on 98 phishing rows of the hold-out, all caught (model 1.2: 96), and on 4 legitimate rows, 3 of
  them at High (model 1.2: 2). 86 and 2 of those are typing errors of listed brands, as in v1.1.
- No row of the hold-out is on a user-content platform, and none is read with the mark of a
  tenant's name: the hold-out says nothing about items 1 and 2, as section 17 said it would.

Slices, each release at its own threshold:

| Slice | Rows | v1.2 | v1.3 |
|---|---:|---:|---:|
| Recall, bare phishing URLs | 3,357 | 77.75% | 74.14% |
| Recall, deep phishing URLs | 1,075 | 94.14% | 91.35% |
| False-positive rate, legitimate home pages | 6,111 | 3.55% | 2.52% |
| False-positive rate, legitimate news articles | 1,277 | 0.55% | 0.23% |
| False-positive rate, other crawled pages | 180 | 4.44% | 3.33% |
| False-positive rate, legitimate URLs on a host with a subdomain | 322 | 18.63% | 14.29% |
| Legitimate URLs on domains of the Tranco top million: flagged | 924 | 3.35% | 2.16% |
| Legitimate URLs on other domains: flagged | 6,644 | 3.03% | 2.15% |

**The 163 false alarms.** 104 are bare domains whose name or ending the model distrusts, 42 home
pages on a subdomain, 8 pages with sign-in or account words, 9 deeper pages. By ending: `.com` 38,
`.cn` 22 (of 39 legitimate `.cn` rows; model 1.2: 23), `.top` 17, `.website` 12, `.рф` 11, `.xyz`
9, `.online` 9, `.link` 8. The 25 most confident are names made of digits under `.xyz`, `.top` and
`.cn` (`3721882[.]xyz`, `20732640[.]a495[.]cn`, `viet69z[.]top`). Under the endings that the
model distrusts the hold-out holds 289 legitimate URLs, of which 103 are at High, and 1,889 phishing
URLs, of which 1,791 are caught: the distrust that makes the false alarms is the same that catches
the phishing, which is what the trials of section 18.6 found on validation data.

**The 961 misses.** 762 are bare, ordinary-looking domains with nothing after the host and no
subdomain (79%), 106 bare hosts with a subdomain, 93 deeper URLs on ordinary-looking domains. The 25
most confident misses are names such as `alistorine[.]fr`, `animagemella[.]it` and
`alpinephotographers[.]com`: nothing in the text of such an address gives it away. This is the
ceiling of a method that reads only the URL, unchanged since v1.0.

**What the hold-out showed that validation did not.** One thing: the false-alarm rate on pages of a
third crawl month is 1.4 times the rate on the two months that set the threshold (targets 1 and 2).
Everything else came out as validation had said: the same ranking, the same level at equal false
alarms, the same reduction on hosts with a subdomain.

### 18.5 Targeted sets and challenge set

| Set | Rows | v1.2: High / Medium / Low | v1.3: High / Medium / Low |
|---|---:|---:|---:|
| Real sign-in, account and password pages of well-known services (legitimate) | 440 | 10 / 13 / 417 | 9 / 12 / 419 |
| Look-alike and brand-trick URLs (phishing) | 118 | 118 / 0 / 0 | 118 / 0 / 0 |
| Phishing-style URLs on user-content platforms | 78 | 78 / 0 / 0 | 78 / 0 / 0 |
| Real home pages of sites with names in other alphabets (legitimate) | 437 | 31 / 59 / 347 | 28 / 82 / 327 |
| Phishing-style URLs on Blogspot country domains | 40 | 30 / 8 / 2 | 30 / 10 / 0 |
| ... of them the 10 bare addresses with a name without meaning | 10 | 0 / 8 / 2 | 0 / 10 / 0 |
| Tenant addresses on 20 platforms (new, phishing-style) | 80 | 76 / 1 / 3 | 76 / 2 / 2 |
| ... of them the 40 bare addresses with a name without meaning | 40 | 36 / 1 / 3 | 36 / 2 / 2 |
| Look-alikes of names on no brand list (new, phishing-style) | 128 | 49 / 29 / 50 | 95 / 12 / 21 |
| ... a letter of another alphabet | 28 | 11 / 8 / 9 | 27 / 1 / 0 |
| ... digits in place of letters | 24 | 8 / 7 / 9 | 24 / 0 / 0 |
| ... two letters in place of one | 20 | 4 / 5 / 11 | 19 / 1 / 0 |
| ... two alphabets in one label | 16 | 13 / 2 / 1 | 16 / 0 / 0 |
| ... a typing error | 40 | 13 / 7 / 20 | 9 / 10 / 21 |
| Hosting list: ranked domains of the newer phishing file with five or more phishing hosts, recognised | 133 | 104 | 127 |
| Hand-made challenge set: correct | 76 | 70 | 70 |

- **Tenant names.** The two bare addresses that are still Low are both on Tumblr, and they are Low
  for the platform, not for the name: every bare Tumblr address now reads `*.tumblr.com`, and the
  training data holds legitimate Tumblr blogs. Before, an invented name could decide; two bare
  Blogspot addresses were Low because their names read like those of small sites.
- **Typing errors of unlisted names got worse**, 13 to 9 of 40, because the threshold is stricter
  and nothing in v1.3 is aimed at them.
- **The price of the look-alike rule on legitimate names.** The reading "once look-alike characters
  are undone" fires on 5 legitimate rows of the 291,816 of the training data, V, L and H12, all of
  them names with a digit that reads as a letter (`shape5`, `level5`, `4front`, `i7media`,
  `region3`), and on 2 of the 7,568 of the hold-out (`inf0rmati0n`, `m4ster`). Three of the five
  are at High, and both of the hold-out.
- The six challenge misses are those of v1.1 and v1.2: three legitimate links with long identifiers,
  a store page on a brand subdomain, and the home pages of two link shorteners.

### 18.6 What was measured and not built

Each of these is a negative result with its numbers; the scripts and logs are named in
`docs/PROGRESS.md`, v1.3.

| Idea | Measured on validation data | Outcome |
|---|---|---|
| More long-tail training data: 15 variants of two new crawl pools, 23,737 to 104,875 rows (item 3) | Recall on H12 at 174 false alarms: 81.88% without, 79.67% to 81.41% with | No row added (D-085). On L, which shares the crawl month and the phishing file with the pools, every variant looks like progress |
| Only legitimate pages on a host with a subdomain, 6,662 rows (item 3) | Such hosts among H12's 174 false alarms: 43 to 18; recall at those 174: 2.2 points lower | Not added: a bare host with a subdomain off the platforms is phishing 888 times against 245 on H12 |
| Only legitimate pages under distrusted endings, 1,533 rows (item 3) | Legitimate URLs flagged there: L 78 to 54, H12 85 to 84; phishing caught there: 26 fewer on H12; recall at 174: 0.7 points lower | Not added (D-091) |
| "One typing error away from a widely used name" without a brand list (item 4) | Fires on 885 phishing and 725 legitimate training rows at its most careful useful setting; restricted until it is precise, it finds 4 of the 40 test entries | Not built (D-087) |
| A second mark that hides a look-alike label from the n-grams (item 4) | The Wikipedia look-alike reaches High, and recall on H12 at 174 false alarms falls by 0.8 points | Not built (D-092) |
| Reading `graph.org` as its twin `telegra.ph` (item 1) | The training data holds one `telegra.ph` row | Not built; the three `graph.org` pages of H12 stay Low (0.30 to 0.38) although the platform is now listed |

Item 3 of the scope therefore ends as a statement, not a repair: **the false alarms on small sites
with a subdomain and under distrusted endings cannot be removed by data of the same kind without
missing more phishing than the false alarms saved.** What v1.3 did about them is the limit of
section 18.2, which removes them at the price shown there.

### 18.7 The explanations

`scripts/reasons_examples.py` writes the reasons of the saved model for 89 fixed URLs
(`reports/reasons_examples.md`): the 19 URLs of the three Definitions of Done and ten of each of the
seven targeted sets. Its three automatic checks are at 0: no URL with two shown reasons about the
same fact, none with a sentence that reads against its arrow, none on a platform with a quoted text
that shows the name of the tenant. The reasons of the 19 Definition-of-Done URLs, of the 20 URLs of
the two new sets and of the 20 of the look-alike and hosted-phishing sets were read one by one
before the hold-out was scored.

What v1.3 changed in the sentences:

- **A look-alike spelling is worded for the way it was made.** "The name 'paypall' in the host is
  one typing error away from the well-known brand 'paypal'"; "The name 'pаypal' in the host is
  written with a letter of another alphabet and reads as the well-known brand 'paypal'"; "... is
  written with a digit in place of a letter ..."; "... with two letters in place of one ..."; for a
  name that is on no brand list "... and reads as 'wikipedia', the name of a widely used site".
  Release 1.2 called the Cyrillic `pаypal` "one typing error away", which was untrue.
- **A quoted text never shows the name of a tenant.** `secure-update-acc.blogspot.cz/login` is
  quoted as `*.blogspot.com/login`, with the note "(the * stands for the name that the author of the
  page chose on the platform; the model does not read it)". The sign-in words, hyphens and digits
  of the name are still named, because those features read it.
- **A domain that hands out subdomains is named as that**: "Hosted on an address that dynadot.com
  hands out to its customers, where anyone can publish pages; its popularity is not counted".
- **A label that only mixes alphabets is one reason**, not two.

What the reading found:

- No sentence untrue for its URL among the 59 read closely.
- Three things a reader may stumble over, none of them untrue: a look-alike gets "reads as
  'walmart'" and, two lines down, "the text 'wa1mart' resembles legitimate addresses in the training
  data" (both are what the model does: the second is the look-alike working on the n-grams, and the
  reason why a bare look-alike of a never-phished name is only Medium); a name with a Cyrillic letter
  is shown as it is written and so looks like the name it imitates; a quote can be as short as
  `*.a`.
- **Found after the hold-out, in its rows, and corrected in the sentence only:** a look-alike of a
  name that several brands share was said to read as the brand under which the brand list happens
  to file that name (`0ffice-...` "reads as the well-known brand 'sharepoint'", `y0utube` as
  'google', `steampovvered` as 'steamcommunity'). The sentence now names what the address reads as:
  "... and reads as 'office', a name that belongs to a well-known brand". No feature value changed.

The Definition of Done of v1.3 (`docs/BRIEF_V1_3.md`, section 6), with the final model:

| Point | Result |
|---|---|
| 1. The eight URLs of v1.1 and the three of v1.2 keep their verdicts | PASS |
| 2. `xn--pypal-4ve.com/signin` is High and no reason says "one typing error away" | PASS (0.998; the bare address 0.983) |
| 3. The longest word of a Thai name is counted with its vowel marks | PASS |
| 4. `qevradul.blogspot.cz` is not Low and no reason quotes the blog's name | PASS (Medium, 0.679) |
| 5. `graph.org/Kundenservice-12-03` names the user-content platform | PASS (High, 0.949) |
| 6. A look-alike of an unlisted name with one Cyrillic letter is High with a look-alike reason | PASS with a sign-in path (`wikipedіa.org/login`, 0.992) and for 27 of 28 such entries; the bare `wikipedіa.org` is Medium (0.679), with the reason |
| 6. "... so is one with a single typing error and a sign-in path" | **FAIL**: 9 of 20 such entries are High; `wikipedai.org/login` is Low (0.370) and has no look-alike reason |
| 7. The target table is complete with real numbers | PASS (section 18.1) |
| 8. All tests pass, the new regression sets included, and the fresh copy rebuilds identically | see `docs/PROGRESS.md`, v1.3, Phase F |
| 9. Model 1.2 can be run again from the archive, and that was tried | PASS (`scripts/rollback_check.py`: 12,000 of 12,000 frozen verdicts reproduced) |
| 10. Nothing outside `phishguard\` was created, changed or deleted | PASS (the side-effect lines of the phase reviews) |

The reasons as the model gives them (generated; URLs defanged; `[+]` raises the risk, `[-]` lowers
it; the number is the contribution to the log-odds of phishing):

#### Eight URLs for the Definition of Done of v1.3

`hxxps://xn--pypal-4ve[.]com/` -> **phishing**, High risk, probability 0.9828

    [+] +4.93  The name 'pаypal' in the host is written with a letter of another alphabet and reads as the well-known brand 'paypal'
    [+] +0.74  A name in the host mixes letters of two alphabets ('xn--pypal-4ve.com' shows as 'pаypal.com'), which is how look-alike addresses are made
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.55  The text '-pypal-4ve' resembles legitimate addresses in the training data (pаypal.com is sent as xn--pypal-4ve.com; the model compares the text as sent)

`hxxps://ท่องเที่ยว[.]com/` -> **legitimate**, Low risk, probability 0.3303

    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [+] +0.69  The text 'xn--72c5ab8bza6azdwe3cf.com' resembles phishing addresses in the training data (ท่องเที่ยว.com is sent as xn--72c5ab8bza6azdwe3cf.com; the model compares the text as sent)
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.45  Not hosted on a platform where anyone can publish pages
    [-] -0.34  Has no subdomain

`hxxps://qevradul[.]blogspot[.]cz/` -> **legitimate**, Medium risk, probability 0.6794

    [+] +3.25  Hosted on a platform where anyone can publish pages (blogspot.cz, read here as the same address on blogspot.com); its popularity is not counted
    [-] -2.61  The text '*.blogspot.com' resembles legitimate addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)

`hxxps://graph[.]org/Kundenservice-12-03` -> **phishing**, High risk, probability 0.9492

    [+] +3.25  Hosted on a platform where anyone can publish pages (graph.org); its popularity is not counted
    [+] +2.16  The text 'org/kundenservice-12' resembles phishing addresses in the training data
    [-] -1.69  The address ends in '.org', an ending that leans towards legitimate sites in the training data
    [-] -1.59  Contains 2 hyphen(s), which counts in its favour here
    [+] +1.06  The part after the host uses a wide mix of characters

`hxxps://wikipedіa[.]org/login` -> **phishing**, High risk, probability 0.9920

    [+] +4.93  The name 'wikipedіa' in the host is written with a letter of another alphabet and reads as 'wikipedia', the name of a widely used site
    [-] -1.84  The text 'xn--wikipeda-zhh' resembles legitimate addresses in the training data (wikipedіa.org is sent as xn--wikipeda-zhh.org; the model compares the text as sent)
    [-] -1.69  The address ends in '.org', an ending that leans towards legitimate sites in the training data
    [+] +1.51  Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site
    [+] +0.31  A name in the host mixes letters of two alphabets ('xn--wikipeda-zhh.org' shows as 'wikipedіa.org'), which is how look-alike addresses are made

`hxxps://wikipedіa[.]org/` -> **legitimate**, Medium risk, probability 0.6794

    [+] +4.93  The name 'wikipedіa' in the host is written with a letter of another alphabet and reads as 'wikipedia', the name of a widely used site
    [-] -2.12  The text 'xn--wikipeda-zhh' resembles legitimate addresses in the training data (wikipedіa.org is sent as xn--wikipeda-zhh.org; the model compares the text as sent)
    [-] -1.69  The address ends in '.org', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [+] +0.31  A name in the host mixes letters of two alphabets ('xn--wikipeda-zhh.org' shows as 'wikipedіa.org'), which is how look-alike addresses are made

`hxxps://wikipedai[.]org/login` -> **legitimate**, Low risk, probability 0.3698

    [-] -1.69  The address ends in '.org', an ending that leans towards legitimate sites in the training data
    [-] -1.65  The text 'wikipedai' resembles legitimate addresses in the training data
    [+] +1.51  Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site
    [+] +1.22  The part after the host uses a wide mix of characters
    [+] +0.55  The text 'i.org/login' resembles phishing addresses in the training data

`hxxps://sitebuilder172504[.]dynadot[.]com/` -> **phishing**, High risk, probability 0.9972

    [+] +3.25  Hosted on an address that dynadot.com hands out to its customers, where anyone can publish pages; its popularity is not counted
    [+] +1.15  The host name contains 6 digit(s)
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [+] +0.80  The text 'dynadot.com' resembles phishing addresses in the training data
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data

#### Invented phishing on user-content platforms, by the name of the tenant (`tests/fixtures/tenant_names.csv`)

`hxxps://ovaleth[.]wordpress[.]com/` -> **phishing**, High risk, probability 0.9221

    [+] +3.25  Hosted on a platform where anyone can publish pages (wordpress.com); its popularity is not counted
    [-] -1.43  The text '*.wordpress' resembles legitimate addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)

`hxxps://dunvaro[.]github[.]io/` -> **phishing**, High risk, probability 0.8927

    [+] +3.25  Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted
    [-] -1.87  The text '*.github.io' resembles legitimate addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.57  Nothing follows the host name (no path)
    [+] +0.26  Contains no hyphens, which counts as a sign of phishing here

`hxxps://fostrena[.]vercel[.]app/` -> **phishing**, High risk, probability 0.9828

    [+] +3.25  Hosted on a platform where anyone can publish pages (vercel.app); its popularity is not counted
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.72  The text '*.vercel.app' resembles legitimate addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)
    [+] +0.70  The address ends in '.app', an ending that leans towards phishing in the training data
    [-] -0.57  Nothing follows the host name (no path)

`hxxps://joskamie[.]web[.]app/` -> **phishing**, High risk, probability 0.9993

    [+] +3.25  Hosted on a platform where anyone can publish pages (web.app); its popularity is not counted
    [+] +2.63  The text '*.web.app' resembles phishing addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [+] +0.70  The address ends in '.app', an ending that leans towards phishing in the training data
    [-] -0.57  Nothing follows the host name (no path)

`hxxps://orlimeda[.]herokuapp[.]com/` -> **phishing**, High risk, probability 0.9846

    [+] +3.25  Hosted on a platform where anyone can publish pages (herokuapp.com); its popularity is not counted
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [+] +1.00  The text 'herokuapp.com' resembles phishing addresses in the training data
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)

`hxxps://tilbrane[.]tumblr[.]com/` -> **legitimate**, Low risk, probability 0.1320

    [-] -5.24  The text '*.tumblr.com' resembles legitimate addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)
    [+] +3.25  Hosted on a platform where anyone can publish pages (tumblr.com); its popularity is not counted
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)

`hxxps://yorvatek[.]webflow[.]io/` -> **phishing**, High risk, probability 0.9942

    [+] +3.25  Hosted on a platform where anyone can publish pages (webflow.io); its popularity is not counted
    [+] +1.43  The text '*.webflow' resembles phishing addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.52  The text 'low.io' resembles legitimate addresses in the training data

`hxxps://caldumir[.]azurewebsites[.]net/` -> **phishing**, High risk, probability 0.9881

    [+] +3.25  Hosted on a platform where anyone can publish pages (azurewebsites.net); its popularity is not counted
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.57  Nothing follows the host name (no path)
    [+] +0.44  The text 'azurewebsites' resembles phishing addresses in the training data
    [-] -0.34  The text '*.a' resembles legitimate addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)

`hxxps://gristamo[.]repl[.]co/` -> **phishing**, High risk, probability 0.9900

    [+] +3.25  Hosted on a platform where anyone can publish pages (repl.co); its popularity is not counted
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [+] +0.84  The address ends in '.co', an ending that leans towards phishing in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.45  The text '*.repl' resembles legitimate addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)

`hxxps://kolbrune[.]jimdosite[.]com/` -> **phishing**, High risk, probability 0.9808

    [+] +3.25  Hosted on a platform where anyone can publish pages (jimdosite.com); its popularity is not counted
    [+] +1.03  Has 1 subdomain level(s) in front of the registered domain
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [+] +0.60  The text 'jimdosite.com' resembles phishing addresses in the training data
    [-] -0.57  Nothing follows the host name (no path)

#### Look-alikes of names that are on no brand list (`tests/fixtures/lookalike_unlisted.csv`)

`hxxps://xn--alibba-6nf[.]com/` -> **phishing**, High risk, probability 0.9948

    [+] +4.93  The name 'alibаba' in the host is written with a letter of another alphabet and reads as 'alibaba', the name of a widely used site
    [+] +1.53  The text 'xn--alibba-6nf.com' resembles phishing addresses in the training data (alibаba.com is sent as xn--alibba-6nf.com; the model compares the text as sent)
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [+] +0.34  A name in the host mixes letters of two alphabets ('xn--alibba-6nf.com' shows as 'alibаba.com'), which is how look-alike addresses are made

`hxxps://xn--rbobank-2fg[.]nl/` -> **phishing**, High risk, probability 0.9893

    [+] +4.93  The name 'rаbobank' in the host is written with a letter of another alphabet and reads as 'rabobank', the name of a widely used site
    [-] -1.89  The address ends in '.nl', an ending that leans towards legitimate sites in the training data
    [+] +1.62  The text 'xn--rbobank-2fg.nl' resembles phishing addresses in the training data (rаbobank.nl is sent as xn--rbobank-2fg.nl; the model compares the text as sent)
    [+] +0.59  A name in the host mixes letters of two alphabets ('xn--rbobank-2fg.nl' shows as 'rаbobank.nl'), which is how look-alike addresses are made
    [-] -0.57  Nothing follows the host name (no path)

`hxxps://wa1mart[.]com/` -> **phishing**, High risk, probability 0.9357

    [+] +4.93  The name 'wa1mart' in the host is written with a digit in place of a letter and reads as 'walmart', the name of a widely used site
    [-] -1.88  The text 'wa1mart' resembles legitimate addresses in the training data
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [+] +0.60  The text '.com' resembles phishing addresses in the training data
    [-] -0.57  Nothing follows the host name (no path)

`hxxps://n0rdea[.]com/` -> **phishing**, High risk, probability 0.9943

    [+] +4.93  The name 'n0rdea' in the host is written with a digit in place of a letter and reads as 'nordea', the name of a widely used site
    [+] +1.35  The text 'n0rdea.com' resembles phishing addresses in the training data
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.45  Not hosted on a platform where anyone can publish pages

`hxxps://sarnsung[.]com/` -> **phishing**, High risk, probability 0.9776

    [+] +4.93  The name 'sarnsung' in the host is written with two letters in place of one and reads as 'samsung', the name of a widely used site
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.59  The text 'sarnsung' resembles legitimate addresses in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.45  Not hosted on a platform where anyone can publish pages

`hxxps://tvvitch[.]tv/` -> **phishing**, High risk, probability 0.9370

    [+] +4.93  The name 'tvvitch' in the host is written with two letters in place of one and reads as 'twitch', the name of a widely used site
    [-] -1.12  The text 'tvvitch.tv' resembles legitimate addresses in the training data
    [-] -0.72  The address ends in '.tv', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [+] +0.47  The host name has few vowels, so it looks machine-generated

`hxxps://aliexpres[.]com/` -> **legitimate**, Low risk, probability 0.4384

    [+] +1.01  The text 'aliexpres' resembles phishing addresses in the training data
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.45  Not hosted on a platform where anyone can publish pages
    [-] -0.37  The text 'es.' resembles legitimate addresses in the training data

`hxxps://pintrest[.]com/` -> **legitimate**, Low risk, probability 0.0718

    [-] -1.09  The text 'pintrest.com' resembles legitimate addresses in the training data
    [-] -0.71  The address ends in '.com', an ending that leans towards legitimate sites in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.45  Not hosted on a platform where anyone can publish pages
    [+] +0.41  The text 'com' resembles phishing addresses in the training data

`hxxps://mediamarkkt[.]de/` -> **legitimate**, Low risk, probability 0.0812

    [-] -2.63  The address ends in '.de', an ending that leans towards legitimate sites in the training data
    [+] +0.82  The text 'mediamarkkt.de' resembles phishing addresses in the training data
    [-] -0.57  Nothing follows the host name (no path)
    [-] -0.45  Not hosted on a platform where anyone can publish pages
    [-] -0.34  Has no subdomain

`hxxps://xn--min-kundenportal-8fn[.]de/` -> **phishing**, High risk, probability 0.9960

    [+] +5.40  A name in the host mixes letters of two alphabets ('xn--min-kundenportal-8fn.de' shows as 'mеin-kundenportal.de'), which is how look-alike addresses are made
    [-] -2.63  The address ends in '.de', an ending that leans towards legitimate sites in the training data
    [+] +2.30  The text 'xn--min-kundenportal-8fn.de' resembles phishing addresses in the training data (mеin-kundenportal.de is sent as xn--min-kundenportal-8fn.de; the model compares the text as sent)
    [+] +0.96  The host name contains 1 hyphen(s)
    [-] -0.57  Nothing follows the host name (no path)

### 18.8 After the run: a fault in the build, and a second model that saw the hold-out

The last check of the release rebuilds a copy of the project from nothing and compares the model
file. The first copy did not match (SHA-256 `73d76455...` instead of `459f8147...`) and failed three
regression tests. What had happened:

- Of the 34,980 long-tail training rows that release 1.2 added, 125 are home pages of sites with
  internationalised names, chosen from 2,478 candidates after leaving out look-alikes. The code
  asked the live brand features which candidates are look-alikes.
- v1.3 made the feature `brand_typo` fire for a label written in letters that are twins of Latin
  ones. One candidate (`сео.cc`) dropped out of the pool, the seeded shuffle moved, and 70 of the
  125 pages came out different. All other tables were identical.
- The released model had been trained on the rows of release 1.2, which were still on disk in this
  folder (its metadata records their hash, and it is the hash that the archived metadata of model
  1.2 records). So the model that was scored is the one this document describes, but a stranger
  rebuilding the project would have got another.
- That other model is worth a note of its own. Seventy rows of 227,659 turned the choice between
  sigmoid and isotonic calibration, which is made by a cross-validated log-loss and is a near tie
  (0.23469 against 0.23485 for the released model). With isotonic calibration the copy's model
  scored a hold-out PR-AUC of 0.9390 (released model: 0.9482), 2.38% of the legitimate URLs at High
  and 1.26 points less recall than model 1.2 at an equal number of false alarms. **That is a second
  v1.3 model that has seen the hold-out.** It was scored by the build script in the copy, its
  target lines were read, no choice was made from them, and the copy was deleted. The record in
  this folder holds one recipe, and the numbers of sections 18.1 to 18.4 were the first look.

The repair (decision D-096) restores what had been scored and changes nothing that feeds the model:
the top-up asks what release 1.2 called a look-alike (`longtail.look_alike_for_release_12`, built
from helper functions that have not changed since v1.1), and both sets of training additions are
pinned by SHA-256 and checked when they are built, like the hold-outs. With it, the two tables come
out of the builders byte for byte, and a second fresh copy gives the released model:

| | The second fresh copy against this folder |
|---|---|
| The eight data tables and the reference list | identical by SHA-256 |
| `models/phishguard_model.joblib` | identical (`459f8147...2f0e1c7c`) |
| `reports/v13_scorecard.json` and `.md`, `v13_holdout_uses.json`, `v13_long_tail_options.json` and `.md`, `v13_holdout_intervals.json`, `reasons_examples.md`, `final_evaluation.md` | identical |
| `models/metadata.json`, `reports/training.md`, `reports/baselines.md` | differ in measured seconds only (the training took 214 s in the copy and 240 s here) |
| `data/SOURCES.md` | differs in the dates of download only |
| The run | `scripts\run_all.ps1`: every step passed, 15.7 minutes; 1,538 tests passed and 10 were skipped (the copy has no archived models) |

What is left open, because training code may not change after the hold-out has been scored: the
choice of the calibration method hangs on the fifth decimal of a log-loss and decides a hundredth
of PR-AUC. It is the first item for a v1.4 (`docs/HANDOFF.md`).

### 18.9 What v1.3 is, in one paragraph

Model 1.3 is model 1.2 with three kinds of address read correctly and with a stricter limit on false
alarms. It knows 186 more places where anyone can publish, it no longer reads the name that a
tenant chose as the name of a site, and it calls a look-alike a look-alike when the imitated name is
on no brand list (95 of 128 invented ones, against 49). None of that shows on the fresh hold-out,
which by its recipe holds none of those addresses; there the model ranks as model 1.2 does, catches
as much at an equal number of false alarms, and at its own threshold raises 69 fewer false alarms
and catches 151 fewer phishing URLs of 4,432, because the limit on small sites went from 2% to 1.5%
by a rule fixed in advance. Five of its seventeen targets are not met: two by 0.15 and 0.52 points
of false alarms on a crawl month that the threshold had not seen, one by 0.0005 of PR-AUC, one by
design, and one because typing errors of names that are on no list cannot be told from ordinary
names. Whoever prefers the trade of 1.2 changes one number and retrains; the table of section 18.2
says what it buys.

## 19. v1.4: plan, results and what they are worth

Plan: `docs/BRIEF_V1_4.md` with its two amendments. Reports: `reports/v14_scorecard.md`, `v14_months.md`,
`v14_long_tail_options.md`, `v14_phase_b.md`, `training.md`. Decisions D-104 to D-115.

### 19.1 The target table

| # | Target | Measured | Verdict |
|---:|---|---|---|
| 1 | A new hold-out, disjoint by registered domain, frozen by its hash | 12,000 rows (H14), and 7,708 of December | PASS |
| 2 | Model 1.3 scored on both before any v1.4 model | both baselines on file | PASS |
| 3 | Calibration: sigmoid, unless isotonic gains 0.0010 of log loss without losing PR-AUC | sigmoid; isotonic gains 0.0003 and loses 0.0014 of PR-AUC | PASS |
| 4 | The rate of every crawl month with its interval | five months for model 1.3 (19.4), three for 1.4 | PASS |
| 5 | H14: legitimate URLs at High at most 0.5 points above 1.3; recall at the false alarms of 1.3 at most 1 point below | 0.95% (1.3: 1.36%); 74.26% (1.3: 71.34%) | PASS |
| 6 | The targeted sets keep the limits of v1.3 | sign-in 9 and 19 of 440; look-alikes 118 of 118; hosted 78 of 78; other alphabets 22 of 437; Blogspot 30 of 30; tenants 40 of 40 and 38 of 40; unlisted look-alikes 97 (1.3: 95) | PASS, with the two reservations of 19.6 |
| 7 | Everything pinned by hash, the suite passes, a fresh copy gives the same model | 1,676 tests; model, tables and scorecard identical by SHA-256 (`docs/PROGRESS.md`, v1.4 final audit) | PASS |
| 8 | December: crawled legitimate pages at High at most 2.0% | 1.45% (1.3: 1.80%) | PASS |
| 9 | December: recall at the number of false alarms of 1.3 at least 1.0 point above 1.3 | 75.23% against 70.92%, +4.30 points | PASS |
| 10 | December: PR-AUC above 1.3 | 0.8923 against 0.8654 | PASS |
| 11 | December: recall at each model's own threshold at most 2.0 points below 1.3 | 73.39% against 70.85%, +2.54 points | PASS |

### 19.2 December: the set that decides

6,291 legitimate pages from 692 index blocks of the crawl of 1 to 14 December 2026 and 1,417 phishing
links on domains that the older list does not name. The month and the list are not those of any
training row, and the set was scored by model 1.3 before any v1.4 model existed and by one recipe of
v1.4 after every choice. The intervals draw the legitimate pages by index block and the phishing rows
one by one, 2,000 times.

| | 1.4 | 1.3 | Difference | 95% interval |
|---|---:|---:|---:|---|
| Recall at the 113 false alarms of 1.3 | 75.23% | 70.92% | +4.30 points | +2.75 to +5.72 |
| Recall, each at its own threshold | 73.39% | 70.85% | +2.54 points | +1.62 to +3.53 |
| Legitimate pages at High | 1.45% | 1.80% | -0.35 points | -0.57 to -0.15 |
| PR-AUC | 0.8923 | 0.8654 | +0.0269 | +0.0226 to +0.0311 |

At its own threshold 1.4 repairs 26 false alarms and makes 4 new ones; it catches 44 phishing links that
1.3 missed and misses 8 that 1.3 caught. The PR-AUC is lower than on the older sets for both models
because the set holds 18% phishing instead of 37%; it can be compared between the two models and not
with other sections.

### 19.3 The number that matters most in use: the newest links

| Phishing on December, at the number of false alarms of 1.3 | Rows | 1.4 | 1.3 |
|---|---:|---:|---:|
| on domains that the list named by October | 1,189 | 83.8% | 80.0% |
| on domains first named after October | 228 | 30.7% | 23.7% |

A list that has named a domain has had time to see a campaign, and the training data comes from such
lists. On domains that appeared after everything the model could have learned from, it catches fewer
than one in three, and at the threshold it ships with about one in four (59 of 228, 25.9%; 1.3: 54). Almost all of them (219 of 228) are bare domains with nothing after the host, and
many imitate names that are on no brand list: regional US banks and crypto wallets (`en-navyfederal.com`,
`camdennationalbank-us.com`, `do-ledger.at`, `app-exodus.at`). Read as a user would meet it, the recall
of 73% at its own threshold is an upper end and the 26% a lower one. This was read after the final evaluation and changed
nothing in 1.4; it is the first item for v1.5.

### 19.4 False alarms by month (target 4)

Phase B had only November and called the drift between months unmeasured. The project has pages of five
months. Model 1.3 at its own threshold, crawled legitimate pages:

| Month | Pages | At High | Rate | 95% interval by index block |
|---|---:|---:|---:|---|
| August | 6,291 | 106 | 1.68% | 1.22% to 2.23% |
| September | 6,291 | 160 | 2.54% | 1.62% to 3.68% |
| October | 6,291 | 122 | 1.94% | 1.33% to 2.66% |
| November (the month of the training data) | 12,582 | 201 | 1.60% | 1.25% to 1.97% |
| December | 6,291 | 113 | 1.80% | 1.16% to 2.55% |

The four other months together stand 0.39 points above November, with an interval of -0.14 to +0.91: a
month effect is possible and not shown. Pages of one index block are neighbours in the alphabet and
often one ending or one hoster, so false alarms come in groups, and an interval that treats every page as
a draw of its own is too narrow (0.8 points wide for September instead of 2.1). **This corrects v1.3**, which read the difference between
its limit and its hold-out (1.5% set, 2.15% found) as a property of new months ("a factor of up to 1.5").
Much of it can be chance of which blocks were read.

### 19.5 What changed in the model

**The spent hold-outs are training data.** Trial with fixed settings (C = 3), rule of choice written first
(brief, 6.4): the hold-outs of v1.1 (L) and v1.2 (H12) in training, judged on that of v1.3 (H13):

| Added to the training data of 1.3 | Judged on | Recall at the false alarms of 1.3 there | PR-AUC | Validation PR-AUC |
|---|---|---:|---:|---:|
| nothing | H13 (163) | 78.34% | 0.9482 | 0.9446 |
| L and H12 (**released**) | H13 | 82.94% | 0.9619 | 0.9441 |
| H12 | H13 | 82.94% | 0.9617 | 0.9447 |
| L | H13 | 78.20% | 0.9486 | 0.9439 |
| nothing | H12 (123) | 78.36% | 0.9571 | 0.9446 |
| L and H13 | H12 | 82.29% | 0.9693 | 0.9437 |
| L | H12 | 77.01% | 0.9562 | 0.9439 |

What helps is recent phishing of another list than the older one; the hold-out of November (L) adds
nothing, which is what D-085 had found for more data of its kind. 218 more phishing rows of H13 are
caught and 14 fewer, on 213 registered domains; 8 repeat the path of a learned row; 42% of the gained
hosts share half or more of their letter groups with a learned phishing host. The model learns the
names of campaigns, and 19.3 shows how that ages.

**The limits are read on two months without training rows.** Long-tail data for the thresholds: H13
(September) and 6,291 pages of August. The limit stays 1.5%. Reading it on each month separately was built
first and dropped before any evaluation set was scored (brief, amendment 2): September and August cannot
be told apart (+0.60 points, -0.23 to +1.60), and the stricter threshold missed 7 of the 30 Blogspot
addresses that must be caught.

**Calibration has a margin.** Under the rule of v1.3 this build would have switched to isotonic for a gain
of 0.0003 of log loss and a loss of 0.0014 of PR-AUC.

The features, the lists, the normalisation, the wording of the reasons and the model family are those of
1.3. The recipe of 1.3 can still be computed from the live code, and its model runs from the archive.

### 19.6 Where 1.4 is worse than 1.3

- Two bare look-alikes of `wikipedia.org` fell from Medium to Low: `wikipedіa.org/` with a Cyrillic letter
  (0.68 to 0.45; Medium starts at 0.4535) and `vvikipedia.org/` (0.67 to 0.42). With a sign-in path
  both are High, and the look-alike is named in the reasons. Found by the regression tests after the
  final evaluation, therefore recorded and not repaired (D-115). *Corrected on 2026-12-22: this said "with anything after the host". With
  the path of an ordinary page both are mostly Low, see 20.8.* In turn three typing errors rose from Low
  to Medium and 12 of 40 are High (9 with 1.3).
- **Legitimate sites under `.uk.com`: 11 of 22 on the test split are at High, 1 with 1.3.** They are 10 of the 19
  new false alarms there (13 are gone, 89 became 95). The platform list takes `uk.com` for a place where
  anyone can publish, because the Public Suffix List names it in its private section; it is an ending under
  which names are sold. The error is as old as that list. No training row is under `.uk.com`; a bare address
  there scored 0.70 in the median and scores 0.83 to 0.84, on both sides of the threshold. No evaluation set and
  no targeted set has a legitimate address of this kind, so none of the targets shows it. Found when the model
  card was brought up to date, recorded and not repaired (D-116).
- At its own threshold it catches a little less on the two oldest sets: 70.69% against 71.50% on the
  validation split, 71.68% against 72.27% on the test split of 1.0, and 70.94% against 71.34% on H14, with
  0.46%, 0.38% and 0.95% false alarms against 0.55%, 0.35% and 1.36%.
- Two standing limits that 1.3 was held to and missed are not among the targets of v1.4, and 1.4 misses
  them too: validation recall of at least 74.35% (70.69%; 1.3: 71.50%) and at least 116 of the 128
  look-alikes of names on no brand list (97; 1.3: 95). All 31 that are not at High are typing errors (28)
  or bare addresses (3); with a path every look-alike of this set that is not a typing error is High. All paths of the set are
  sign-in paths (20.8).
- The Blogspot line of target 6 passes on a set that had a part in the choice of the limit, so it is a
  check that nothing broke and no evidence that the model is good at it.

### 19.7 How far each number can be trusted

December is a first look, once, at a later month, and its intervals say what chance could do. It is one
set of one month: its legitimate labels are presumed, its phishing is what one list names. H14 shares its
month and mostly its list with the training additions and is a second opinion only. The test split of 1.0
has now been scored for the fifth release. The links first listed after October are 228 rows.

## 20. v1.5: new phishing, sold endings, wallets

Plan: `docs/BRIEF_V1_5.md`. Reports: `reports/v15_scorecard.md`, `v15_gain.md`, `v15_long_tail_options.md`,
`v15_baseline.json`. Decisions D-117 to D-125.

### 20.1 The target table

| # | Target | Measured | Verdict |
|---:|---|---|---|
| 1 | E: 10,723 rows, disjoint, frozen by its hash | 10,723 rows, 4,432 of them phishing | PASS |
| 2 | Model 1.4 scored once on E, S and M before any v1.5 model | verdicts on file for all three | PASS |
| 3 | E: recall at the false alarms of 1.4 at least 1.5 points above 1.4 | 57.63% against 50.81%, +6.81 points | PASS |
| 4 | E: PR-AUC above 1.4 | 0.9090 against 0.8875 | PASS |
| 5 | E: crawled legitimate pages at High at most 2.0% | 2.02%, 127 pages (1.4: 1.86%) | **FAIL**, by two pages |
| 6 | E: recall at each model's own threshold not below 1.4 | 59.12% against 50.79% | PASS |
| 7 | M: recall at least 10 points above 1.4 | 64.05% against 42.50% | PASS |
| 8 | S, frozen half: legitimate sites at High at most half the rate of 1.4 | 9.84% against 86.78% | PASS |
| 9 | S, frozen half: phishing at High no more than 5 points below 1.4 | 50.19% against 97.23% | **FAIL** |
| 10 | No look-alike at Low in the fixed look-alike sets | 0 of 118; 17 of 128 unlisted (1.4: 20) | **FAIL** |
| 11 | No loss against 1.4 on the fixed sets | 8 of 10 counts equal or better; fake blogs 27 against 30, unlisted look-alikes 96 against 97 | **FAIL** |
| 12 | Validation recall no more than 2.0 points below 1.4 | 69.85% against 70.69% | PASS |
| 13 | Everything pinned, suite, fresh copy, rollback | `docs/PROGRESS.md`, v1.5 final audit | PASS |

Targets 10 and 11 were known to fail before the evaluation sets were opened, and the log says so. Target 9 was
expected to fail: the brief was written before the baseline showed that 1.4 calls 87% of the ordinary sites
under sold endings phishing. A model that calls everything phishing catches all of it. The target stays as it was written.

### 20.2 E: the set that decides

4,432 domains that the warning list of CERT Polska first named between 1 and 22 December 2026 and 6,291 pages from
695 index blocks of the December crawl that no set had read. None of these domains is in a training table. No row was taken from that list for training either, of any month;
102 other domains of it are in the training data because another list names them too. The intervals redraw whole index blocks and whole days of listing, 2,000 times, because campaigns are listed together.

*Added with 1.6:* the 4,432 domains are a random sample, drawn with a fixed seed, of the 14,917 usable ones that the list first named in these three weeks. This section did not say so (D-126). The numbers below stand.

| | 1.5 | 1.4 | Difference | 95% interval |
|---|---:|---:|---:|---|
| Recall at the 117 false alarms of 1.4 | 57.63% | 50.81% | +6.81 points | +3.30 to +9.60 |
| Recall, each at its own threshold | 59.12% | 50.79% | +8.33 points | +7.15 to +9.49 |
| Legitimate pages at High | 2.02% | 1.86% | +0.16 points | -0.11 to +0.52 |
| PR-AUC | 0.9090 | 0.8875 | +0.0215 | +0.0172 to +0.0259 |

At its own threshold 1.5 catches 406 domains that 1.4 missed and misses 37 that 1.4 caught; it repairs 12 false alarms and
makes 22 new ones.

### 20.3 Where the gain comes from

The gain is more than twice what was expected (2 to 3 points), and the older CERT entries of the development data had shown
0.9. So it was taken apart (`scripts/analyze_gain_v15.py`, after the evaluation). There is no leak: E shares no domain with any training
table, and without names that match a training row apart from digits and ending the gain is 6.86 points. It is an effect of three endings:

| Phishing of E, at the 117 false alarms of 1.4 | Rows | 1.4 | 1.5 |
|---|---:|---:|---:|
| all | 4,432 | 50.8% | 57.6% |
| **without `.casa`, `.pro`, `.digital`** | 3,580 | 53.0% | **54.6%** |
| `.casa` | 238 | 2.1% | 40.8% |
| `.pro` | 225 | 29.3% | 67.6% |
| `.digital` | 389 | 72.5% | 90.5% |
| `.com` | 607 | 4.4% | 5.8% |
| `.net` | 259 | 1.9% | 3.5% |
| `.org` | 154 | 0.0% | 0.0% |

At its own threshold 1.5 catches 6.3% of `.com`, 4.2% of `.net` and none of `.org` (1.4: 4.4%, 1.9%, none), and 55.6% of the domains outside the three endings (1.4: 53.0%).

Honest sites with these endings pay for it. Home pages of the December crawl on domains that no table holds, at High:

| Sites | Number | 1.4 | 1.5 |
|---|---:|---:|---:|
| all | 10,947 | 1.7% | 2.0% |
| without the three endings | 10,888 | 1.7% | 1.8% |
| `.pro` | 59 | 5.1% (3) | **33.9% (20)** |

The crawl sample has no ordinary site under `.casa` or `.digital`, so the price there is NOT VERIFIED.

What follows: the honest number for new phishing in general is +1.6 points, not +6.8. And a plain name under `.com`,
`.net` or `.org` is still out of reach of a model that reads only the address.

### 20.4 S: endings that are sold

| At High | Rows | 1.4 | 1.5 | 95% interval of 1.5 |
|---|---:|---:|---:|---|
| Frozen half, ordinary sites | 1,535 | 86.78% | 9.84% | 6.94% to 13.12% |
| Frozen half, phishing | 1,046 | 97.23% | 50.19% | 47.04% to 53.25% |
| Development half, ordinary sites | 1,565 | 84.92% | 8.43% | 5.95% to 11.27% |
| Development half, phishing | 995 | 96.18% | 51.36% | 48.14% to 54.47% |

The step back of 1.4 (D-116) was far larger than its 11 of 22 `.uk.com` sites had suggested. On the test split none of those 22 is at High now.
9.84% is still five times the rate of other small sites: names under these endings look like phishing to the n-grams.

### 20.5 M: how far a list carries

2,000 domains that MetaMask's list gained in December: 64.05% at High against 42.50% (+21.55 points, 95% interval +19.85 to +23.40). 1.5 has
learned from 15,000 older entries of the same list. This shows what fresh entries of a known list are worth and says
nothing about other phishing.

### 20.6 What was tried on development data

Recall at the 91 false alarms of 1.4 on the spent December set; "CERT" is 8,000 domains listed from September to November.

| Variant | CERT | December phishing | Validation PR-AUC | Ordinary sold names at High |
|---|---:|---:|---:|---:|
| 1.4 | 42.51% | 73.47% | 0.9441 | 84.9% |
| Sold endings | 40.96% | 74.17% | 0.9441 | 7.6% |
| Sold endings, wallet names | 41.59% | 75.94% | 0.9437 | 7.9% |
| Sold endings, MetaMask | 43.79% | 76.78% | 0.9431 | 8.2% |
| **All (released)** | 43.41% | 78.26% | 0.9430 | 8.5% |

Before the brief, 15,000 older CERT entries had been tried as training data as well: +18 points on later CERT entries and nothing on any other source.
**A list mostly teaches its own style.** That is why the list that judges is not one the model learns from.
A register of 4,087 bank domains, which the last handoff called the most promising step, does not help: such names stand in 0.68% of ordinary
addresses and 0.12% to 0.64% of phishing.

### 20.7 Where 1.5 is worse than 1.4

- Ordinary sites under `.pro` (20.3, D-123).
- Three of 30 invented fake blogs with a tell-tale name are Medium (0.816 to 0.842; High starts at 0.8486). This breaks a limit that has
  stood since 1.3 (29 of 30). They had been close to the limit before: the recipe of 1.4 fitted again gives 28. With the lure pages of the set all are High (D-121); with an ordinary
  page behind the name 52% are, 24% are Low, and 1.4 was no better (53% and 22%).
- At its own threshold it catches a little less on the two oldest sets: 69.85% against 70.69% on validation, 70.81% against 71.68% on
  the test split of 1.0, with 0.43% and 0.34% false alarms against 0.46% and 0.38%.
- The two standing limits that 1.4 missed are missed again: validation recall of 74.35%, and 116 of the 128 unlisted look-alikes (96).

Repaired: `wikipedіa.org/` and `vvikipedia.org/` are Medium again (71.6% and 75.1%, by the model itself). The lowest level for look-alikes changes
no address of the seven fixed sets or of E, and 1 of 53,044 ordinary and 1 of 25,112 phishing addresses of the development data. What it is for shows in 20.8.

### 20.8 Look-alikes with an ordinary page behind the name

The report of 1.4 said of two look-alikes that "with a path both are High". A second reader tried 16 endings and found four at Medium and one at Low.
The cause: **every path in the look-alike sets is a lure** (`/login`, `/unlock`, `/tracking/pay`), and so is nearly every path in the other invented sets, so "with a path" had
only ever been tested with lures. `scripts/analyze_lookalike_paths_v15.py` gives the hosts of those sets the paths of real pages of the validation split,
50 ordinary ones and 50 from phishing. 84 hosts are look-alike spellings that the rule of D-119 can read.

| What follows the name | Addresses | 1.3: High / Medium / Low | 1.4 | 1.5 |
|---|---:|---:|---:|---:|
| the path of a real ordinary page | 4,200 | 28% / 23% / 49% | 19% / 19% / **62%** | 27% / 73% / **0%** |
| the path of a real phishing page | 4,200 | 99% / 1% / 0% | 98% / 1% / 0% | 99% / 1% / 0% |
| nothing | 84 | 95% / 5% / 0% | 90% / 7% / 2% | 93% / 7% / 0% |

- **1.4 was a step back here as well**, larger than the two bare names of D-115 had shown. It concerns listed brands (`paypa1`: 64% Low) as much as others (60%).
- **1.5 repairs the worst of it.** None is Low. 48% of the 4,200 are Medium only because of the lowest level for look-alikes; the model alone would have called them Low.
- **It does not solve it.** The text of a news-like path outweighs the look-alike. A brand in the subdomain or in a compound name (`paypal-secure...`) holds: 99% and 97% High.
- Fake blogs on Blogspot with an ordinary page behind a tell-tale name are High in 52% of cases and Low in 24%. No rule sets a lowest level for them.

These addresses are put together, not observed. They compare models; they do not say how often phishing looks like this. On the real phishing of the development data
the lowest level changes 1 address of 25,112, so such addresses are rare there. E holds host names only and cannot answer it.

### 20.9 How far each number can be trusted

E is a first look, once, at a list that no training row was taken from. It holds host names only, it covers what Polish users meet, and it names fake
shops and fake investment sites besides phishing. Its legitimate labels are presumed. The analysis of 20.3 was made after the evaluation, so its
three endings were picked because they gained most; the 1.6 points for the rest are therefore a cautious number, not an unbiased one.
S, M and E are spent.

*Added with 1.6:* the list held 10,485 more usable domains of the same three weeks that 1.5 had never read. The report on 1.5 said that a fair test of a next release
had to wait for phishing listed after 22 December 2026. That was wrong: set F of 1.6 is another random sample of 4,432 from them (section 21).

## 21. v1.6: a page cannot vouch for a lure name, and a repair that had learned a shortcut

Plan: `docs/BRIEF_V1_6.md`. Reports: `reports/v16_scorecard.md`, `v16_additions.md`, `v16_endings.md`, `v16_long_tail_options.md`,
`v16_baseline.json`. Decisions D-126 to D-143.

**In short.** 1.6 has the weights and the thresholds of 1.5, bit for bit, and one new rule: what follows a lure name can no longer lower its verdict. On the 154,138 real addresses of eleven tables every level is that of 1.5.
The main aim, fewer ordinary sites called phishing because of the ending of their name, was **not reached**. A first model of 1.6 had passed twelve of thirteen targets. It was not released: it had learned a shortcut that
one of my own evaluation sets rewarded (21.3).

### 21.1 The target table

| # | Target | Measured | Verdict |
|---:|---|---|---|
| 1 | F, N and L: as described, disjoint, frozen by their hashes | 10,723, 6,331 and 1,500 rows; no shared domain; nothing of what N was collected from is trained on | PASS |
| 2 | Model 1.5 scored once on F, N and L before any v1.6 model | verdicts on file for all three | PASS |
| 3 | N, frozen: ordinary sites at High at most half the rate of 1.5 | 45.29%, as in 1.5 | **FAIL** |
| 4 | N, frozen: ordinary sites at Medium or High at most two thirds of the rate of 1.5 | 80.73%, as in 1.5 | **FAIL** |
| 5 | N, frozen, endings weighted by how common they are: at High below 1.5 | 29.09%, as in 1.5 | **FAIL** |
| 6 | F: crawled ordinary pages at High at most 2.0% | 1.46%, 92 pages, as in 1.5; F holds too few pages under the endings in question (21.6) | PASS |
| 7 | F: phishing at High no more than 7 points below 1.5 | 55.10%, as in 1.5 | PASS |
| 8 | F: phishing at Medium or High no more than 2 points below 1.5 | 80.80%, as in 1.5 | PASS |
| 9 | F's phishing under distrusted endings, against N: recall with one site in ten flagged at least 10 points above 1.5 | 23.92%, as in 1.5 | **FAIL** |
| 10 | L, the four kinds that the rule reads: never at a lower level with an ordinary page behind the name | 0 of 960 pages lower the level (1.5: 169) | PASS |
| 11 | Spent sets: MetaMask's December names and the December links at most 1 point below 1.5; ordinary sites under sold endings at most 1 point above | 64.05%, 78.33% and 9.84%, as in 1.5 | PASS |
| 12 | No loss against 1.5 on the fixed sets, no look-alike at Low | no count is worse; 17 typing errors at Low, as in 1.5 | **FAIL** |
| 13 | Validation recall no more than 1.0 point below 1.5 | 69.85%, as in 1.5 | PASS |
| 14 | Everything pinned, suite, fresh copy, rollback | `docs/PROGRESS.md`, v1.6 final audit | PASS |

Targets 6, 7, 8, 11 and 13 were written as limits for a model with new training data. This one has none, so meeting them says nothing. **Target 10 is what 1.6 brings.** Target 12 was written badly: 1.5 had 17 typing
errors at Low that no rule reads, so "none" could not be met.

### 21.2 The open problem: under some endings the ending is the verdict

D-123 recorded that 1.5 calls 20 of 59 ordinary `.pro` sites phishing. The names of 400 ordinary `.com` sites with other endings showed that `.pro` was one of many (`scripts/analyze_endings_v16.py`): under 143 of 597 endings
1.5 calls at least 5% of these names High, under 63 more than half, under `.top`, `.ml` and `.cf` all of them. In its training data 22,557 phishing domains stand under the 143 endings next to 1,428 ordinary ones.
All of this holds for 1.6 unchanged:

| | Rows | At High |
|---|---:|---:|
| Ordinary pages drawn at random from the crawls of August, September and December (four samples), under the 143 endings | 772 | **37.6%** |
| ... under all other endings | 24,392 | 0.55% |
| N: ordinary sites that two crawls eight weeks apart have seen, frozen part, 139 endings | 3,685 | **45.3%** |
| ... known by their home page | 2,038 | 50.0% |
| ... known by a deeper page | 1,647 | 39.5% |
| F: new phishing domains under the 143 endings | 3,111 | 76.5% |
| ... under all other endings | 1,321 | 4.8% |

The 143 endings hold 3% of the random pages and 68% of the false alarms on them (290 of 424). They also hold 2,379 of the 2,442 new phishing domains that F shows at High.
**Catching new phishing and accusing ordinary sites are one habit here**, and a detection rate should never be quoted without the rate of its ordinary neighbours. With one ordinary site in ten flagged, 1.6 finds 23.9%
of the new phishing under these endings; compared only with ordinary sites of the same ending its AUC is 0.692.

Ordinary sites of N at High, endings with 25 or more: `.xyz` and `.sbs` 100%, `.gq` 98%, `.ml` 95%, `.top` 94%, `.vip` 93%, `.icu` 91%, `.cloud` 74%, `.live` and `.online` 68%, `.site` 65%, `.digital` 58%, `.pro` 35%, `.dev` 20%, `.app` 18%, `.cn` 16%, `.shop` 6%.
New phishing of F at High: `.digital` 93%, `.pro` 69%, `.casa` 51%, `.shop` 44%, `.com` 5%, `.net` 4%, `.org` 1%.

### 21.3 The first model of 1.6, and why it was not released

It had 27,134 more training rows under these endings: 4,596 ordinary sites that two crawls had seen, and 22,538 listed phishing domains, in amounts fixed by a rule. Its scorecard looked like a success: ordinary sites of N at High 18.8% instead
of 45.3%, new phishing at High 50.8% instead of 55.1%, twelve of thirteen targets met. Then a sentence of mine did not stand up to a check (that the gap between two December samples was chance), and the search for the real reason led here:

**45% of the added ordinary sites came with a path, and none of the added phishing domains did.** So the model learned that under these endings a path means a harmless page. N had been built by the same code, has the same mix, and rewarded it.

| | 1.5 | The first model |
|---|---:|---:|
| 400 phishing names of F under these endings, each with three paths of ordinary crawled pages: Low (as bare names 1.5 has 1% at Low) | 25% | **62%** |
| Real phishing pages with a path under these endings (3,234): High | 99.0% | **95.9%** |
| N, sites known by a deeper page: High | 39.5% | 6.9% |
| N, home pages: High | 50.0% | 28.4% |
| ... endings weighted by how common they are | 31.6% | **27.7%** |
| Phishing found when one home page of N in ten is flagged | 24.8% | 30.0% |

Whoever hides a phishing page behind a harmless-looking path under `.xyz` would have had an easier time than with 1.5, and for ordinary home pages under the common endings little got better. The reports of that model are kept in
`reports/archive/v1.6_rejected/`, with a note that they are not to be quoted.

### 21.4 Can the additions be repaired? Six rules, five variants

The rules were written down before the first trial (`docs/PROGRESS.md`, Phase E2). `scripts/compare_additions_v16.py` repeats the trials, on spent sets and with the usual rules for the thresholds. The fits are not calibrated, and N
means both of its parts here, so the column "data of 1.5" differs a little from the figures above.

| Rule: allowed difference from the data of 1.5 | Data of 1.5 | As the first model | Ordinary sites without their pages | ... and no listed phishing | ... and half of it | 45% of the listed phishing as links with a path |
|---|---:|---:|---:|---:|---:|---:|
| 1. Phishing names with the path of an ordinary page, Low: +2 | 22.9% | 61.8% | 28.5% | 37.8% | 31.5% | 49.1% |
| 2. Real phishing pages with a path, High: -1 | 98.7% | 95.0% | 98.7% | 97.9% | 98.5% | 97.1% |
| 3. N, home pages, High: -10 | 48.0% | 26.9% | 23.0% | 13.6% | 19.6% | 25.4% |
| ... endings weighted: -5 | 28.4% | 25.7% | 21.4% | 13.2% | 18.5% | 22.6% |
| 4. Ordinary pages of E and F, High: not more | 1.64% | 1.68% | 1.59% | 1.49% | 1.56% | 1.70% |
| 5. Phishing of E and F, High: -5 | 56.8% | 51.7% | 51.1% | 35.9% | 45.1% | 50.8% |
| ... with as many false alarms as the data of 1.5: -1 | 56.8% | 50.9% | 51.7% | 37.5% | 46.1% | 50.5% |
| 6. Validation recall: -1 | 69.7% | 70.5% | 71.1% | 70.8% | 71.3% | 71.0% |
| **Rules met** | | 1 of 6 | 4 of 6 | 4 of 6 | 4 of 6 | 2 of 6 |

None meets all six; rules 1 and 5 fail everywhere. It is no question of the threshold: at 60, 120, 206, 300 and 450 false alarms on ordinary crawled pages the data of 1.5 finds more new phishing than any variant. On pages drawn at random the variants
do not tell the two kinds apart better either (AUC under the 143 endings 0.774; the variants 0.744 to 0.766).

**What that teaches.** A bare name such as `easelane.shop` does not show in its text which kind it is. What the ending says is unfair to the ordinary owner, and it is most of what the text of such an address says at all. More rows move the balance between
accused sites and missed phishing; they do not improve it. A better balance needs something the address does not carry, for instance how long a name has existed.

**What can be chosen without new data** is how strict the word "phishing" is under these endings. High could start later there than at 0.8486; everything between the two limits would then be Medium. Measured for the next brief on spent sets with the released model
(`scratch/tools/v16e_own_limit.py`; not part of 1.6):

| High under the 143 endings from | 0.8486 (1.6) | 0.90 | 0.95 | 0.97 | 0.99 |
|---|---:|---:|---:|---:|---:|
| Ordinary pages drawn at random, under the 143 endings (772): High | 37.6% | 29.0% | 19.8% | 13.7% | 5.2% |
| ... all (25,164): High | 1.68% | 1.42% | 1.14% | 0.95% | 0.69% |
| N, frozen (3,685): High | 45.3% | 35.7% | 24.3% | 18.3% | 9.7% |
| New phishing (E and F, 8,864): High | 57.1% | 49.6% | 38.4% | 31.6% | 21.9% |
| Validation recall | 69.85% | 69.06% | 67.66% | 66.82% | 64.59% |

The share at Medium or High stays as it is (81.4% of the new phishing). At 0.95 half as many ordinary pages under these endings are accused, and a third less new phishing is called phishing. That is a choice and no better detector. A second idea, High only when the address would be at least Medium with
`.com` in place of its ending, was worse: with a fifth of N accused it found 42% of the phishing under these endings, the later limit 45% (`scratch/tools/v16e_ending_cap.py`, `v16e_check_c.py`).

**Decided after the release, by the user: keep it strict** (D-144, 2026-12-22). High keeps one limit for every ending; none of the later limits above is taken.

### 21.5 L: a page behind a lure name

Whoever puts a page on a look-alike of a bank chooses its path. The rule of 1.6 (D-127) judges a lure name by the name alone when that gives the higher probability. L has 60 invented names of each kind, each alone and with
four paths of real ordinary pages:

| Kind | Alone, both: High / Medium / Low | With a page, 1.5 | Milder than alone | With a page, 1.6 | Milder than alone |
|---|---:|---:|---:|---:|---:|
| a letter of another alphabet | 58 / 2 / 0 | 186 / 54 / 0 | 50 | 236 / 4 / 0 | **0** |
| a digit | 60 / 0 / 0 | 180 / 60 / 0 | 60 | 240 / 0 / 0 | **0** |
| a pair of letters | 60 / 0 / 0 | 181 / 59 / 0 | 59 | 240 / 0 / 0 | **0** |
| sign-in words on a platform | 60 / 0 / 0 | 240 / 0 / 0 | 0 | 240 / 0 / 0 | 0 |
| a typing error (no rule) | 2 / 8 / 50 | 9 / 36 / 195 | 27 | 9 / 36 / 195 | 27 |

On the 4,200 look-alikes that 1.5 was measured on (84 names, each with the paths of 50 real ordinary pages) 27% were High and 73% Medium. Now 93% are High and 7% Medium, the shares that the bare names have as well.

The zeros say that the rule works, which its construction promises. They are no rate of anything on the web. **On real addresses the rule has shown no effect yet**: of the 154,138 rows of eleven tables 990 have a lure name, 139 of these a path as well, the rule raised
the probability of four, and no level changed. The phishing lists hold mostly bare names and pages with sign-in words. The rule closes a door that an attacker could use; it is no gain in detection. It also cost nothing: of 100,305 ordinary rows it raised one, by no level.

**A port was forgotten at first.** L holds pages only. When other ways to soften a verdict were tried in the final check (`scratch/tools/v16e_other_ways.py`), a bare port (`https://paypa1.com:8443/`) took 13 of the 180 look-alikes from High to Medium. A port now counts as something that follows the name
(D-142). Of 423,694 rows of all tables and test sets that condition touches one, a training row, so no figure of this section depends on it; the whole evaluation was repeated with the corrected code and gave the same figures.

Three gaps stay. No rule reads a typing error (`gogle`), so a page behind one can still help it. The rule reads a name on a platform only by its sign-in words: of 1,500 addresses of invented fake blogs with an ordinary page 24% are Low, as in 1.5. And a subdomain stands in front of the name, not behind it: with
40 real, ordinary subdomains in front of the 180 look-alikes the level is milder in 11 of 7,200 cases (0.2%), never Low.

### 21.6 How far each number can be trusted

- **F shows too few false alarms.** Its random index blocks leave out all the blocks that had been read to collect sites under the 143 endings, so only 2.5% of its ordinary pages stand under them; in E, drawn without that, it is 4.4%. The four samples, same model:

  | Ordinary crawled pages | Pages | Under the 143 endings | At High | ... of those | ... of all others |
  |---|---:|---:|---:|---:|---:|
  | August | 6,291 | 133 (2.1%) | 1.19% | 37 of 133 | 0.62% |
  | September | 6,291 | 204 (3.2%) | 2.07% | 93 of 204 | 0.61% |
  | December, E | 6,291 | 277 (4.4%) | 2.02% | 101 of 277 | 0.43% |
  | December, F | 6,291 | 158 (2.5%) | 1.46% | 59 of 158 | 0.54% |

  With the share of E, F would show 2.16%. "About 1% to 2% of ordinary pages" is what these samples support, and the share of the 143 endings decides where in that range a sample falls.
- **F is not a new month.** E of 1.5 was a random sample of 4,432 of the 14,917 usable December domains of the list, which section 20 did not say. F is another sample of the same list and the same three weeks. About 6,000 of these domains are still unread.
- **F, N and L were scored twice in 1.6**, by the first model and by the released one; `reports/v16_holdout_uses.json` names both. Nothing of the released model was chosen on them: its data are those of 1.5, whose verdicts were stored before any 1.6 model existed, and the rule comes from
  no data (D-140). They are spent now.
- **"Ordinary" in N is presumed.** A phishing site that lived for eight weeks and that no list names counts as ordinary. N also holds only sites with at least five known pages: it says nothing about a site that opened last week. Read its home pages and its deeper pages apart.
- The page behind a name in L is real, the name is invented.

### 21.7 The fixed and the spent sets

Every count is that of 1.5:

| Set | High / Medium / Low |
|---|---:|
| Legitimate sign-in pages (440) | 9 / 9 / 422 |
| Look-alikes and brand tricks (118) | 118 / 0 / 0 |
| Phishing on hosting platforms (78) | 78 / 0 / 0 |
| Legitimate sites with names in other alphabets (437) | 19 / 72 / 346 |
| Blogspot country addresses (40) | 27 / 13 / 0 |
| Names that tenants chose on platforms (80) | 76 / 2 / 2 |
| Look-alikes of names on no brand list (128) | 96 / 15 / 17 |

Challenge set: 70 of 76. Validation: PR-AUC 0.9430, recall 69.85%, false-positive rate 0.43%. Test split of 1.0, seventh use: 0.9503, 70.81%, 0.34%. The standing limits of 1.3 that 1.5 missed are missed again: validation recall of 74.35%,
116 of the 128 unlisted look-alikes (96), 29 of 30 fake blogs with a page or a tell-tale name (27).

### 21.8 Counted for the first time: a digit in the name

Of the 1,131 ordinary crawled sites of September and December with a digit in the name 11.2% are at High, of the 18,504 without one 1.2%; under `.com`, `.net` and `.org` 5.6% and 0.3%. Phishing uses digits more often, and here too the ordinary owner pays. This is so in 1.5 and in 1.6.

## 22. v1.7: a name that the July crawl fetched is not judged by its ending

Release 1.7 (2026-12-22). Brief `docs/BRIEF_V1_7.md`, work log `docs/PROGRESS.md` under `# v1.7`, decisions D-144 to D-148 (D-144 was made by the user: "Keep it strict"). Baseline
`reports/v17_baseline.json` (release 1.6, run from its archive), scorecard `reports/v17_scorecard.md`. The weights and both thresholds are those of 1.6, bit for bit; new is one rule (D-146).

### 22.1 The rule

An address is judged with `.com` in place of its ending, when that gives the lower probability, if all of this holds: the ending is one of the 143 distrusted ones (21.2); the host is the
registered domain or that domain with `www.`; the name is no lure name (D-127), holds no brand name and is not on a hosting platform; and the crawl of July 2026 (CC-MAIN-2026-30) fetched
the registered domain with an answer 200. "Judged with `.com`" means: the text of the address and its ending as a category are read with `.com`; every number (length, digits, popularity,
words) stays that of the real address. The list holds 1,520,371 registered domains, read once from 30,614 blocks of the crawl index and bundled; nothing is looked up when an address is checked.
The result carries a note when the rule applied, and its reasons then leave out the ending and the quoted pieces of text, because the model read a text that nobody typed.

### 22.2 What was measured first (spent data only)

| What counts as known | 772 random ordinary pages under the endings: High | New phishing of E and F (8,864): High | Validation recall | Test split recall |
|---|---:|---:|---:|---:|
| Nothing (1.6) | 37.6% | 57.11% | 69.85% | 70.81% |
| Common Crawl's domain graph of May to July 2026, fetched or only linked to (9,784,114 names) | 16.2% | 57.08% | 68.88% | not measured |
| Fetched in July 2026 with an answer 200 (1,520,371 names) | 19.2% | 57.10% | 69.48% | 70.60% |

Each line had conditions written before it was counted (`docs/PROGRESS.md`, phases A and A2). The graph failed the one on validation (0.96 points lost, 0.5 allowed): it also knows names that
pages only link to, among them phishing names of 2024 that lists still link to, and live link shorteners (D-145). The fetched names passed all five, three of them on data that the first
count had not touched: the test split of 1.0 (-0.21 points) and 23,186 older phishing rows of other lists (-0.06 points at High).

### 22.3 Set G

13,331 rows, frozen before any version scored them (SHA-256 `2e27af71...3e1c`), no domain twice and none of any table, set or bundled site:

- **6,053 phishing hosts**: every registered domain that CERT Polska first listed between 1 and 22 December 2026 and that no table, set or other list has, the reserve that E and F left. 4,169 of them are under the 143 endings.
- **6,000 ordinary root pages** of 800 random December blocks drawn from all blocks; 280 (4.7%) are under the endings (E: 4.4%, F: 2.5%, D-138).
- **1,278 ordinary home pages of sites under the endings**, from 300 random December blocks of these endings that no version had read, at most ten sites a block; every free home page was taken
  (the blocks gave 1,290 home pages, fewer than the 2,000 that were hoped for; decided from the counts, before G was built). `cn` 179, `shop` 117, `cc` 102, `app` 95, `biz` 75, `me` 72, `top` 67, `xyz` 53.

"Ordinary" means on no phishing list and in no table; that is presumed, not verified. 1.6 scored G once from its archive; those scores are also the frozen verdicts with which the rollback check puts 1.6 back.

### 22.4 The target table

| # | Target (brief, section 5) | 1.6 | 1.7 | Verdict |
|---:|---|---:|---:|---|
| 1 | G, ordinary sites under the endings: High at least 10 points lower | 33.33% | 21.21% | PASS |
| 2 | ... Medium or High not higher | 80.67% | 50.55% | PASS |
| 3 | G, ordinary root pages: High not higher | 3.37% | 2.65% | PASS |
| 4 | G, phishing: High and Medium or High at most 1.0 point lower | 53.63%; 79.56% | 53.59%; 79.55% | PASS |
| 5 | G, phishing under the endings: High at most 1.0 point lower | 75.87% | 75.82% | PASS |
| 6 | Test split of 1.0 (eighth use): recall at most 0.5 points lower | 70.81% | 70.60% | PASS |
| 7 | Older phishing (23,186): High at most 0.5 points lower | 73.81% | 73.75% | PASS |
| 8 | Validation recall at most 1.0 point lower | 69.85% | 69.48% | PASS |
| 9 | L and the fixed sets: no count worse | | none worse | PASS |
| 10 | Speed | | 7.6 ms and 2,398 per second on a performance core; 13.8 ms and 1,198 on an efficiency core | PASS |
| 11 | Pinned, suite, fresh copy, rollback of 1.2 to 1.6 | | `docs/PROGRESS.md`, final audit of v1.7 | PASS |
| 12 | The note when the rule applied, no reason about the ending | | 796 of 796, 0 reasons | PASS |

### 22.5 Where the rule acted

In G the rule changed the probability of 668 of the 1,278 ordinary sites under the endings, 124 of the 6,000 ordinary root pages and 4 of the 6,053 phishing domains (2 went from High to
Medium, 1 from Medium to Low, 1 stayed Low). Of the 7,278 ordinary rows 109 went from High to Low, 89 from High to Medium and 364 from Medium to Low; none went up.
PR-AUC on all of G rose from 0.7956 to 0.8313, ROC-AUC from 0.8355 to 0.8626.

**Under the endings the two kinds are told apart better.** Share of G's 4,169 phishing domains under the endings that is found when a given share of G's 1,278 ordinary sites under them is flagged:

| Ordinary sites flagged | 5% | 10% | 20% |
|---|---:|---:|---:|
| 1.6 | 12.62% | 30.06% | 51.72% |
| 1.7 | 20.00% | 37.51% | 71.91% |

On N, whose sites two crawls had to have seen, the same figure at 10% rises from 23.92% to 43.62%; N favours old names, which is why G was built without that condition.

### 22.6 Spent data with the released model

| | 1.6 | 1.7 |
|---|---:|---:|
| New phishing of E and F (8,864): High; Medium or High | 57.11%; 81.41% | 57.10%; 81.41% |
| Random ordinary pages under the endings (772): High | 37.56% | 19.17% |
| Random ordinary pages under all other endings (24,392): High | 0.55% | 0.55% |
| N (3,685): High; Medium or High | 45.29%; 80.73% | 18.59%; 37.99% |
| Validation: recall; false-positive rate | 69.85%; 0.43% | 69.48%; 0.39% |
| Test split of 1.0: PR-AUC; recall; false-positive rate | 0.9503; 70.81%; 0.34% | 0.9506; 70.60%; 0.25% |
| Real sites with a name in another alphabet (437): High / Medium / Low | 19 / 72 / 346 | 5 / 55 / 377 |
| Ordinary sites under sold endings (1,535): High; phishing there (1,046): High | 9.84%; 50.19% | the same |
| Every other fixed set, L, the challenge set (70 of 76) | | the same |

### 22.7 How far each number can be trusted

- **The ordinary label of G's pages and sites is presumed**: on no list and in no table. An unlisted phishing site among them counts as an ordinary site that the rule spared.
- **G's phishing comes from the same list and month as E and F**, which took part in the conditions of the study. It is the whole reserve, so no sample of it was chosen.
- **The rule spares names that existed in July, whatever they do now.** Phishing on a broken-into site under these endings, on a name bought months ahead, or behind a link shortener on such
  an ending that the crawl fetched, is judged without its ending. In G that was 4 of 6,053 phishing domains; on the test split of 1.0 the rule applies to 101 of 15,816 phishing rows,
  on the older phishing of other lists to 26 of 23,186. Link shorteners are not left out by the rule; that was not tried on data that could judge it.
- **The list ages.** A site created after July 2026 never profits; as months pass, fewer ordinary sites are in the list, while new phishing stays out of it. The rule grows weaker, not riskier,
  until the list is renewed from a later crawl, which then needs data that no version has seen.
- **The thresholds were chosen without the rule**, as in 1.6. The validation figures in `metadata.json` are those without it; the scorecard gives both.
