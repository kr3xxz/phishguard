# PhishGuard v1.2 brief: close the gap on small, unknown sites

Written on 2026-12-03 by the agent that continued the project, before any v1.2 code or data change.
v1.0 and v1.1 were built from briefs the user supplied. For v1.2 the user's instruction was
"continue phishguard" after the v1.1 report had ended with the question "Start a v1.2 to close the
hold-out gap (new training data and a new hold-out)?". This brief is therefore the agent's proposal
of what that means. Every choice in it is a decision marked PROPOSED (`DECISIONS.md`, D-066 to
D-072); nothing here was approved by the user. It follows the form of the v1.1 brief so that the
two can be compared line by line.

## 0. Context and mission

v1.1 met seven of its eight targets. The eighth failed: on the fresh hold-out its PR-AUC was 0.9208
against 0.9465 on validation, 0.0257 apart where 0.02 was the limit. The cause is known
(`docs/EVALUATION.md` 11.4):

| What the v1.1 hold-out showed | Number |
|---|---|
| Legitimate URLs flagged High on the hold-out (validation: 1.00%) | 4.18% |
| Crawled home pages of ordinary sites flagged High (validation home pages: 0.81%) | 4.35% |
| Legitimate internationalised names (`.xn--p1ai`) flagged High | 9 of 9 |
| Phishing missed on Blogspot country domains that no list knows (`blogspot.cz`, `.ca`, ...) | 14 |

The training data holds famous sites as "legitimate" and almost no small ones, so the model reads
"unknown-looking name" as a sign of phishing. The 1% false-alarm rate that the threshold promises
holds on validation and not on the open web.

**Mission:** release **v1.2**, which keeps its false-alarm promise on small unknown sites, stops
flagging ordinary non-Latin domain names, and recognises Blogspot's country domains, **without**
buying any of this with a worse trade-off: at an equal false-alarm rate on fresh data v1.2 must
catch clearly more phishing than v1.1. Work on your own and without stopping, with the same
PLAN -> BUILD -> REVIEW loop as v1.0 and v1.1 (section 3).

## 1. Hard rules (added to all v1.0 and v1.1 rules, which still apply)

1. **Stay inside `D:\DOWNLOAD\New folder\phishguard`.** The parent folder is shared with
   `configsentry`, `netsentinel` and `recontrail`, whose sessions are running. No read for cleanup,
   no delete, no move, no copy that includes a sibling. Leave the development app's `launch.json` in the parent folder alone. Never
   start a server by name. Temp and caches stay inside the project (`scratch\tmp`,
   `scratch\pytest-tmp`, `.cache\mpl`, `.cache\pip`); throw-away scripts go to `scratch\tools`,
   research downloads to `scratch\research`. `scratch\pytest-verify` is not ours.
2. **Never delete what this session did not create** without listing it first. Nothing outside the
   project is deleted, whatever its date.
3. **No keys, accounts, LLMs. No URL under analysis is visited, fetched or resolved. No network at
   prediction time.** Network only for one-time downloads of public data files and for reads of the
   Common Crawl URL index, each recorded in `data/SOURCES.md` with URL, date, terms and SHA-256.
4. **The fresh hold-out of v1.2 is built and frozen before any model change and scored once**, after
   every choice is made. The record is kept by recipe, as in v1.1.
5. **The v1.1 hold-out is no longer a test set.** It has been scored and its errors were read. In
   v1.2 it is validation data ("long-tail validation set") and is always called that. No number
   measured on it is presented as a first look.
6. **No blind allowlist, no invented legitimate URLs.** Every legitimate training URL was fetched
   by a public crawler with HTTP 200. Phishing-style entries of targeted sets are invented and use
   made-up names.
7. **Every check is PASS, FAIL or NOT VERIFIED.** Decisions continue at D-066, all PROPOSED. Every
   phase review carries the "Side-effect check" line.
8. **Standing limits do not move.** The regression tests of v1.1 keep their limits. If v1.2 cannot
   hold one, that is reported as FAIL with numbers, not edited away.

## 2. Success targets for v1.2

"Flagged High" is the risk level High, the label `phishing`. "Caught" is the label `phishing`.
v1.1 is measured on every new set first (Phase A). Limits were fixed before that measurement.

| # | Metric | v1.1 | v1.2 target |
|---|---|---|---|
| 1 | New fresh hold-out: legitimate URLs flagged High | measure first (old hold-out: 4.18%) | at most 2.5% |
| 2 | New fresh hold-out: crawled legitimate home pages flagged High | measure first (old: 4.35%) | at most 2.5% |
| 3 | New fresh hold-out: PR-AUC | measure first (old: 0.9208) | no more than 0.02 below the PR-AUC on the validation split (the failed target of v1.1; reading amended on 2026-12-03, section 8) **and** at least 0.015 above v1.1 on the same set |
| 4 | New fresh hold-out: recall at the operating threshold | measure first | at least 5 points above the recall that v1.1 reaches on the same set at the same false-alarm rate |
| 5 | Validation split: false-positive rate at the operating threshold | 1.00% | at most 1% |
| 6 | Validation split: recall | 75.70% | no more than 2 points below v1.0 (at least 74.35%; the standing limit) |
| 7 | Legitimate internationalised-name set (new, at least 100 real home pages) flagged High | measure first | at most 10% |
| 8 | Look-alike set caught | 118 of 118 | at least 95% and not below 117 (the standing limit) |
| 9 | Hosted-phishing set caught | 78 of 78 | no drop: 78 of 78 |
| 10 | Blogspot country-domain set (new, at least 30 invented URLs) caught | measure first | at least 95% |
| 11 | Legitimate sign-in set flagged High / Medium or High | 3.41% / 6.14% | at most 5% / at most 10% (standing) |
| 12 | All existing tests | 918 pass | all pass; a changed expectation is listed with its reason |

Target 4 in words: v1.1's threshold is moved until v1.1 flags as many legitimate URLs of the new
hold-out as v1.2 does at its own threshold. At that point v1.1 catches some share of the phishing
URLs. v1.2 must catch at least 5 points more. A release that only raises its threshold fails this.

If a target cannot be met, ship the best trade-off and explain it with numbers. Never quietly lower
a target.

## 3. How to work

For each phase append a PLAN and a REVIEW to `docs/PROGRESS.md` under the heading `# v1.2`, in the
templates of v1.0 and v1.1, each review with its "Side-effect check" line. Tests first for every
piece of production code. Same failure twice for the same reason: log it in `docs/HANDOFF.md`, take
the simplest workaround, record a decision, move on. Update `docs/HANDOFF.md` at the end of every
phase. If `docs/HANDOFF.md` shows v1.2 phases, resume from the first one without a PASSing review.

## 4. Evaluation plan (frozen before any model change)

**Roles of the data**

| Set | Rows | Role in v1.2 |
|---|---:|---|
| train + sign-in additions of v1.1 + long-tail additions of v1.2 | 192,679 + additions | fitting |
| validation split | 40,157 | tuning, calibration, the thresholds |
| long-tail validation set = the v1.1 hold-out, `data/processed/holdout.csv` | 12,000 | tuning, calibration, the long-tail guard of the thresholds |
| v1.0 test split | 41,064 | reported for continuity, labelled "third look"; nothing is tuned on it |
| new fresh hold-out, `data/processed/holdout_v12.csv` | 12,000 planned | scored once, at the end of Phase D |
| three targeted sets of v1.1, challenge set | 440, 118, 78, 76 | unchanged, never used for fitting or for choosing a number |
| `tests/fixtures/legit_idn.csv` (new) | at least 100 | real home pages with internationalised names |
| `tests/fixtures/blogspot_country.csv` (new) | at least 30 | invented phishing-style URLs on Blogspot country domains |

**The new fresh hold-out.** Same recipe as the v1.1 hold-out (`holdout.build_holdout`), so that the
two are comparable, from sources and time windows that play no part in training:

- phishing: links of `phishing-links-ACTIVE/phishing-links-ACTIVE1.txt` of Phishing.Database at the
  pinned commit, the list the project kept updating until October 2026, on registered domains that
  the older file (`phishing-links-ACTIVE.txt`, the v1.1 source, last changed in December 2025) does
  not know. v1.2 trains on phishing of the older file only, so every hold-out phishing URL is on a
  domain that was first listed after everything the model learned from;
- legitimate home pages and mixed pages: Common Crawl **October 2026** (`CC-MAIN-2026-43`), index
  blocks chosen at random. Training uses the November crawl;
- legitimate news articles: two GDELT days of 2026 that nothing else uses (14 July, 10 November).

Rules as before: no registered domain that occurs in train (the v1.1 additions included, section
8), in validation, in the long-tail validation set or in the older phishing file; a registered
domain never carries both labels; at
most 3 phishing URLs per site; home pages only from sites that show at least 5 crawled pages;
class ratio, share of bare URLs per class and share of news among legitimate deep URLs copied from
the validation split. Every training addition of v1.2 is chosen after the hold-out and excludes
its registered domains. Limits that stay: the legitimate labels of crawled pages are presumed, not
verified; pages on user-content platforms are absent from the legitimate part by construction.

**The operating threshold (the one rule that changes).** High risk starts at the lowest calibrated
probability at which all three hold:

1. at most 1% of the legitimate URLs of the validation split are flagged (v1.0);
2. legitimate validation URLs on domains outside the Tranco top 1M are flagged no more often than
   by v1.0 (v1.1);
3. **new:** at most 2% of the legitimate URLs of the long-tail validation set are flagged.

Medium risk likewise: 5% on the validation split, and new, 10% on the long-tail validation set.
The long-tail limit is twice the validation limit for two reasons, both written down before any
v1.2 model existed. The labels of crawled pages are presumed, so some flagged pages may deserve it.
And the price of each false alarm is the same at both points: on the validation split, moving the
1% limit to 1.5% catches about two more phishing URLs per added false alarm; on the long-tail set
the same exchange is found between 2% and 3%, while going from 2% down to 1% costs about four
phishing URLs per avoided false alarm (4.8 with model 1.1, 3.8 in a trial fit; decision D-069).
When this guard and target 6 conflict, the guard wins and target 6 is reported as FAIL.

**Target 3 compares with the validation split, as in v1.1** (reading: section 8). The PR-AUC on the
long-tail validation set is reported next to it; the two long-tail sets come from the same recipe,
so their agreement shows stability, not progress, and is not a target.

## 5. The phases

### Phase A - Freeze the v1.1 baseline and build the evaluation sets
1. Archive model 1.1 with its metadata under `models/archive/`, and its reports under
   `reports/archive/v1.1/`. Record hash and metrics in `docs/PROGRESS.md`.
2. Pin the new sources (the newer phishing file, two GDELT days, the block table of
   `CC-MAIN-2026-43`). Read the index blocks once, with a one-time builder, and bundle the result:
   random blocks of October for the hold-out; blocks of internationalised names of October for the
   new targeted set; more random blocks and internationalised-name blocks of November for Phase B.
3. Build and freeze `holdout_v12.csv`, `legit_idn.csv` and `blogspot_country.csv`, each with its
   SHA-256.
4. Score v1.1 on every set, the new hold-out included, and freeze the baseline
   (`tests/fixtures/v11_baseline.json`), with v1.1's trade-off curve on the new hold-out, which
   target 4 needs.

Exit criteria: all sets exist with SHA-256 recorded; the v1.1 baseline table holds real numbers; no
feature, list, training row or training code changed yet.

**Review focus:** Is the gap on the new hold-out what the old one showed? If v1.1 behaves very
differently on the two, find out why before Phase B.

### Phase B - Long-tail training data
1. Legitimate: home pages and other pages of crawled sites (November crawl), sites with enough
   crawled pages to be real; internationalised names among them and from the guided blocks.
2. Phishing: links of the older Phishing.Database file on domains that no split, no hold-out and no
   targeted set uses, capped per site. Both classes are added in the mix of the validation split,
   so the additions do not teach "bare URL" or "deep URL" as a class signal.
3. Train only. Excluded: every registered domain of validation, test, both hold-outs, the targeted
   sets and the challenge set (asserted in tests).
4. Shortcut check as in v1.0 and v1.1: no one-line rule may gain more than a point; the additions
   may not be told from the rest of their class by one format rule.
5. Size by evidence: fit with a quarter, half and all of the pool and read the curve on the
   long-tail validation set.

Exit criteria: additions recorded in `data/SOURCES.md` and `docs/DATA_CARD.md` with counts; the
shortcut check passes; no overlap with any evaluation set (tests).

### Phase C - The three rule changes, each measured on validation
1. Long-tail guard of the thresholds (section 4) in the training code, with tests.
2. Internationalised names: a name in another alphabet is a fact, not a trick. New features tell
   apart a label that mixes Latin letters with look-alike letters of another alphabet (or is written
   entirely in look-alike letters under a Latin top-level domain) from a label in accented Latin and
   from any other script. Brand look-alikes keep their own features.
3. Hosting: a registered domain named `blogspot` under any public suffix is a user-content platform.
4. Measure each change alone and together on the validation split, the long-tail validation set and
   the targeted sets. Keep only what the evidence supports; record the numbers in a decision.

Exit criteria: unit tests for every rule; the comparison table; the choice recorded.

**Review focus:** Did legitimate internationalised names get better without losing a look-alike?
Did the long-tail additions turn "unknown-looking" into "safe"? Check phishing recall on bare URLs.

### Phase D - Retrain, thresholds, final evaluation
1. Retrain on train + all additions; calibrate; thresholds by the rule of section 4.
2. Measure on the validation split, the long-tail validation set, all targeted sets, the challenge
   set and the v1.0 test split (third look). Then, **once**, on the new fresh hold-out.
3. Error analysis on the new hold-out: the 25 most confident false positives and negatives,
   patterns, comparison with v1.1 on the same set.
4. Save as model **1.2**; scorecard `reports/v12_scorecard.*` with the target table.

Exit criteria: the target table of section 2 filled with real v1.1 and v1.2 numbers; every target
PASS, or FAIL with an explanation. Loop-back rule: one return to Phase B or C before the hold-out is
scored, with a written reason. None after.

### Phase E - Explanations and smaller fixes
1. Sentences for the new facts (internationalised name, mixed alphabets, Blogspot country domain),
   each checked against its arrow, with tests.
2. The reasons of the Definition-of-Done URLs and of 10 URLs of each new targeted set pasted into
   `docs/EVALUATION.md` and read one by one.
3. Correct the record: the v1.1 documents call the older phishing file "the snapshot of 2 October
   2026". The commit is of that day; the file was last changed on 22 December 2025.

### Phase F - Regression, docs, fresh copy, final audit
1. The new sets become permanent regression tests with their limits.
2. README, MODEL_CARD, DATA_CARD, EVALUATION (v1.1 against v1.2), CHANGELOG, HANDOFF.
3. Fresh-copy test as in v1.1: a copy of `phishguard\` without `.venv`, `data\`, `models\`,
   `scratch\` and caches in `scratch\fresh-v12\`, `scripts\run_all.ps1`, same model hash and
   scorecard; then delete only that copy.
4. Whole suite; v1.2 final audit table; `docs/HANDOFF.md` says "v1.2 complete".

## 6. Definition of done (v1.2)

1. The eight Definition-of-Done URLs of v1.1 keep their verdicts (three real sign-in pages Low with
   a popularity reason; `paypal.com.secure-login.xyz/signin`, `paypa1.com/login`,
   `random-verify-acc.github.io/paypal/login` and `192.168.1.10/paypal/login.php` High;
   `www.wikipedia.org/` Low).
2. `phishguard check "https://xn--80aswg.xn--p1ai/"` (a plain Cyrillic name) is not High, and its
   reasons do not call the name a look-alike.
3. `phishguard check "https://xn--pypal-4ve.com/signin"` is still High with a look-alike reason.
4. `phishguard check "https://secure-update-acc.blogspot.cz/login"` is High, with the
   user-content-platform reason.
5. The target table of section 2 is complete with real numbers.
6. All tests pass, the new regression sets included, and the fresh copy rebuilds identically.
7. Nothing outside `phishguard\` was created, changed or deleted.

## 7. Out of scope for v1.2

Popularity credit for other subdomains of well-known domains (15 sign-in pages stay High); phishing
on the main host of a popular domain; legitimate blogs on user-content platforms (measured, not
changed); a tighter optimiser tolerance; the web page.

## 8. Amendments (each made in Phase A, before any v1.2 model existed)

1. **The new hold-out also avoids the registered domains of the v1.1 training additions.** The
   first build excluded the training split, the validation split, the v1.1 hold-out and the older
   phishing file. The 1,970 sign-in pages that v1.1 added to training are training data too; one
   hold-out row sat on one of their domains. Found before anything had been scored; the set was
   rebuilt and only then frozen. The additions of v1.1 are therefore built before the hold-out of
   v1.2 (`phishguard data` runs them in that order).
2. **Target 3 is one-sided (decision D-072).** As first written it read "within 0.02 of the
   validation split", and the table code tested the absolute difference, as v1.1's did. Then model
   1.1 was scored on the new hold-out: PR-AUC 0.9462, against 0.9465 on validation. The phishing
   part of the new hold-out is easier for v1.1 than that of the old one (recall 83.21% against
   75.25%; on ordinary hosts, which are neither an IP address nor a user-content platform, 81.30%
   against 72.36%; the cheap endings that the model distrusts, `.top`, `.xyz`, `.cc`, `.shop` and
   `.vip`, hold 20.7% of the newer listings against 12.2%), while the legitimate part is as hard
   (4.32% flagged against 4.18%). So v1.1 itself would
   now pass the half of target 3 that it failed on the old hold-out, and a v1.2 that improved by
   more than 0.02 would have failed it for being too good. The limit is there to catch a hold-out
   that is worse than validation, and is read that way: no more than 0.02 below. The other half
   (at least 0.015 above v1.1, that is at least 0.9612) is unchanged and is now the demanding one.
   No other limit was touched.
