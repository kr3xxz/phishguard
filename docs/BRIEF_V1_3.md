# PhishGuard v1.3 brief: six repairs, each measured, on a hold-out nobody has seen

Written on 2026-12-03 by the agent that continued the project, before any v1.3 code or data change.
The task came from another session and named the scope: the six items of "For a v1.3" in
`docs/HANDOFF.md`. How each item is measured, which limits apply and what is built are this brief's
proposals. Every choice in it is a decision marked PROPOSED (`DECISIONS.md`, from D-078); nothing
here was approved by the user. It follows the form of the v1.2 brief so that the two can be
compared line by line.

## 0. Context and mission

v1.2 met seven of its twelve targets. Its fresh hold-out (`data/processed/holdout_v12.csv`, called
**H12** below) has been scored and its errors read, so it is spent: in v1.3 it is validation data.

Before this brief was written, four things were measured on spent data only (`docs/PROGRESS.md`,
v1.3, "Before the plan"). Three of them correct what the handoff says about the six items:

| What was measured | Result |
|---|---|
| `framer.ai` and `graph.org`, "platforms the hosting list does not know" | `framer.ai` is recognised today (it is in the public suffix list; all 7 rows of H12 on it are caught). `graph.org` is not. The older phishing file lists 121 more registered domains with at least 10 different phishing hosts that are in the Tranco top 100,000 and that the list does not know (`mybluehost.me`, `usrfiles.com`, `surge.sh`, ...) |
| Why a bare blog address with a harmless name stays below High (item 2) | Not because its name is read as a site name: the n-grams of the name contribute between -0.8 and +0.4. The text `.blogspot.com` itself contributes about -3, because 127 of the 650 bare Blogspot addresses in the training data are legitimate blogs. With the name masked out, a trial model still puts the same 10 of 40 below High |
| What more long-tail training data of the same kind buys (item 3) | On H12, a quarter / half / three quarters / all of the v1.2 additions give PR-AUC 0.9535 / 0.9558 / 0.9564 / 0.9569 (none: 0.9479) and recall at 174 false alarms 80.10 / 80.71 / 81.05 / 81.88% (none: 77.71%). The curve still rises and is flattening |
| Where the errors of model 1.2 on H12 sit | False alarms: 122 bare main hosts (2.08% of 5,866), 40 bare hosts with a subdomain (16.33% of 245), 12 deep pages. Misses: 628 of 805 are bare ordinary-looking domains without a subdomain |

**Mission:** release **v1.3**, which keeps its platform list current by a rule that can be run
again, no longer lets the name a tenant chose make a platform address safe, flags fewer ordinary
sites that have a subdomain, recognises look-alikes of well-known names that are on no brand list,
shows the trade behind the long-tail limit as a table and records the choice, and removes two
untrue sentences from the reasons. None of it may be bought with a worse trade-off on fresh data.
Work alone and without stopping, with the PLAN -> BUILD -> REVIEW loop of the earlier releases.

## 1. Hard rules (added to all rules of v1.0, v1.1 and v1.2, which still apply)

1. **Stay inside `D:\DOWNLOAD\New folder\phishguard`.** No sibling project is read for cleanup,
   deleted, moved or copied. The development app's `launch.json` in the parent folder is left alone. No server is started by name;
   the web page is started by hand on a port of its own and only that process is stopped. Temp and
   caches stay inside the project (`scratch\tmp`, `scratch\pytest-tmp`, `.cache\mpl`); throw-away
   scripts go to `scratch\tools`, research downloads to `scratch\research`. `scratch\pytest-verify`
   is not ours. No git repository is created.
2. **Nothing is deleted that this session did not create.**
3. **No keys, accounts, LLMs. No URL under analysis is visited, fetched or resolved. No network at
   prediction time.** Network only for one-time downloads of public data files and for reads of the
   Common Crawl URL index, each recorded in `data/SOURCES.md` with URL, date, terms and SHA-256.
4. **H12 is spent.** Before anything that feeds the model changes (data, feature values, the
   hosting, brand or word lists, the reference list, thresholds, limits, training code), a new
   hold-out is built and frozen that shares no registered domain with any existing table, and
   model 1.2 is scored on it and on every new set. From then on H12 is validation data and is
   always called that. The new hold-out is scored by a v1.3 model once, at the very end, and
   nothing changes after it. The record is kept by recipe, as in v1.1 and v1.2.
5. **No blind allowlist, no invented legitimate URLs, no invented training rows.** Every
   legitimate training URL was fetched by a public crawler with HTTP 200; every phishing training
   URL comes from a phishing list. Entries of targeted sets are invented, say so, and use made-up
   names or made-up variants of real names.
6. **Every check is PASS, FAIL or NOT VERIFIED.** Decisions continue at D-078, all PROPOSED. Every
   phase review carries the "Side-effect check" line.
7. **Standing limits do not move silently.** A limit that changes is shown with the numbers that
   led to it and recorded as a decision before the hold-out is scored.
8. While a process that loads feature tables runs, `features.py`, `config.py`, `hosting.py`,
   `reputation.py`, `crawlindex.py` and `idn.py` are not edited.

## 2. Success targets for v1.3

"Flagged High" is the risk level High, the label `phishing`. "Caught" is the label `phishing`.
Model 1.2 is measured on every new set first (Phase A). Limits were fixed before that measurement.

| # | Metric | v1.2 | v1.3 target |
|---|---|---|---|
| 1 | New hold-out: legitimate URLs flagged High | measure first (H12: 2.30%) | at most the long-tail limit chosen in Phase D plus 0.5 points (2.5% while the limit is 2%) |
| 2 | New hold-out: crawled legitimate home pages flagged High | measure first (H12: 2.65%) | the same number as target 1 (target 2 of v1.2, which failed; retried unchanged) |
| 3 | New hold-out: PR-AUC | measure first (H12: 0.9569) | no more than 0.02 below the validation split, **and** above v1.2 on the same set by at least half of the gain that the final model shows on H12 (never below 0) |
| 4 | New hold-out: recall at an equal number of false alarms | measure first | above v1.2 by at least half of the gain, in points, that the final model shows on H12 (never below 0) |
| 5 | New hold-out: legitimate URLs on a host with a subdomain flagged High | measure first (H12: 15.69%) | below v1.2's rate on the same set by at least half of the reduction, in points, seen on H12 (never above v1.2's rate) |
| 6 | Validation split: false-positive rate at the operating threshold | 0.72% | at most 1% (standing) |
| 7 | Validation split: recall at the operating threshold | 73.71% | at least 74.35% (standing; failed by v1.2 by design, D-069) |
| 8 | Legitimate sign-in set flagged High / Medium or High | 2.27% / 5.23% | at most 5% / at most 10% (standing) |
| 9 | Look-alike set caught | 118 of 118 | at least 95% and not below 117 (standing) |
| 10 | Hosted-phishing set caught | 78 of 78 | no drop: 78 of 78 (standing) |
| 11 | Legitimate internationalised names flagged High | 7.09% (31 of 437) | at most 10% (standing) |
| 12 | Blogspot country set: the 30 URLs with a page or with tell-tale words in the blog's name caught; the 10 bare addresses with a name without meaning not at Low | 30 of 30; 8 of 10 | at least 29 of 30; 10 of 10 |
| 13 | Tenant set (new, invented, at least 60 URLs on at least 12 platforms): URLs with a page or a tell-tale name caught; bare addresses with a name without meaning at Medium or High | measure first | at least 95%; at least 95% |
| 14 | Look-alikes of names that are on no brand list (new, invented, at least 100 URLs; mixed alphabets among them) caught | measure first | at least 90% |
| 15 | Hosting list against the newer phishing file, which is never read when the list is made: of the registered domains in the Tranco top 100,000 under which that file lists at least five different hosts, the share the list recognises as a platform | measure first | at least 90% |
| 16 | The trade behind `config.LONG_TAIL_FPR`: a table of options measured on validation data, and the choice made by the rule of section 4 | no table | table and decision exist before the hold-out is scored |
| 17 | All existing tests | 1,244 pass | all pass; a changed expectation is listed with its reason |

**Targets 3, 4 and 5 in words.** v1.2 set its improvement targets from a planning trial that turned
out to be inflated, and missed them narrowly. v1.3 sets them from what its own final model shows on
H12, discounted by half, because H12 is the set the choices were tuned on. The three numbers (gain
in PR-AUC, gain in recall at an equal number of false alarms, reduction of the flagged share of
hosts with a subdomain) are measured on H12 and written into `docs/PROGRESS.md` before the new
hold-out is scored by any v1.3 model; half of each is the target. A release that shows nothing on
H12 has zero as its target and must then at least not be worse than v1.2 on fresh data. For target
4, v1.2's threshold is moved until it flags as many legitimate URLs of the set as v1.3 does at its
own threshold, as in v1.2.

**Target 12 replaces target 10 of v1.2** ("Blogspot country set caught: at least 95%", 30 of 40).
That target asked that ten bare blog addresses with invented, meaningless names be called phishing.
The training data holds 127 legitimate bare Blogspot addresses among 650; the model's answer for
such an address, about one in two, is what that data supports, and no change short of ignoring
real blogs would make it High. What v1.3 can and should guarantee is that such an address is never
Low and that the name its author chose cannot make it so. The count at High is still reported.
(Decision D-081: this redefines a failed target openly, with its evidence, before any change.)

If a target cannot be met, ship the best trade-off and explain it with numbers. Never quietly lower
a target.

## 3. How to work

For each phase append a PLAN and a REVIEW to `docs/PROGRESS.md` under the heading `# v1.3`, in the
templates of the earlier releases, each review with its "Side-effect check" line. Tests first for
every piece of production code, seen failing before the code exists. Same failure twice for the
same reason: log it in `docs/HANDOFF.md`, take the simplest workaround, record a decision, move on.
Update `docs/HANDOFF.md` at the end of every phase. If `docs/HANDOFF.md` shows v1.3 phases, resume
from the first one without a PASSing review.

## 4. Evaluation plan (frozen before any model change)

**Roles of the data**

| Set | Rows | Role in v1.3 |
|---|---:|---|
| train + sign-in additions of v1.1 + long-tail additions of v1.2 + additions of v1.3 | 227,659 + additions | fitting |
| validation split (V) | 40,157 | tuning, calibration, the thresholds |
| long-tail validation set (L) = the v1.1 hold-out, `data/processed/holdout.csv` | 12,000 | tuning, the long-tail guard of the thresholds |
| second long-tail validation set (H12) = the v1.2 hold-out, `data/processed/holdout_v12.csv` | 12,000 | tuning, the long-tail guard, the numbers behind targets 3 to 5; never fitted on |
| v1.0 test split | 41,064 | reported for continuity, labelled "fourth look"; nothing is tuned on it |
| new fresh hold-out, `data/processed/holdout_v13.csv` | 12,000 planned | scored once, at the end of Phase D |
| five targeted sets of v1.1 and v1.2, challenge set | 440, 118, 78, 437, 40, 76 | unchanged, never used for fitting or for choosing a number |
| `tests/fixtures/tenant_names.csv` (new) | at least 60 | invented phishing-style URLs on user-content platforms |
| `tests/fixtures/lookalike_unlisted.csv` (new) | at least 100 | invented look-alikes of well-known names that are on no brand list |

**The new fresh hold-out.** The recipe of both earlier hold-outs (`holdout.build_holdout`), so that
the three are comparable, from material that nothing else uses:

- phishing: links of the newer Phishing.Database file
  (`phishing-links-ACTIVE/phishing-links-ACTIVE1.txt` at the pinned commit) on registered domains
  that no existing table uses and that the older file does not list. 16,559 such links on 13,699
  domains are left after H12 took its share (4,266 bare and 11,345 deep after the cap of 3 per
  site; the set needs 3,357 and 1,075);
- legitimate home pages and other pages: Common Crawl **September 2026** (`CC-MAIN-2026-39`), index
  blocks chosen at random. Training uses November, H12 used October;
- legitimate news articles: GDELT days of 2026 that nothing else uses (18 August and 24 November;
  more Tuesdays of 2026 if the pool is too small for 12,000 rows).

Rules as before, and stricter in one point: no registered domain that occurs in **any** existing
table (the three splits, both sets of training additions, both earlier hold-outs), in a targeted
set, in the challenge set or in the older phishing file; a registered domain never carries both
labels; at most 3 phishing URLs per site; home pages only from sites that show at least 5 crawled
pages; class ratio, share of bare URLs per class and share of news among legitimate deep URLs
copied from the validation split. Every training addition of v1.3 is chosen after the hold-out and
excludes its registered domains.

**What this hold-out is and is not.** There is no newer public snapshot of the phishing list: the
repository's last commit is still that of 2 October 2026 (checked on 2026-12-03). So the phishing
half of the new hold-out is a second draw from the list that H12's phishing came from: other
registered domains, the same months, and a campaign can have domains in both. It is fresh in the
sense that matters for the model (no training row comes from that list, and none of its rows has
been scored or read), and it is not later in time than the validation data. Three things follow
and are binding: no phishing of the newer file is used for training; only the legitimate rows of
H12 take part in setting a threshold; and what was tuned by looking at H12 is expected to carry
over only in part, which is why targets 3 to 5 ask for half. Limits that stay: the legitimate
labels of crawled pages are presumed, not verified; a platform that an earlier table or the older
phishing file knows cannot occur in either class, so the hold-out says little about items 1 and 2,
which are judged on targets 12 to 15.

**The operating threshold.** The three limits of v1.2, with the third measured on more data: High
risk starts at the lowest calibrated probability at which (1) at most 1% of the legitimate URLs of
the validation split are flagged, (2) legitimate validation URLs on domains outside the Tranco top
1M are flagged no more often than by v1.0, and (3) at most `config.LONG_TAIL_FPR` of the legitimate
URLs of **both** long-tail validation sets together (L and H12, 15,136 URLs) are flagged. Medium
likewise: 5% on the validation split, 10% on the two long-tail sets together. Calibration stays on
the validation split alone.

**The long-tail limit (item 5).** `config.LONG_TAIL_FPR` is 0.02 since decision D-069, which also
decided that this limit wins over the standing limit on validation recall (target 7). In Phase D,
with the final model fitted and before the hold-out is scored, a table is written for the options
1.0%, 1.5%, 2.0%, 2.5% and 3.0% of the two long-tail validation sets together and for "no long-tail
limit": both thresholds, recall and false-positive rate on the validation split, legitimate URLs
flagged on the long-tail sets (all, crawled pages, home pages), recall on H12, the targeted sets,
and the price of a false alarm (phishing URLs of H12 gained per additional false alarm on H12
between neighbouring options). The rule of choice is fixed now: D-069 put the limit where a false
alarm on a small site costs as many phishing URLs as a false alarm at the 1% point of the validation
split. The limit stays at 2% unless the price around 2% (from 1.5% to 2.5%, on H12) and the price
around validation's 1% point (from 0.5% to 1.5%, on V) differ by more than a factor of 1.5; then it
moves one step of 0.5 points towards the option whose price is closest. Targets 1 and 2 follow the
chosen limit. The table and the choice are a decision in `DECISIONS.md`.

## 5. The phases

### Phase A - Freeze the v1.2 baseline and build the evaluation sets
1. Archive model 1.2 with its metadata **and its source code** under `models/archive/`, and its
   reports under `reports/archive/v1.2/` (model 1.1 was archived without its code and can no
   longer be run as released).
2. Pin the new sources (the block table of `CC-MAIN-2026-39`, the GDELT days). Read the index
   blocks once, with a one-time builder, and bundle the result: random blocks of September for the
   hold-out; more random blocks of November, which neither v1.1 nor v1.2 read, for Phase B.
3. Build and freeze `holdout_v13.csv`, `tenant_names.csv` and `lookalike_unlisted.csv`, each with
   its SHA-256.
4. Score model 1.2 on every set, the new hold-out included, and freeze the baseline
   (`tests/fixtures/v12_baseline.json`) with its trade-off curve on the new hold-out and, row by
   row without a URL, its verdicts (`tests/fixtures/v12_baseline_scores.csv`), which Phase D needs
   after the feature code has changed.

Exit criteria: all sets exist with SHA-256 recorded; the v1.2 baseline table holds real numbers; no
feature, list, training row or training code changed yet (the recipe of model 1.2 still reproduces).

**Review focus:** Does model 1.2 behave on the new hold-out as on H12? If not, find out why before
Phase B.

### Phase B - More long-tail training data (item 3)
1. Legitimate: home pages and other pages of crawled sites from the new November blocks, by the
   rules of v1.2 (sites with enough crawled pages, the home-page rule, home pages on other hosts of
   the chosen sites). Phishing: links of the older file on unused domains, capped per site. Both
   classes in the mix of the validation split.
2. Train only. Excluded: every registered domain of validation, test, all three hold-outs, the
   targeted sets and the challenge set (asserted in tests).
3. Shortcut check as in v1.2. Size by evidence on V, L and H12: a third, two thirds and all of
   the new pool; hosts with a subdomain read as a slice of their own.

Exit criteria: additions recorded in `data/SOURCES.md` and `docs/DATA_CARD.md` with counts; the
shortcut check passes; no overlap with any evaluation set (tests); training time measured.

### Phase C - The rule changes, each measured on validation data (items 1, 2, 4, 6)
1. **Hosting list (item 1).** A candidate finder that reads training material only (the older
   phishing file): registered domains in the Tranco top 100,000 with many different phishing hosts
   that the list does not recognise. Every candidate is either listed as a platform or recorded as
   reviewed and not one, with a reason; a test fails when a candidate is neither, so running the
   finder on a later phishing file keeps the list current. `graph.org` and its twin `telegra.ph`
   are listed by hand (seen on H12).
2. **Tenant names (item 2).** On a user-content platform the labels that the tenant chose are not
   read by the n-grams. Counts and tell-tale words of the name still count.
3. **Look-alikes without a brand list (item 4).** A name that mixes alphabets in one label, and a
   name that reads as the name of a widely used site after look-alike letters, digits or one
   typing error are undone, fires the look-alike features that the model already has weights for.
   The rule is sized on training and validation data by how often it fires on legitimate names.
4. **Two feature values behind untrue sentences (item 6).** A brand written with a foreign letter
   is not "one typing error away"; the longest word of a name with Thai or Indic vowel marks is
   counted with its marks.
5. Measure each change alone and together on V, L, H12 and the targeted sets. Keep only what the
   evidence supports; record the numbers in a decision.

Exit criteria: unit tests for every rule; the comparison table; the choices recorded.

**Review focus:** Did a legitimate site get flagged for resembling a famous name? What does
masking tenant names cost on real platform phishing? Did the look-alike set of v1.1 keep 117?

### Phase D - The long-tail limit, retrain, final evaluation
1. Retrain on everything; calibrate; thresholds by the rule of section 4.
2. The table of item 5 and the choice, by the rule fixed in section 4. Retrain only if the limit
   moves.
3. Measure on V, L, H12, all targeted sets, the challenge set and the v1.0 test split (fourth look).
   Write down the three numbers behind targets 3 to 5, and whether the one loop-back is used.
   Then, **once**, the new hold-out.
4. Error analysis on the new hold-out: the 25 most confident false positives and negatives,
   patterns, comparison with v1.2 row by row.
5. Save as model **1.3**; scorecard `reports/v13_scorecard.*` with the target table.

Exit criteria: the target table of section 2 filled with real v1.2 and v1.3 numbers; every target
PASS, or FAIL with an explanation. Loop-back rule: one return to Phase B or C before the hold-out is
scored, with a written reason. None after.

### Phase E - Explanations
1. Sentences for the new facts (a platform found by the rule, a tenant name that is not counted, a
   look-alike of a widely used name, mixed alphabets), each checked against its arrow, with tests.
2. The reasons of the Definition-of-Done URLs and of 10 URLs of each new targeted set pasted into
   `docs/EVALUATION.md` and read one by one.

### Phase F - Regression, docs, fresh copy, final audit
1. The new sets become permanent regression tests with their limits.
2. README, MODEL_CARD, DATA_CARD, EVALUATION (v1.2 against v1.3), CHANGELOG, HANDOFF.
3. Fresh-copy test as in v1.2: a copy of `phishguard\` without `.venv`, `data\`, `models\`,
   `scratch\` and caches in `scratch\fresh-v13\`, `scripts\run_all.ps1`, same model hash and
   scorecard; then delete only that copy.
4. Rollback check: the archived code of 1.2 with the archived model reproduces the frozen verdicts
   of model 1.2.
5. Whole suite; v1.3 final audit table; `docs/HANDOFF.md` says "v1.3 complete".

## 6. Definition of done (v1.3)

1. The eight Definition-of-Done URLs of v1.1 and the three of v1.2 keep their verdicts.
2. `phishguard check "https://xn--pypal-4ve.com/signin"` is High, and no reason calls it "one typing
   error away".
3. A host whose name is written with Thai vowel marks has its longest word counted with the marks.
4. `phishguard check "https://qevradul.blogspot.cz/"` (a bare blog address with a meaningless name)
   is not Low, and no reason quotes the blog's name as resembling legitimate addresses.
5. `phishguard check "https://graph.org/Kundenservice-12-03"` names the user-content platform.
6. A look-alike of a well-known name that is on no brand list, written with one Cyrillic letter,
   is High with a look-alike reason; so is one with a single typing error and a sign-in path.
7. The target table of section 2 is complete with real numbers.
8. All tests pass, the new regression sets included, and the fresh copy rebuilds identically.
9. Model 1.2 can be run again from the archive, and that was tried.
10. Nothing outside `phishguard\` was created, changed or deleted.

## 7. Out of scope for v1.3

Popularity credit for other subdomains of well-known domains; phishing on the main host of a
popular domain; legitimate pages on user-content platforms (measured and reported, not changed:
masking tenant names can only raise their number); another model family; a blocklist of known
phishing domains (an unranked domain with thousands of phishing hosts is not a platform); the web
page beyond what the new reasons need.

## 8. Amendments

An amendment is made before the number it concerns is seen, or it is logged with the number that
was seen.

1. **How target 15 counts** (written on 2026-12-03 before anything was measured for it; the table
   code follows this wording). A registered domain enters the count when the newer phishing file
   lists at least five different hosts under it (IP addresses aside, `www.` ignored) and the
   project's reference list of the 100,000 most used domains holds it. It counts as recognised when
   at least half of those hosts are read as user content by `hosting.is_user_content`. The share of
   hosts is reported next to the share of domains. No name of such a domain is printed or read
   before the release is final.
2. **How target 12 splits the Blogspot set** (same day, before any v1.3 model): the ten rows whose
   note begins "invented blog name without meaning" are the bare addresses with a name without
   meaning; the other thirty are the URLs with a page or with tell-tale words.
3. **Phase E comes before the hold-out** (written at the end of Phase C, before any final model and
   before the hold-out was scored; decision D-093). Order of work: train model 1.3 and choose the
   long-tail limit (Phase D, tasks 1 and 2), write and read the explanations (Phase E), then the
   one run on the hold-out and its analysis (Phase D, tasks 3 to 5), then Phase F. Reason: a reason
   that turns out untrue can need a feature value to change, and that is only possible while
   nothing has seen the hold-out (release 1.2 learned this too late for two of its reasons).
4. **Phase C, item 3, as built** (written at the end of Phase C with the numbers that were seen;
   decisions D-087 and D-092). The brief asked for a rule that undoes "look-alike letters, digits
   or one typing error". Sized on training and validation data as the brief demanded, a
   typing-error rule for names that are on no brand list fires on about as many legitimate as
   phishing names at every setting, and is not built; target 14 (90% of a set of which 40 of 128
   entries are typing errors) is therefore expected to FAIL and stays as it is. And the look-alike
   spellings fire not only "the look-alike features that the model already has" for a brand in the
   host name, but also the feature that until now meant "one typing error away from a brand",
   which becomes "a look-alike spelling of a well-known name".
5. **Definition of Done, point 6, read as two statements** (same time, before any final model): a
   look-alike of a well-known unlisted name written with one Cyrillic letter is High and has a
   look-alike reason; a look-alike made by a typing error with a sign-in path is High. The second
   can have no look-alike reason, because no typing-error rule exists for unlisted names; that
   will be reported next to the verdict, not hidden in it.

## 9. The target table, filled (2026-12-03, after the one run on the new hold-out)

The table of section 2 as it came out. "v1.2" is model 1.2 as frozen in Phase A, before any v1.3
model existed; "v1.3" is the released model (SHA-256 `459f8147...2f0e1c7c`). The limits are those of
section 2 with the two things that were to be filled in during the work: the long-tail limit chosen
in Phase D (1.5%, decision D-094) and what the final model showed on H12 (PR-AUC +0.0002, recall at
an equal number of false alarms +0.05 points, flagged hosts with a subdomain 4.01 points fewer; half
of each is asked). Source: `reports/v13_scorecard.md`; details in `docs/EVALUATION.md`, section 18.

| # | Metric | Target as it stood at the run | v1.2 | v1.3 | Verdict | Explanation |
|---|---|---|---|---|---|---|
| 1 | New hold-out: legitimate URLs flagged High | at most 2.0% (1.5% plus half a point) | 3.07% (232 of 7,568) | 2.15% (163) | **FAIL** | 12 URLs too many. The threshold lets 1.50% of the October and November pages through and 2.15% of the September pages of the hold-out, 1.4 times as many (model 1.2: 2.00% and 3.07%). Half a point does not cover a crawl month |
| 2 | New hold-out: crawled legitimate home pages flagged High | at most 2.0% | 3.55% (217 of 6,111) | 2.52% (154) | **FAIL** | 32 home pages too many, for the same reason |
| 3 | New hold-out: PR-AUC | no more than 0.02 below validation, and at least 0.0001 above v1.2 | 0.9486 | 0.9482 | **FAIL** | 0.0036 above validation (that half is met); 0.0004 below v1.2, 95% interval -0.0012 to +0.0001. The two models rank the hold-out alike, and the target asked for a shade more |
| 4 | New hold-out: recall at an equal number of false alarms | at least 0.02 points above v1.2 | 78.20% at 163 false alarms | 78.32% | PASS | +0.11 points, 95% interval -0.40 to +0.51: level, which is all this says |
| 5 | New hold-out: legitimate URLs on a host with a subdomain flagged High | at least 2.01 points below v1.2 | 18.63% (60 of 322) | 14.29% (46) | PASS | 4.35 points fewer, 95% interval 2.22 to 6.71. It is the stricter threshold, not a better reading of such hosts |
| 6 | Validation split: false-positive rate | at most 1% | 0.72% | 0.55% | PASS | |
| 7 | Validation split: recall | at least 74.35% | 73.71% | 71.50% | **FAIL** | By decision: the long-tail limit sets the threshold (D-069) and became stricter (D-094). At the threshold that validation alone would give, 74.92% |
| 8 | Legitimate sign-in set flagged High / Medium or High | at most 5% / at most 10% | 2.27% / 5.23% | 2.05% / 4.77% | PASS | |
| 9 | Look-alike set caught | at least 95% and not below 117 | 118 of 118 | 118 of 118 | PASS | |
| 10 | Hosted-phishing set caught | 78 of 78 | 78 of 78 | 78 of 78 | PASS | |
| 11 | Legitimate internationalised names flagged High | at most 10% | 7.09% (31 of 437) | 6.41% (28) | PASS | |
| 12 | Blogspot country set: the 30 URLs with a page or tell-tale words caught; the 10 bare addresses with a name without meaning not at Low | at least 29 of 30; 10 of 10 | 30 of 30; 8 of 10 | 30 of 30; 10 of 10 | PASS | |
| 13 | Tenant set: URLs with a page or a tell-tale name caught; bare addresses with a name without meaning at Medium or High | at least 95%; at least 95% | 40 of 40; 37 of 40 | 40 of 40; 38 of 40 | PASS | The two at Low are on Tumblr and are Low for the platform, not for the name |
| 14 | Look-alikes of names on no brand list caught | at least 90% | 38.28% (49 of 128) | 74.22% (95) | **FAIL** | 86 of the 88 made with look-alike characters or mixed alphabets are caught; of the 40 made by a typing error 9. No rule for such typing errors was precise enough to build (D-087, amendment 4) |
| 15 | Hosting list against the newer phishing file | at least 90% | 78.20% (104 of 133) | 95.49% (127) | PASS | |
| 16 | The trade behind `config.LONG_TAIL_FPR` | table and decision before the hold-out is scored | no table | six options; the rule chose 1.5% | PASS | Decision D-094; table in `docs/EVALUATION.md` 18.2 |
| 17 | All existing tests | all pass; a changed expectation is listed with its reason | 1,244 pass | 1,548 pass, none skipped | PASS | Changed expectations: `docs/PROGRESS.md`, v1.3, reviews of phases A to E and the final audit |

Twelve of seventeen. Nothing that feeds the model was changed after the hold-out had been scored
(decision D-095). Definition of done, section 6: points 1 to 5 and 7 to 10 are met; of point 6 the
first statement is met with a sign-in path and for 27 of 28 such addresses (the bare `wikipedіa.org`
is Medium), and the second is not (9 of 20 addresses with a typing error and a sign-in path are
High).
