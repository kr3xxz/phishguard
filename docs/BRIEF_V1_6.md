# PhishGuard v1.6 brief

Written on 2026-12-22, after 1.5.0 was finished and archived. The study on spent data (section 2) came first.
The targets in section 5 were fixed before any new evaluation set was built, read or scored, and before a 1.6
model existed. All decisions are PROPOSED: the user asked for "1.6" and approved no single item.

**Outcome, added on the same day after the release: aim 1 was not reached.** The training data of section 4 taught the model a
shortcut, and set N rewarded it. 1.6 was released with the training data of 1.5 and the rule for lure names (section 7).
Sections 1 to 6 are left as they were written.

## 1. Mission

1. **Stop calling ordinary sites phishing because of their ending.** 1.5 disclosed this for `.pro` (D-123). It
   is a matter of 143 endings: 1.5 calls 42% of ordinary sites under them High.
2. **A page cannot vouch for a lure name.** In 1.5 an ordinary-looking path behind a look-alike of a bank
   lowered the verdict (D-125).
3. **Judge on data that no version has scored.**

**The price is known and accepted.** Much of what 1.5 catches among new domains it catches by the ending alone,
and that is the same mechanism that condemns the ordinary sites. 1.6 will call fewer new phishing domains High
(3 to 6 points on the development set) and more of them Medium. What it must gain in return: under these endings
it has to tell the two kinds apart much better than 1.5.

The model stays a logistic regression on the text of the URL. The interface stays at 1.3.2.

## 2. What was measured first (spent and development data only)

**The ending by itself.** The names of 400 ordinary `.com` sites were given every ending that has at least five
domains in the training data (`scripts/analyze_endings_v16.py`, `reports/v16_endings.md`). Under 143 endings 1.5
calls at least 5% of them High, under 63 more than half, under `.top`, `.ml` and `.cf` all. The cause is in the
data: 22,557 phishing domains stand under these endings and 1,428 ordinary ones.

**Trial fits** at C = 3, thresholds by the rules of 1.5 (`scratch/tools/v16_trial*.py`). Share called High.
"Ordinary sites" are 2,646 sites under distrusted endings, once as they are and once weighted by how common each
ending is among crawled sites. Several values: the same recipe with other random picks.

| Added to the training data of 1.5 | Ordinary sites | weighted | E (spent) | CERT, Sep. to Nov. | MetaMask, Dec. | Links, Dec. |
|---|---:|---:|---:|---:|---:|---:|
| nothing | 42.2% | 23.5% | 59.1% | 44.4% | 64.0% | 78.3% |
| 4,388 ordinary sites | 11.9% | 9.1% | 43.7% | 38.8% | 64.2% | 79.0% |
| 12,684 ordinary sites | 7.6% | 4.2% | 28.2% | 28.3% | 60.1% | 76.6% |
| 4,388 ordinary sites, 15,000 listed phishing domains | 12.8% | 16.5% | 48.3% | 43.1% | 63.2% | 78.4% |
| amounts by a rule for every ending (section 4) | 15.8% | 15.8% | 52.9% | 46.3% | 63.4% | 78.4% |
| the same, listed domains only as far as the ending's true share allows | 15.5% | 8.0% | 47.0% | 39.0% | 64.0% | 79.3% |
| **the rule, at most 1,000 listed domains, none under `.cn`** | 16.3, 16.7, 15.7% | 11.5, 12.1, 11.7% | 54.1, 55.8, 54.3% | 46.7, 47.6, 46.8% | 64.0, 64.9, 64.1% | 78.4, 79.3, 78.9% |
| **and five sites in other alphabets for an ending** | 15.5, 17.2% | 10.9, 12.4% | 53.4, 55.9% | 46.3, 47.3% | 64.4, 65.0% | 78.7, 79.0% |

* **Names are learned, not only endings.** With one ordinary site in ten flagged, the last variant finds 58% of
  CERT's domains under these endings (1.5: 37%), 76% of MetaMask's (55%) and 92% of the links (80%). Compared only
  with ordinary sites of the same ending, the AUC rises from 0.78 to 0.86, from 0.80 to 0.89 and from 0.93 to 0.95.
* **More is not better.** With all the ordinary sites the model forgets which endings phishing uses; with many
  listed domains it comes to distrust `.cn`, the commonest of these endings, whose ordinary sites 1.5 treated well
  (3% at High; 19% to 36% with listed domains).
* **What gets lost** is mostly under `.digital`, `.casa` and `.pro`: made-up words where nothing but the ending
  spoke. The gain of 1.5 over 1.4 on E came from the same three endings.
* **Names in other alphabets** suffered from the ending twice: 43% of ordinary ones under distrusted endings were
  High. Fifty sites for an ending repair that and let phishing through (24 of 53 such names at Low, 12 under 1.5).
  Five are enough: ordinary names at High fall from 4.7% to 2.3%, and phishing is caught as before (26 of 53, 27).

**Tried and dropped.** A measure of how plausible a name is, from the letter triples of 100,000 widely used names:
promising alone, no gain inside the model. Listed domains under ordinary endings: they cost up to 5 points on
MetaMask's names. The spent sets of 1.4 as training data: no gain. Ordinary sites with two pages instead of five:
fewer alarms, twice the loss. "A path may never lower the verdict" for every host: 4.4 points of validation recall.

## 3. Sources and roles

| Data | Role in 1.6 |
|---|---|
| training data of 1.5 | training |
| list of domains of Phishing.Database, 2 October 2026 (pinned commit, MIT) | training candidates |
| ordinary sites under distrusted endings that the October and the December crawl have seen | by index block: training, development, **N** |
| a second collection of such sites from other blocks, under the 35 endings with most phishing | training candidates |
| file of internationalised names of November (set aside for training in 1.2) | training candidates |
| validation split, `holdout_v13`, `longtail_august` | calibration and thresholds, as in 1.5 |
| E, M and S of 1.5, `holdout_v14`, `holdout_v14_december` (all spent), CERT entries of September to November | development: compare variants, never fit |
| **F, new: `holdout_v16.csv`** | frozen; decides |
| **N, new: `distrusted_endings_v16.csv`** | development part, and a frozen part that decides |
| **L, new: `lure_names_v16.csv`** | frozen |

**F.** Phishing: 4,432 registered domains that the list of CERT Polska first named between 1 and 22 December and
that no version has scored. E was a random sample of 4,432 of 14,917 usable ones; 10,485 were never read. About
6,000 stay unread as a reserve. Legitimate: 6,111 home pages and 180 other pages from 800 random blocks of the
December crawl that no version has read. **No CERT entry of any month becomes training data.**

**N.** Ordinary means: both crawls, eight weeks apart, have seen the site, with five pages or more in the two
together, and no phishing list names it. The index is in alphabetical order, so a whole block has one role. Without
that, over half of the frozen names would have a neighbour with the same first letters in the training data.

**L.** 300 invented lure names, sixty each with a foreign letter, a digit, a letter pair, a typing error, or lure
words on a hosting platform. Each stands alone once and four times with the path of a real ordinary page.

**Limits, known beforehand.** F comes from the same list and month as E, and E helped to choose the training data.
F shows how 1.6 does on new names of a known kind, not on a new month. A phishing site that lived eight weeks and
that no list names counts as ordinary in N. The names of L are invented: L tests a rule and estimates no rate. The
rule does not recognise typing errors (`gogle`), so those sixty names are reported without a target.

## 4. Changes that may be made

1. **Training data, by a rule for every distrusted ending.** Ordinary sites: as many as the ending's share among
   crawled sites calls for, and at least 50. Listed phishing domains: until there are as many for an ordinary one
   as in 1.5, at most 1,000, none under `.cn`. Five ordinary sites named in other alphabets.
2. **Lure names.** A look-alike spelling of a well-known name, or a name with sign-in words on a platform that hands
   out free addresses, is judged by the name alone when that gives the higher probability (D-127).

Features, brand lists, calibration and the rules for the two thresholds stay as they are. Nothing else is tried.

**Rule of choice for the training data**, written down before the last round of trials. A variant must keep these
limits: ordinary development sites at High at most half of 1.5, and weighted not above 1.5; no ending with ten or
more sites more than 10 points worse; validation recall, MetaMask and links at most 1 point below 1.5; false alarms
on E at most 0.2 points above. The highest mean of the four detection rates wins; within 0.5 points of the best,
the lower rate on ordinary sites decides. Two variants came within 0.3 points, with and without the ceiling of
1,000; their rates on ordinary sites were 16.25% and 16.33%. That is a tie, and the rule settled it.
The rule had forgotten the fixed sets. The one count that moved, names in other alphabets, was looked at afterwards
with three random picks each; that led to the five sites and not to another choice.

## 5. Targets

Model 1.5 is scored once on F, N and L, from its archive, before any 1.6 model exists. Model 1.6 is scored once at
the end. Rates are at each model's own thresholds unless stated.

| # | Metric | Target |
|---|---|---|
| 1 | F, N and L | built as described, no domain in common with any table, no index block both trained on and judging, pinned SHA-256 |
| 2 | Baseline | 1.5 scored once on F, N and L, with model hash and row counts |
| 3 | N, frozen: ordinary sites at High | at most half the rate of 1.5 |
| 4 | N, frozen: ordinary sites at Medium or High | at most two thirds of the rate of 1.5 |
| 5 | N, frozen, endings weighted by how common they are among crawled sites: at High | below 1.5 |
| 6 | F: crawled ordinary pages at High | at most 2.0% |
| 7 | F: phishing at High | no more than 7 points below 1.5 |
| 8 | F: phishing at Medium or High | no more than 2 points below 1.5 |
| 9 | F's phishing under distrusted endings, against N: recall when one site in ten is flagged | at least 10 points above 1.5 |
| 10 | L, the four kinds that the rule reads: a name with an ordinary page behind it | never at a lower level than the name alone |
| 11 | Spent sets: MetaMask's December names and the December links at High; ordinary sites under sold endings at High | at most 1 point below 1.5; at most 1 point above |
| 12 | The fixed sets that 1.5 was held to | no loss against 1.5, no look-alike at Low |
| 13 | Validation recall | no more than 1.0 point below 1.5 (69.85%) |
| 14 | Reproducibility | tables, reports and recipe pinned; the whole suite passes; 1.2 to 1.5 can be put back; a fresh copy gives the same model |

Expected before scoring: N at High falls from about 42% to about 16%; F at High loses 3 to 6 points and stays level
at Medium or High. **Target 6 will probably fail** (2.2% on E in the trials; 1.5: 2.0%), and target 12 by one to three
sign-in addresses. Neither is a reason to look for a variant that passes them.

Intervals: crawled sites are drawn by index block, CERT entries by day of listing.

**Standing limits that 1.5 misses** (validation recall of 74.35%, 116 of 128 unlisted look-alikes at High) are
reported again. 1.6 is not expected to meet them.

## 6. Phases

* **A** Study the endings on spent data; collect the sites; build and freeze F, N and L; score 1.5 on them once.
* **B** The rule for lure names, with failing tests first, measured on development data.
* **C** Training additions by the rule of section 4.
* **D** Train 1.6, score it once, fill in the targets, explain every FAIL.
* **E** Fresh copy, suite, rollback, documents, archive.

Rules carried over from the 1.5 brief: no listed URL is ever visited or resolved; results are PASS, FAIL or NOT
VERIFIED; every phase has a PLAN and a REVIEW in `docs/PROGRESS.md`; nothing is tuned after F is scored.

## 7. Outcome (added after the release)

**What went wrong.** The table in section 2 and set N were made by the same code, which kept the pages of ordinary sites and
had only names for the listed phishing. Of the added ordinary sites 45% came with a path, of the added phishing domains none. The
trials of section 2 were compared on sites with the same mix, so "a path means a harmless page" looked like fairness to ordinary
sites. The column "Ordinary sites" there is not to be quoted. The sentence "names are learned, not only endings" is only partly right:
compared within one ending on pages drawn at random, the best variant reaches an AUC of 0.698 and the data of 1.5 0.667.

**How it came out.** The targets were checked with a first model on 22 December; twelve of the thirteen that a scorecard can answer
passed. While the text was being proofread one of its sentences did not hold, and the search for the reason ended at the shortcut
(`docs/PROGRESS.md`, "Phase E stopped"). The model was rejected (D-139).

**What was tried then.** Four other mixtures against six rules written down before the first trial. None met them all
(`reports/v16_additions.md`). The rule for that case had been fixed as well: release the training data of 1.5 with the rule for lure
names.

**Result of the released model.** PASS: 1, 2, 6, 7, 8, 10, 11, 13 and 14. FAIL: 3, 4, 5, 9 (the figures of 1.5) and 12 (17 typing errors
at Low, as in 1.5). `docs/EVALUATION.md`, section 21.

**For the next brief.** Name for every evaluation set which habit it could share with the training data, and one test that breaks the
habit. Here it would have been: give the phishing names the paths of the ordinary pages. Report home pages and deeper pages apart. Compare
the variants on data that a different procedure has collected.
