# Changelog

Every number below is measured and can be found in `docs/EVALUATION.md` (sections 10 to 12 for 1.1,
14 to 16 for 1.2, 17 and 18 for 1.3, 19 for 1.4, 20 for 1.5, 21 for 1.6, 22 for 1.7) or in `reports/v17_scorecard.md` (the scorecards of 1.1
to 1.6 are in `reports/archive/`). Decisions are in `DECISIONS.md` (D-043 to D-061 for 1.1, D-066 to D-077
for 1.2, D-078 to D-096 for 1.3, D-097 to D-101 for 1.3.1, D-102 and D-103 for 1.3.2, D-104 to D-116
for 1.4, D-117 to D-125 for 1.5, D-126 to D-143 for 1.6, D-144 to D-148 for 1.7), the work log in `docs/PROGRESS.md` under `# v1.1` to `# v1.7`.

## Unreleased: work towards 1.8 (started 2026-12-22)

No verdict has changed; the released version is 1.7.0. Brief: `docs/BRIEF_V1_8.md`.

- `TrainedModel.judge` looks up only the rows whose ending is one of the 143: 2,522 addresses per second on a performance core instead of 2,398, and
  on all 462,762 rows of the project's tables and sets no verdict changes (D-150).
- Release 1.7 can be put back from its archive: the rollback check puts its list of names next to it, and its verdicts on set G are frozen (D-149).
- Candidate 1 of the brief is built: `phishguard data` writes the 151,686 names under the 143 endings that the phishing lists of the build name
  (`data/processed/listed_names_v18.txt.gz`), and a model whose metadata names that file never spares such a name. Model 1.7 names none, so nothing changes yet.
  On spent data it passes all five conditions of the brief, and 1.8 takes it (D-152).
- The names that Common Crawl's crawls of August, September, October and November 2026 fetched under the 143 endings were read in full (34 GB of index
  lines); with July's they make 2,994,427 names (`bundled/commoncrawl_2026-07-to-11_fetched_names_v18.txt.gz`). Judging by all of them (candidate 2) would
  take the ordinary sites under the endings of set G at High from 21.21% to 9.62%, but it loses recall on validation and on the test split, which the brief
  does not allow: it is dropped (D-152). Phase C ran before phase B, which needs January data (D-153).

## 1.7.0 - 2026-12-22

A name that Common Crawl's crawl of July 2026 had already fetched is no longer judged by its ending. Ordinary sites under the 143 endings that phishing uses most are called
phishing a third less often, and new phishing is caught as before. The weights and both thresholds are those of 1.6; the user asked to keep "phishing" strict under these
endings (D-144). Every target that the scorecard measures is met; speed and the build are answered by the final checks.

### Results against 1.6

| | 1.6 | 1.7 |
|---|---:|---:|
| **Set G, ordinary sites under the 143 endings (1,278): at High** | 33.33% | **21.21%** |
| ... at Medium or High | 80.67% | 50.55% |
| Set G, ordinary root pages (6,000): at High | 3.37% | 2.65% |
| **Set G, new phishing (6,053 domains first listed in December): at High; at Medium or High** | 53.63%; 79.56% | **53.59%; 79.55%** |
| Set G, phishing under the endings found when one in ten ordinary sites there is flagged | 30.06% | 37.51% |
| Test split of 1.0 (eighth use): PR-AUC / recall / false-positive rate | 0.9503 / 70.81% / 0.34% | 0.9506 / 70.60% / 0.25% |
| Validation: recall / false-positive rate | 69.85% / 0.43% | 69.48% / 0.39% |
| Older phishing of other lists (23,186): at High | 73.81% | 73.75% |
| Real sites with a name in another alphabet (437): High / Medium / Low | 19 / 72 / 346 | 5 / 55 / 377 |
| Every other fixed set, L and the challenge set | | the same |

### Changed

- **A name that the crawl of July 2026 fetched is judged as if it ended in `.com`**, when that gives the lower probability: under one of the 143 distrusted endings, on the registered
  domain or its `www.`, no lure name, no brand name, not on a hosting platform (D-146). The text of the address and its ending as a category are read with `.com`; every number stays.
  The 1,520,371 names travel with the model like the list of popular domains (`metadata.json`: `known_names`); nothing is looked up when an address is checked.
- The result carries a note when the rule applied, and its reasons then leave out the ending and quoted pieces of text.
- In set G the rule acted on 668 of the 1,278 ordinary sites under the endings and on 4 of the 6,053 phishing domains (2 went from High to Medium).

### Tried and dropped

- **Names that Common Crawl's domain graph of May to July 2026 knows** (9,784,114 under the endings). It took the ordinary pages at High under the endings lower still, but the graph also
  counts names that pages only link to, among them phishing names of 2024 that lists still link to, and validation recall fell by 0.96 points, where 0.5 was allowed (D-145).

### Added

- Set G (`holdout_v17.py`, `data/processed/holdout_v17.csv`), scored by 1.6 from its archive before any 1.7 model existed (`scripts/score_baseline_v17.py`, `reports/v17_baseline.json`).
- `known_names.py`, `scorecard_v17.py`, `scripts/build_known_names_v17.py`, `scripts/build_crawl_snapshot_v17.py`; the July crawl's names and G's material in `bundled/`.
- Release 1.6 in the rollback check, with the verdicts it gave set G.

### Corrected

- A test of the order of `phishguard evaluate` replaced the steps of the release it knew; when 1.7 became the live release, the real scorecard of 1.7 ran inside the suite and wrote
  `reports/` again. Its figures came out the same and G's record kept one use. Now no test can write into the real reports folder (D-148), as no test can build into the real
  data folder since 1.6 (D-143).

## 1.6.0 - 2026-12-22

A page behind a look-alike cannot make it look better any more. **The main aim was missed**: ordinary sites under endings that phishing uses a lot are called phishing as often as by 1.5. A first model that
seemed to repair this had learned a shortcut and was not released. The weights and the thresholds are those of 1.5. Eight of the thirteen measured targets of the brief are met, five are missed.

### Results against 1.5

| | 1.5 | 1.6 |
|---|---:|---:|
| **Lure names whose level falls when an ordinary page follows** (960 invented addresses) | 169 | **0** |
| 4,200 look-alikes with the path of a real ordinary page: High / Medium / Low | 27% / 73% / 0% | 93% / 7% / 0% |
| Ordinary sites under 139 distrusted endings (3,685): at High; at Medium or High | 45.29%; 80.73% | the same |
| New phishing (F, 4,432 domains): at High; at Medium or High | 55.10%; 80.80% | the same |
| Ordinary December pages at High (F, 6,291) | 92 (1.46%) | the same |
| All fixed sets, the challenge set, validation, the test split of 1.0 (seventh use) | see 1.5.0 | the same |
| Verdict level on 154,138 real addresses of eleven tables | | the same on every one |

### Missed

- **Targets 3, 4, 5 and 9, the main aim.** Under 143 endings (`.xyz`, `.top`, `.vip`, `.live`, `.pro` and others) 38% of ordinary pages drawn at random are at High, under all others 0.5%. Nothing changed there.
- **Target 12**, "no look-alike at Low": 17 typing errors of names on no brand list are Low, as in 1.5. No rule reads them, so this could not be met. No count is worse than in 1.5.
- Three standing limits that 1.5 missed: validation recall of 74.35% (69.85%), 116 of the 128 unlisted look-alikes (96), 29 of 30 fake blogs (27).

### Changed

- **A lure name is judged by the name.** A look-alike spelling of a well-known name, or a name with sign-in words on a platform that hands out free addresses, gets the probability of the bare
  name when that is higher than the probability of the whole address: no page, query or port behind the name makes the verdict milder. The reasons are then about the name, and `note` says so when the level would have been milder. On real addresses this has changed no level yet.
- **One reason instead of two for a letter of another alphabet.** The reason about the look-alike now also says how the address is sent and shown (D-136).
- `TrainedModel.probabilities(frame)` applies that rule, so for a lure name it is not the bare output of the calibrator.

### Tried and dropped

- **27,134 training rows under the 143 endings** (4,596 ordinary sites, 22,538 listed phishing domains). With them ordinary sites of the new test set were at High in 19% of the cases instead of 45%. But of the added ordinary sites 45% came with a path and of the
  phishing domains none, so the model had learned that a path means a harmless page, and the test set had the same habit. With the path of an ordinary page 62% of phishing names became Low (1.5: 25%). Four repaired mixtures failed the rules that
  were written down before they were tried (D-139, `reports/v16_additions.md`, `reports/archive/v1.6_rejected/`).

### Added

- Three evaluation sets (F, N and L), `scripts/analyze_endings_v16.py` (what the ending alone does to a verdict), `scripts/compare_additions_v16.py` (the trials above) and
  `scripts/archive_release.py` (puts a finished release into the archive).
- Release 1.5 in the archive with its source; the rollback check runs it. Release 1.6 is archived as well.

### Corrected

- The documents of 1.5 call their set of new phishing "4,432 domains that CERT Polska first listed in December". It is a random sample of the 14,917 usable ones, and they did not say so. The numbers stand (D-126).
- The report on 1.5 said that a next release had to wait for phishing listed after 22 December 2026. It did not: the rest of the list had never been read.
- Every run of the test suite rebuilt the three evaluation sets of 1.6 in the real folders, because three older tests did not know that step. The content stayed the same. Now no test can build into the real folders (D-143).

## 1.5.0 - 2026-12-22

Catches more phishing that is new, repairs both step backs of 1.4, and has a new one of its own. Judged on domains that
CERT Polska first listed in December 2026, a list that no training row was taken from. Eight of the twelve measured
targets of its brief are met; four are missed and named below. Nothing was changed after the evaluation.

### Results against 1.4

| | 1.4 | 1.5 |
|---|---:|---:|
| **New phishing** (4,432 domains), caught when both raise 117 false alarms | 50.81% | **57.63%** (+6.81 points, 95% interval +3.30 to +9.60) |
| ... each at its own threshold | 50.79% | 59.12% |
| ... without `.casa`, `.pro` and `.digital`, when both raise 117 false alarms | 53.0% | 54.6% |
| Ordinary December pages called phishing (6,291) | 117 (1.86%) | 127 (2.02%) |
| PR-AUC | 0.8875 | 0.9090 |
| Sold endings, ordinary sites at High (1,535) | 86.78% | **9.84%** |
| Sold endings, phishing at High (1,046) | 97.23% | 50.19% |
| New domains of MetaMask's list at High (2,000) | 42.50% | 64.05% |
| Real home pages of sites with names in other alphabets called phishing (437) | 22 | 19 |
| Fake blogs with a page or a tell-tale name caught (30) | 30 | 27 |
| Look-alikes of names on no brand list caught (128) | 97 | 96 |
| Sign-in pages (440), look-alike tricks (118), hosted phishing (78), tenants (80), challenge set (76) | 9, 118, 78, 76, 70 | the same |
| Validation: recall / false-positive rate | 70.69% / 0.46% | 69.85% / 0.43% |
| Test split of 1.0 (sixth use): PR-AUC / recall / false-positive rate | 0.9508 / 71.68% / 0.38% | 0.9503 / 70.81% / 0.34% |

### Missed targets

- Ordinary December pages at High: 2.02%, the limit was 2.0% (127 pages, 125 allowed).
- Phishing under sold endings: 47 points less than 1.4, 5 were allowed. 1.4 had called 87% of the ordinary sites there
  phishing as well.
- Look-alikes of the fixed sets at Low: 17 typing errors of names on no brand list (1.4: 20), none was allowed.
- No loss on the fixed sets: two of ten counts are worse (fake blogs, unlisted look-alikes).

### Changed

- **Endings that are sold as domain names are read as endings** (`uk.com`, `us.com`, `sa.com` and 121 others, `SOLD_ENDINGS`).
  `firm.uk.com` is a site of its own and no page on a platform; it borrows no popularity from `uk.com`, and a brand name
  in front of such an ending is never the brand's own address.
- **36 wallets, exchanges and crypto services are on the brand list** (110 names now). Ten that are ordinary words (`ledger`,
  `phantom`) count only as a whole word and only in the host.
- **15,000 domains of MetaMask's list are training data** (state of 30 November). Training data: 266,659 URLs. High starts at 0.8486
  (0.8403), Medium at 0.4597 (0.4535).
- **A look-alike spelling is at least Medium.** The probability and the verdict stay; the result has a new field `note`
  that says when the level was raised. `check --json` and `/api/check` have one more key. With the path of an ordinary page behind
  the name 1.4 called 62% of 4,200 constructed look-alikes Low (1.3: 49%), 1.5 none: 27% are High and 73% Medium, 48% only by this rule
  (`reports/v15_lookalike_paths.md`).

### Added

- Three evaluation sets, `scripts/analyze_gain_v15.py` (where the gain comes from, `reports/v15_gain.md`) and `scripts/analyze_lookalike_paths_v15.py`
  (look-alikes with real paths behind the name, `reports/v15_lookalike_paths.md`).
- Release 1.4 in the archive with its source; the rollback check runs it.

### Known step back

- Ordinary sites under `.pro` are called phishing in 20 of 59 cases (1.4: 3).

### Corrected

- The documents of 1.4 said of two look-alikes of `wikipedia.org` that "with a path both are High". That is true of sign-in paths, the only paths in that
  test set, and false of the path of an ordinary page. Found by a second reader of the report (D-125).

## 1.4.0 - 2026-12-22

Catches more phishing and raises fewer false alarms than 1.3, measured on a crawl month and a phishing
list state that are later than everything either model learned from. All eleven targets of its brief are
met. Two standing limits of 1.3 that the brief did not carry over are still missed, as they
were by 1.3: recall on the validation split (70.69%, the limit was 74.35%) and look-alikes of names on no
brand list (97 of 128 caught, the limit was 116).

### Results against 1.3

| | 1.3 | 1.4 |
|---|---:|---:|
| **December set** (7,708 URLs, scored once by each): phishing caught when both raise 113 false alarms | 70.92% | **75.23%** (+4.30 points, 95% interval +2.75 to +5.72) |
| December: phishing caught, each at its own threshold | 70.85% | 73.39% |
| December: legitimate pages called phishing (6,291) | 113 (1.80%) | **91 (1.45%)** |
| December: PR-AUC | 0.8654 | 0.8923 |
| December: phishing on domains first listed after October (228), when both raise 113 false alarms | 54 (23.7%) | 70 (30.7%) |
| ... each at its own threshold | 54 (23.7%) | 59 (**25.9%**) |
| Second hold-out (12,000 URLs of November): legitimate URLs called phishing | 1.36% | 0.95% |
| Second hold-out: phishing caught when both raise 103 false alarms | 71.34% | 74.26% |
| Real home pages of sites with names in other alphabets called phishing (437) | 28 | 22 |
| Look-alikes of names on no brand list caught (128) | 95 | 97 |
| Sign-in pages (440), look-alike tricks (118), hosted phishing (78), tenants (80), challenge set (76) | 9, 118, 78, 76, 70 | the same |
| Validation: recall / false-positive rate | 71.50% / 0.55% | 70.69% / 0.46% |
| Test split of 1.0 (fifth use): PR-AUC / recall / false-positive rate | 0.9512 / 72.27% / 0.35% | 0.9508 / 71.68% / 0.38% |

### Changed

- **The model learns from the hold-outs of 1.1 and 1.2** (24,000 URLs that can no longer judge a release).
  They bring recent phishing of a second list and pages of October. Training data: 251,659 URLs.
- **The threshold is set on September and August**, two months that no training page comes from; until 1.3
  one of the two sets was from the month of the training data. The limit is 1.5% as before; High starts at
  0.8403 (0.8258), Medium at 0.4535 (0.4539).
- **Isotonic calibration needs a clear margin** (0.0010 of log loss and no loss of PR-AUC). A near tie no
  longer changes the method, which had happened to a rebuilt copy of 1.3.

### Added

- The December set, an August table, and the rate of false alarms for each of five crawl months with
  intervals that draw whole index blocks (`reports/v14_months.md`).
- `scripts\build_holdout_december.py`, `score_baseline_december.py`, `analyze_months_v14.py`; the rollback
  check runs releases 1.2 and 1.3 from the archive.

### Known steps back

- `wikipedіa.org` with a Cyrillic letter and `vvikipedia.org`, typed without anything after the host, are Low
  (Medium with 1.3). With a sign-in path both are High. (Corrected on 2026-12-22; this said "with a path". With the path of a real
  ordinary page they are Low in 83% of cases, with 1.3 in 77%.)
- Legitimate sites under `.uk.com` are often called phishing: 11 of 22 on the old test split, 1 with 1.3. The
  platform list takes this sold ending for a hosting platform (D-116).
- Phishing on domains that no list had named yet is caught in about one of four cases. That was so
  before and is measured for the first time.

## 1.3.2 - 2026-12-06

The web page uses a wide window. Nothing else changed: the model is that of 1.3.0, and a window
narrower than 1088 pixels shows the page of 1.3.1.

### Changed

- **From a width of 1088 pixels the page is as wide as the window**, less a margin, up to a largest
  width (110rem). In a window of 2000 pixels it uses 92.8% of the width; 1.3.1 used 35.2% there.
  The type grows a little with the screen (16 to 19 pixels at the usual setting).
- **First visit:** the question (headline, field, examples) on the left and "How it works" on the
  right, in the middle of the height of the window. The page fits the window without scrolling at
  every wide size that was measured.
- **A result:** the field across the top and one card across the screen, with the verdict, the
  address and the meter on the left and the reasons on the right. On a full-HD screen the whole
  result of the example with the shortest reasons is on screen at once, and the others need 25 to
  108 pixels of scrolling. In a window of 1100 pixels the same result is 1,080 pixels high where
  the one column of 1.3.1 is 1,426.

### Kept

- **Narrower windows and phones:** 748 boxes of the page at 375, 800, 1000 and 1080 pixels were
  measured before and after, and none moved. The three pictures of the README at 800 pixels came
  out identical byte for byte.
- **The order of the page.** What is read and tabbed through first is what it was; the wide layout
  only says where a block stands. After a check the verdict has the focus, and two steps back
  reach the field.
- **The length of a line:** no line of text is longer than in 1.3.1 (52 times the size of its type).
- Motion, colours, examples, and every safety property of the page.

### How it was checked

- 7 new tests in `tests/test_web_v132.py`, written first (5 failed before the change). 1,587 tests in
  all. One earlier expectation changed again: the package version in `tests/test_release_v13.py`.
- In a real browser (Chrome 158 without a window): 36 states from 375 to 3440 pixels wide. No error
  of the browser, every request to 127.0.0.1, nothing overlaps, no sideways scrolling.

### Not verified

The wide page has not been looked at by a person yet. Other browsers, a real phone and a screen
reader as for 1.3.1.

## 1.3.1 - 2026-12-06

The local web page was redesigned. Nothing else changed: the model, its data, its thresholds and its
reasons are those of 1.3.0, the model file is the same file, and every number of the entry below
stands.

### Changed

- **The result** is a card with the level in words and an icon of its own, the address that was
  analysed, the probability as one number, and a meter that is cut where the levels change, with the
  two thresholds of the model printed under the cuts (45.4% and 82.6%). The bar of the old page did
  not show where Medium and High begin.
- **Every reason has a bar** for its weight next to the strongest reason of the result: to the right
  when it raises the risk, to the left when it lowers it. The weights were in the JSON and on the
  command line before; the page shows their proportion.
- **Four examples** can be tried with one click: a sign-in page of a known site, a blog on a free
  platform, a look-alike spelling, numbers instead of a name. They are addresses of the README.
- **Motion.** On the first visit the page builds from the top. After a check the card arrives, the
  meter fills up to the probability and the reasons follow, strongest first; a High result draws one
  ring around the card, once. Nothing repeats, and nothing moves for readers who asked their system
  for less motion.
- **After a check** the verdict takes the focus, so that a screen reader starts there; the title of
  the page names the level, and the headline of the first visit makes room for the result.
- **A light and a dark theme** that follow the system, with measured colours: text at least 4.5 to 1
  against what it stands on (least: 5.15), marks at least 3 to 1 (least: 3.07). The three risk
  colours stay apart for readers who do not see red and green as different (measured, D-099), and
  text never wears a risk colour.
- A page icon, a layout for narrow screens (the bar of a reason moves under its sentence), and styles
  for print and for systems that set their own colours.

### Kept

- No JavaScript, no `style` attribute, no link, nothing loaded from elsewhere; the same
  Content-Security-Policy, form token and escaping; 127.0.0.1 only. What is drawn for a result is
  written by the server as attributes of inline SVG.
- `POST /api/check`, the command line and the Python API are unchanged, apart from the version that
  the package states.

### How it was checked

- 32 new tests in `tests/test_web_v131.py`, written first (30 of them failed before the page was
  changed); the earlier tests of the page pass unchanged. 1,580 tests in all. One earlier expectation
  changed: the package version in `tests/test_release_v13.py`.
- In a real browser (Chrome 158 without a window, `scratch/tools/v131_shots.mjs`): 19 states, light
  and dark, 1280 and 375 pixels wide, less motion, forced colours and print. No error of the browser,
  and every request of the page went to 127.0.0.1.

### Not verified

Other browsers, a real phone, a screen reader, a system in high contrast, and whether the page
pleases a person who looks at it on a real screen: the browser of the desktop app was not on screen
during the work.

## 1.3.0 - 2026-12-03

Reads three kinds of address correctly that 1.2 read wrongly (platforms it did not know, the names
that tenants of a platform choose, look-alikes of names that are on no brand list) and tightens the
limit on false alarms for small sites from 2% to 1.5% by a rule fixed in advance. No training data
was added. On natural data the model ranks as 1.2 does; five of its seventeen targets are not met
and are listed below as they came out.

### Results against 1.2

| | 1.2 | 1.3 |
|---|---:|---:|
| Fresh hold-out (12,000 URLs, new for 1.3, scored once): legitimate URLs called phishing | 232 (3.07%) | 163 (2.15%) |
| ... of them home pages of small crawled sites (6,111) | 217 (3.55%) | 154 (2.52%) |
| ... of them on a host with a subdomain (322) | 60 (18.63%) | 46 (14.29%) |
| Fresh hold-out: PR-AUC | 0.9486 | 0.9482 |
| Fresh hold-out: recall, each release at its own threshold | 81.72% | 78.32% |
| Fresh hold-out: recall when both raise 163 false alarms | 78.20% | 78.32% |
| Fresh hold-out: recall when both raise 232 false alarms | 81.72% | 81.54% |
| Look-alikes of well-known names that are on no brand list caught (128, invented) | 49 | 95 |
| ... of them made with look-alike characters or two alphabets (88) | 36 | 86 |
| Bare addresses with a meaningless tenant name on 20 platforms: not waved through as Low (40) | 37 | 38 |
| Bare blog addresses with a meaningless name on Blogspot country domains: not Low (10) | 8 | 10 |
| Platforms of a second phishing list that the model recognises (133) | 104 | 127 |
| Real sign-in pages of well-known services called phishing (440) | 10 | 9 |
| Real home pages of sites with names in other alphabets called phishing (437) | 31 | 28 |
| Look-alike and brand-trick URLs caught (118) | 118 | 118 |
| Phishing on hosting platforms caught (78) | 78 | 78 |
| Hand-made challenge set (76) | 70 correct | 70 correct |
| Validation: recall / false-positive rate | 73.71% / 0.72% | 71.50% / 0.55% |
| Test split of 1.0 (fourth use): PR-AUC / recall / false-positive rate | 0.9484 / 72.51% / 0.62% | 0.9512 / 72.27% / 0.35% |

**Not met** (targets were fixed before any 1.3 model existed; nothing that feeds the model was
changed after the hold-out had been scored):

- Legitimate URLs of the hold-out at High: 2.15%, target at most 2.0% (the new limit plus half a
  point). The threshold lets 1.5% of the October and November pages through and 2.15% of the
  September pages of the hold-out.
- Home pages of the hold-out at High: 2.52%, same target.
- Hold-out PR-AUC: 0.0004 below 1.2, target 0.0001 above (95% interval of the difference: -0.0012
  to +0.0001).
- Validation recall: 71.50%, standing limit 74.35%. The limit on small sites sets the threshold; at
  the threshold that validation alone would give the model has 74.92% (D-069, D-094).
- Look-alikes of names on no brand list: 95 of 128 caught, target 116. 86 of the 88 made with
  look-alike characters or mixed alphabets are caught, 9 of the 40 made by a typing error (D-087).

Met narrowly or for a reason that should be said: recall at an equal number of false alarms is 0.11
points above 1.2 (interval -0.40 to +0.51: the two are level); the reduction on hosts with a
subdomain (4.35 points, interval 2.22 to 6.71) is the stricter threshold at work.

### Added

- **A hosting list that is kept by rule** (`platforms.py`, `scripts/find_platforms.py`): a widely
  used domain under which a phishing list shows at least 5 different hosts or 30 URLs is a platform
  candidate; each is listed, recorded as reviewed with a reason, or set aside as an institution, and
  a test fails while one is undecided. 186 "tenant domains" (site builders, free hosting, cloud
  storage, dynamic DNS; every host except the main and sign-in hosts is user content), five whole
  domains, one single host; `graph.org` and `telegra.ph` by hand.
- **Look-alikes without a brand list**: a name that reads as one of the 100,000 most widely used
  names once look-alike characters are undone (letters of other alphabets, digits used as letters,
  `rn` and `vv`), and any label that mixes two alphabets, is a look-alike spelling
  (`features.host_spelling`).
- **A table behind the limit on small sites** (`phishguard evaluate --what limit`,
  `reports/v13_long_tail_options.md`): thresholds, recall, false alarms and the targeted sets for
  limits from 1% to 3% and without a limit, with the price of a false alarm at each.
- **Evaluation**: a third fresh hold-out (September crawl, phishing on domains no earlier table
  uses); two targeted sets (80 invented tenant addresses on 20 platforms, 128 invented look-alikes
  of 41 names on no brand list) as permanent regression tests; the scorecard of 1.3 with the target
  table, both releases at equal numbers of false alarms and row by row; intervals for the three
  differences between the releases (`scripts/holdout_intervals_v13.py`).
- **Rollback that was tried**: release 1.2 is archived with its source code, and
  `scripts/rollback_check.py` runs it from the archive and compares all 12,000 verdicts with the
  frozen ones.
- `src/phishguard/platforms.py`, `scorecard_v13.py`; `scripts/build_crawl_snapshot_v13.py`,
  `build_targeted_fixtures_v13.py`, `freeze_baseline_v13.py`, `freeze_baseline_scores_v13.py`,
  `find_platforms.py`, `holdout_intervals_v13.py`, `rollback_check.py`.

### Changed

- **The decision threshold**: High risk from a probability of 0.8258 (1.2: 0.7637), Medium from
  0.4539 (0.4543). The limit on small sites is read on two validation sets together (the hold-outs
  of 1.1 and 1.2, 15,136 legitimate URLs) and is 1.5% instead of 2% (`config.LONG_TAIL_FPR`). The
  rule: the limit moves one step when a false alarm there buys a clearly different number of
  phishing URLs than a false alarm at the 1% point of the validation split (2.5 against 4.1 at 2%).
  Set the number back to 0.02 and retrain for the trade of 1.2.
- **The name a tenant chose is not read as the name of a site**: the character n-grams read
  `some-blog.blogspot.com` as `*.blogspot.com`. Counts, sign-in words and look-alike features still
  read the name.
- **The feature `brand_typo` means "a look-alike spelling of a well-known name"**: one typing error
  away from a brand (as before), written with look-alike characters, or mixing two alphabets. A
  bare look-alike such as `rnicrosoft.com` is High now (1.2: Medium).
- **The role of the hold-out of 1.2**: it has been seen, so it is validation data now.
- **Reasons**: a look-alike spelling is worded for the way it was made ("is written with a letter of
  another alphabet and reads as the well-known brand 'paypal'"; 1.2 called that "one typing error
  away"); a quoted piece of an address on a platform shows `*` for the tenant's name and says so; a
  domain that hands out subdomains is named as that.
- The longest word of a name in a script with vowel marks (Thai, Devanagari) is counted with its
  marks.
- `phishguard evaluate` writes the table of the limit and the scorecard of 1.3; the training report
  names the limit as it is (it printed 1.5% as "2%").

### Fixed

- **A build from scratch gives the training data that the model was trained on.** The fresh-copy
  check found that it did not: the 125 home pages with internationalised names that 1.2 added to
  the training data were chosen after asking the live brand features which names are look-alikes,
  1.3 changed what one of those features means, and a copy built from scratch chose 70 other pages
  and trained a different, worse model. The released model had been trained on the rows of 1.2,
  which were on disk, and is unchanged. The selection now asks what release 1.2 called a
  look-alike, and both sets of training additions are pinned by SHA-256 and checked when they are
  built (D-096).
- The training report and the training log name the limit on small sites as it is (1.5% was printed
  as "2%").
- A look-alike of a name that several brands share is said to read as that name (`0ffice` as
  'office'), not as the brand under which the brand list files it ('sharepoint').

### Measured and not built

- More training pages of small sites: fifteen variants of two new crawl pools, up to 104,875 rows.
  None catches more phishing at an equal number of false alarms on validation data that shares no
  source with the additions (D-085). Pages only on hosts with a subdomain, or only under distrusted
  endings, remove false alarms of that kind and cost more catches than they save (D-085, D-091).
- A rule for typing errors of names that are on no brand list: fires on about as many legitimate as
  phishing names at every setting (D-087).
- Hiding a look-alike label from the n-grams: catches the last bare look-alikes and costs 0.8
  points of recall at equal false alarms on validation data (D-092).

### Known limits that 1.3 leaves

- At its own threshold 1.3 catches 151 fewer of the 4,432 phishing URLs of the hold-out than 1.2
  (and raises 69 fewer false alarms). That is the limit of 1.5%.
- Legitimate small sites under endings that phishing favours (`.cn`, `.top`, `.xyz`, `.website`) and
  on hosts with a subdomain are still flagged far more often than others: 103 of 289 and 46 of 322
  on the hold-out.
- A bare look-alike of a name that is never phished can stay at Medium (`wikipedіa.org` with a
  Cyrillic letter: 0.68), because the n-grams count its resemblance to the real name in its favour.
- Three legitimate names with a digit that reads as a letter are called look-alikes and flagged
  (`shape5`, `i7media`, `region3`), and two of the hold-out (`inf0rmati0n`, `m4ster`).
- A platform without a training row is known by its flag alone: the three `graph.org` pages of the
  validation data stay Low although the platform is listed.
- The choice between sigmoid and isotonic calibration is a near tie (cross-validated log-loss
  0.23469 against 0.23485). The copy that trained on 70 other rows chose isotonic and was clearly
  worse on the hold-out (PR-AUC 0.9390 instead of 0.9482). Left as it is, because training code
  may not change after the hold-out has been scored; first item for a 1.4.

## 1.2.0 - 2026-12-03

Halves the false alarms on ordinary small sites and stops calling a site phishing because its name
is written in another alphabet. Five of its twelve targets are not met; they are listed below as
they came out.

### Results against 1.1

| | 1.1 | 1.2 |
|---|---:|---:|
| Fresh hold-out (12,000 URLs, new for 1.2, scored once): legitimate URLs called phishing | 327 (4.32%) | 174 (2.30%) |
| ... of them home pages of small crawled sites (6,111) | 283 (4.63%) | 162 (2.65%) |
| Fresh hold-out: PR-AUC | 0.9462 | 0.9569 |
| Fresh hold-out: recall, each release at its own threshold | 83.21% | 81.84% |
| Fresh hold-out: recall when both raise 174 false alarms | 78.27% | 81.84% |
| Real home pages of sites with names in other alphabets called phishing (437) | 432 | 31 |
| Real sign-in pages of well-known services called phishing (440) | 15 | 10 |
| Look-alike and brand-trick URLs caught (118) | 118 | 118 |
| Phishing on hosting platforms caught (78) | 78 | 78 |
| Phishing on Blogspot country domains caught (40) | 21 | 30 |
| Hand-made challenge set (76) | 70 correct | 70 correct |
| Validation: recall / false-positive rate | 75.70% / 1.00% | 73.71% / 0.72% |
| Test split of 1.0 (third use): recall / false-positive rate | 75.38% / 0.90% | 72.51% / 0.62% |

**Not met** (targets were fixed before any 1.2 model existed; nothing was changed after the hold-out
had been scored):

- Home pages of the hold-out at High: 2.65%, target at most 2.5%.
- Hold-out PR-AUC: 0.0107 above 1.1, target at least 0.015. (It is 0.0120 above validation; being
  more than 0.02 below validation was the failed target of 1.1.)
- Hold-out recall at an equal number of false alarms: 3.56 points above 1.1, target at least 5.
- Validation recall: 73.71%, standing limit 74.35%. The threshold is set by the new limit on small
  sites; it was decided in advance that this limit wins (D-069).
- Blogspot country-domain set: 30 of 40 caught, target 38 (D-075).

### Added

- **Training data**: 34,980 long-tail URLs on 33,166 registered domains that no other set uses:
  17,051 home pages and 4,067 other pages of small sites that Common Crawl fetched successfully,
  1,370 home pages on other hosts of those sites, 125 home pages of sites with names in other
  alphabets, and 12,367 phishing links of the Phishing.Database project, in the mix of the
  validation split.
- **A third limit on the threshold**: at most 2% of the legitimate URLs of the long-tail validation
  set may reach High, at most 10% Medium or High (`config.LONG_TAIL_FPR`, `LONG_TAIL_MEDIUM_FPR`).
  The long-tail validation set is the hold-out of 1.1, which had been seen and could no longer
  judge a release.
- **One site, one name**: a host typed in another alphabet (`сайт.рф`) and its wire spelling
  (`xn--80aswg.xn--p1ai`) are one address with one verdict. Lengths, hyphens, digits and randomness
  are counted on the name as written, not on its encoding.
- **Blogspot country domains** are a user-content platform under every public suffix, and a blog
  there is read as the same blog on `blogspot.com`.
- **Evaluation**: a new fresh hold-out from another crawl month and from phishing first listed in
  2026; two targeted sets (437 real home pages with names in other alphabets, 40 invented phishing
  URLs on Blogspot country domains) as permanent regression tests; the scorecard of 1.2 with the
  target table, the comparison of both releases at equal numbers of false alarms and row by row
  (`reports/v12_scorecard.md`); a hold-out record of its own.
- `src/phishguard/idn.py`, `longtail.py`, `scorecard_v12.py`; `scripts/build_crawl_snapshot_v12.py`,
  `build_idn_fixture.py`, `freeze_baseline_v12.py`, `freeze_baseline_scores_v12.py`.

### Changed

- The decision threshold: High risk from a probability of 0.7637 (1.1: 0.7166), Medium from 0.4543
  (0.4104). The limit on small sites decides both.
- **Reputation**: a host in another alphabet is looked up in the list of widely used domains like
  any other host. 1.1 gave no such host any credit and called the reason "look-alike characters".
- **Explanations**: a name in another alphabet is stated as a fact with its written form ("The host
  name is written in Cyrillic letters ('сайт.рф')") instead of "uses punycode, which can disguise
  look-alike characters". Only a name that mixes alphabets, or imitates Latin letters under a Latin
  ending, is called a look-alike. Text quoted in its wire spelling comes with its written form. A
  Blogspot country blog is told which address was typed and which was read. Non-ASCII text after
  the host is no longer called an imitation of letters and no longer always listed.
- `has_non_ascii` is about the part after the host; a host in another alphabet sets `has_punycode`
  whichever way it is typed. Still 50 features.
- `phishguard evaluate` writes the scorecard of 1.2; the report on the test split is labelled as a
  third use. `phishguard train` builds all the data first when a table is missing.
- `data/SOURCES.md` and the documents date the older Phishing.Database file by its last change
  (22 December 2025), not only by the commit that pins it (2 October 2026).
- Package version 1.2.0.

### Known limits of 1.2

- At its own threshold 1.2 catches slightly fewer phishing URLs than 1.1 (3,627 against 3,688 of
  4,432 on the hold-out). It raises about half as many false alarms; at an equal number it catches
  2.5 to 5 points more.
- Small sites are still flagged more often than well-known ones: 2.65% of home pages, 15.7% of
  legitimate URLs whose host has a subdomain.
- A bare blog address on Blogspot with a harmless-looking name is only Medium.
- A look-alike of a name that is not on the brand list is not recognised, also when it mixes
  alphabets: the training data holds no such host.
- Two platforms that the hosting list does not know showed up on the hold-out (`graph.org`,
  `framer.ai`). They were left out on purpose: nothing may change after the hold-out has been seen.
- The limits of 1.1 on subdomains of widely used domains, on phishing on a popular site's main
  address and on legitimate pages on user-content platforms stand (10 of 230, 36 of 38 and 49 of 87
  with model 1.2).
- The legitimate labels of the crawled pages are presumed, in training and in the hold-out.

## 1.1.0 - 2026-12-03

Fixes the false alarms of 1.0 on real sign-in pages without giving up the detection of look-alikes
and of phishing on free hosting platforms.

### Results against 1.0

| | 1.0 | 1.1 |
|---|---:|---:|
| Real sign-in pages of well-known services called phishing (440 URLs) | 374 (85.0%) | 15 (3.4%) |
| ... given any warning (Medium or High) | 402 (91.4%) | 27 (6.1%) |
| Look-alike and brand-trick URLs caught (118) | 117 | 118 |
| Phishing on hosting platforms caught (78) | 78 | 78 |
| Hand-made challenge set (76) | 60 correct | 70 correct |
| Validation: recall at a false-positive rate of 1.00% | 76.35% | 75.70% |
| Fresh hold-out (12,000 URLs, scored once): PR-AUC | 0.9193 | 0.9208 |
| Fresh hold-out: recall / false-positive rate | 76.26% / 4.74% | 75.25% / 4.18% |
| Test split of 1.0 (second use): recall / false-positive rate | 77.09% / 1.10% | 75.38% / 0.90% |

One target of the release is **not met**: the PR-AUC on the fresh hold-out should be within 0.02 of
validation and is 0.0257 below it (1.0: 0.0252 below). The hold-out's legitimate pages are a random
sample of the web, mostly small sites that the training data does not cover; 4.35% of their home
pages are flagged against 0.81% on validation. Nothing was tuned after the hold-out was scored.

### Added

- **Training data**: 1,970 legitimate sign-in, account, password and verification URLs on 1,209
  well-known domains (pages that Common Crawl fetched successfully, and Apple's list of
  change-password URLs). None is on a domain of an evaluation set.
- **Reputation of the registered domain**: a bundled list of the 100,000 most widely used domains
  (Tranco), checked by SHA-256 when the model is loaded. It lowers the risk only on a site's main
  host (`example.com`, `www.example.com`) and its sign-in hosts (`login.`, `accounts.`, ...), and
  never for an IP address, a user part before `@`, punycode or non-ASCII hosts, a user-content
  platform, a link shortener, a brand impostor, or a URL that carries another address which would
  not qualify itself. Nothing is looked up online.
- **User-content platforms**: 152 domains and 11 hosts where anyone can publish (`github.io`,
  `web.app`, `sites.google.com`, `weebly.com`, ...), next to the private section of the public suffix
  list. A page there gets no credit for the platform's popularity, and the reasons say so.
- **Typosquats**: a name one typing error away from a brand (`gooogle`, `githuub`, `linkedln`),
  letter pairs that imitate a letter (`rnicrosoft`), 17 more brands, four more spellings of "sign in".
- **Evaluation**: a fresh hold-out from sources the model never saw (frozen before any change), three
  targeted sets as permanent regression tests, a scorecard with the target table
  (`phishguard evaluate`, `reports/v11_scorecard.md`), and a record of what has been scored on the
  hold-out, kept by recipe (data, list and settings), so that a later change cannot pass for a
  first look.
- `CHANGELOG.md`; `scripts/compare_reputation.py`, `compare_subdomain_credit.py`, `fit_noise.py`,
  `reasons_examples.py`.

### Changed

- **Explanations**: every reason states one fact, and no sentence contradicts its arrow. Sign-in
  words are one reason that names the words; an IP address no longer also reports its digits; when
  the model reads a fact the other way than a reader would, the sentence says so ("..., which counts
  in its favour here").
- The decision threshold: High risk from a probability of 0.7166 (1.0: 0.6899), Medium from 0.4104
  (0.3994). Still the lowest value with a validation false-positive rate of at most 1%, now with one
  more condition: legitimate URLs on domains outside the top million must not be flagged more often
  than by 1.0.
- 50 hand-made features instead of 45. `is_hosting_platform` now uses the user-content list.
- `phishguard evaluate` also writes the scorecard; the report on the test split is labelled as a
  second use. Defanged URLs in reports also have their carried addresses defanged.
- Package version 1.1.0 (the package of 1.0 called itself 0.1.0).

### Known limits of 1.1

- A subdomain that is neither a main nor a sign-in host gets no popularity credit, because a URL
  cannot tell `events.<bank>.com` from a tenant of a platform that nobody has listed. 15 of the 230
  sign-in pages on such subdomains are still called phishing.
- Phishing that really sits on the main host of a widely used domain is mostly missed (35 of 38 on
  validation). That is the price of the credit.
- Legitimate pages on user-content platforms (personal blogs) are mostly flagged: 50 of 77 on
  validation.
- Home pages of small, unknown sites are flagged more than four times as often as the 1% of
  validation suggests (4.35% on the hold-out), and all nine legitimate internationalised domain
  names (punycode) in the hold-out are flagged.
- The first model 1.1 gave credit to every subdomain of a popular domain. It met all targets on
  validation and lost 2.86 points of recall on the test split, so the rule was narrowed before the
  hold-out was touched (decision D-059). The test split is what set that off; its 1.1 numbers are
  therefore not an untouched second look.

## 1.0 - 2026-12-02

First release. Logistic regression on 45 hand-made features, the top-level domain and character
n-grams of the normalised URL; sigmoid calibration; command line, Python API and a local web page.
Test split, evaluated once: PR-AUC 0.9505, recall 77.09% at a false-positive rate of 1.10%. Known
failure: real sign-in pages were called phishing. Kept in `models/archive/` and
`reports/archive/v1.0/`.
