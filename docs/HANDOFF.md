# PhishGuard - handoff

## In progress: v1.8 (started 2026-12-22, "Start now")

The released version is 1.7.0 (next block). 1.8 started on the user's "Start now" the same evening. Its judge needs phishing that CERT Polska first
lists after 22 December 2026, so phase B waits for January. Phase C did not need it and ran the same evening, before B (D-153): candidate 1 is taken,
candidate 2 dropped (D-152). Brief: `docs/BRIEF_V1_8.md`; work log: `docs/PROGRESS.md`, `# v1.8`.

| v1.8 phase | State |
|---|---|
| A - 1.7 restorable, the lookup shortcut, two studies on spent data | done (D-149, D-150, D-151) |
| B - set H built and frozen, 1.7 scores it from its archive | **waits for January**: no phishing first listed after 22 December exists yet |
| C - the lists of August to November read in full; the two candidates in code, tests first; their conditions on spent data | done, before B (D-153): candidate 1 passes its five conditions and is taken; candidate 2 fails both recall conditions and is dropped (D-152) |
| D - model 1.8 (the data of 1.7, with candidate 1), evaluated once on H | after B |
| E - documents, fresh copy, final audit, archive | after D |

**In the tree and not released:** `TrainedModel.judge` looks up only rows under the 143 endings (no verdict changes, D-150); `scripts/rollback_check.py`
puts a model's list of names next to the unpacked model and puts 1.7 back with its frozen verdicts on G (D-149, `reports/v18_frozen_1_7*`,
`scripts/freeze_release_v17.py`). Candidate 1 (D-152): `phishguard data` writes `data/processed/listed_names_v18.txt.gz` (151,686 names, pinned in
`known_names.LISTED_SHA256`), and `judge` never spares a name on it when the model's metadata names it (`listed_names`); model 1.7 names none.
The lists of the crawls of August to November are in `data/raw/commoncrawl/<crawl>/fetched_names_v18.txt.gz` (pinned in `scripts/build_known_names_v18.py`),
their union with July's in `bundled/commoncrawl_2026-07-to-11_fetched_names_v18.txt.gz` (2,994,427 names; candidate 2, dropped, kept as the evidence of
D-152). The count of the conditions: `scripts/count_candidates_v18.py`, `reports/v18_candidates.json`. `reports/performance.*` are those of 1.7.
Everything else is release 1.7.

**Start in January with** `docs/BRIEF_V1_8.md`, sections 3 to 6. Phase B: read CERT Polska's list again (`scripts/build_certpl_snapshot.py`), build H as
`holdout_v17.py` builds G (a `holdout_v18.py`, tests first), freeze it, and score it with 1.7 from its archive (as `scripts/score_baseline_v17.py` does).
Do not change a verdict before that baseline is on file.
`scripts/build_certpl_snapshot.py` writes one fixed file, `config.BUNDLED_CERT_POLSKA` (the snapshot of 22 December, which is the phishing of G): give the
January snapshot a file of its own and leave the December one as it is. Then phase D: `model.train_and_save` attaches the listed names
(`known_names.load_listed()`) as it attaches July's list, test first, with version 1.8. Expect target 1 of the brief to fail on H (brief, section 7).

## Status: v1.7.0 complete (2026-12-22)

Package 1.7.0, model 1.7 (`models/phishguard_model.joblib`, SHA-256 `87d5d362...`, High from 0.8486, Medium from 0.4597; the weights of 1.6 and 1.5), carrying the names
that the crawl of July 2026 fetched (`metadata.json`: `known_names`). The web page is that of 1.3.2; its note line now also says when a name was not judged by its ending. It is not running.

**The result in five lines.** The user decided to keep "phishing" strict under the 143 endings (D-144). 1.7 gets fewer false alarms there from evidence instead: a name that Common Crawl's crawl
of July 2026 fetched is judged as if it ended in `.com` (D-146). On set G, frozen before 1.7 existed, ordinary sites under the endings at High fall from 33.3% to 21.2%, and new phishing at
High stays at 53.6% (the rule touched 4 of 6,053 domains). Every target that the scorecard measures is met (D-147); speed and the build are in the final audit. A first version of the
evidence, names in Common Crawl's web graph, failed a condition on validation that was written before the count and was dropped (D-145).

| v1.7 phase | State |
|---|---|
| A - names in the domain graph of May to July 2026, counted on spent data | done: fails condition (d), validation recall (D-145) |
| A2 - names that the July crawl fetched, counted on spent data | done: passes all five conditions (D-146) |
| B - set G built and frozen, scored by 1.6 from its archive | done |
| C - the rule in the code, its note and its reasons | done |
| D - model 1.7 trained and evaluated once | done: every measured target PASS (D-147) |
| E - documents, fresh copy, final audit, archive | done; the final audit is at the end of `docs/PROGRESS.md`. Targets 10 and 11 PASS: 7.6 ms and 2,398 per second; a fresh copy gives the same model and scorecard by SHA-256, 2,051 tests pass, 1.2 to 1.6 run from the archive, 1.7 is archived |

### v1.7: what a new session must know first

- **G is spent for 1.7** (`holdout_v17.csv`): scored by 1.6 (from its archive) and once by 1.7 (`reports/v17_holdout_uses.json`). The next release needs a new set first.
- **The rule needs the typed address and the list.** `TrainedModel.judge` applies it only when the table has the column `url` and the model carries its list (`trained.known`, which
  `load_model` attaches from `metadata.json`). A model saved without a list, or a table without `url`, is scored without the rule, and nothing says so.
- **The list ages.** It knows names that existed in July 2026. A later crawl would add the sites of autumn, but renewing it changes the evidence of the rule: count on spent data first, then judge on new data.
- **Fetched, not linked.** The names of the domain graph (`known_names.BUNDLED_FILENAME`, six times as many) include old phishing names that lists still link to (D-145). Do not swap the two lists.
- **No test may build into `data/processed` or write into `reports/`** (D-143, D-148). `tests/conftest.py` stops both; a test of the build or evaluate command takes the fixture
  `build_steps_replaced` or `evaluation_steps_replaced` and replaces only the steps it is about. Two older tests had run the real step after a release moved on.
- **Take no row of CERT Polska's list for training**, of any month. The December reserve is used up: it is the phishing of G. Phishing first listed after 22 December 2026 can be read from January on.
- **1.2 to 1.6 run from the archive** (`scripts/rollback_check.py`; 1.6 with the verdicts it gave G). 1.7 is archived as well.

### For a v1.8 (each item that feeds the model needs a new evaluation set first)

1. **A new judge.** G is spent. From January: phishing that CERT Polska first listed after 22 December 2026, and ordinary pages of a crawl after December.
2. **Tried in phase C of 1.8 and dropped (D-152).** Renew the list of fetched names from a later crawl, and measure how fast the effect of the July list fades: the names
   that the crawls of July to November fetched would take G's ordinary sites under the endings at High from 21.21% to 9.62%, but cost 0.08 points of validation
   recall and 0.11 of test split recall, where none was allowed.
3. **Services under the 143 endings that hand out links or pages**: the rule leaves out the hosting platforms that the list knows, but not a link shortener that the model does not know
   (model card, failure modes 15 and 17). Count on spent data how often phishing behind such a service is spared before changing the rule.
4. What "For a v1.7" listed and 1.7 did not take up: phishing under plain `.com`, `.net` and `.org` names, typing errors of names on no brand list (17 of 40 at Low), a digit in the name,
   fake blogs without sign-in words, sign-in pages on hosting platforms, and how the page words a Medium.
5. The standing limits of 1.3: validation recall of 74.35% (69.48%), 116 of 128 unlisted look-alikes (96), 29 of 30 fake blogs (27).
6. **Done in phase A of 1.8 (D-149).** Putting 1.7 back needs its list next to the unpacked model: `scripts/archive_release.py` packs model, metadata, source and reports, not `bundled/`, and `load_model` looks
   for the list beside the model and then in `bundled/` of the unpacked copy. Add 1.7 to the rollback check with the scores it gives the next judge, and copy the list there.
7. **Partly done in phase A of 1.8 (D-150): only rows under the endings are looked up now (2,522 per second).** The lookup of the rule costs about a fifth of the batch rate on a performance core (2,398 per second, 1.6: 2,932; 1,198 on an efficiency core). Every address is looked up,
   also under endings where the rule cannot apply; asking the column `tld` first would spare most of it, with a test that shows that no verdict changes.

### Not verified in v1.7

The page with model 1.7 seen by a person; the presumed "ordinary" label of the sites in G; new phishing of another month or list; how fast the July list ages; whether anyone targets
the rule with names bought months ahead; a rebuild on another machine; a laptop; Python 3.11; `run_all.ps1 -Full`; the dependency audit.

## Earlier: v1.6.0 (2026-12-22)


Package 1.6.0, model 1.6 (now `models/archive/phishguard_model_1.6.joblib`, SHA-256 `fd8f0087...ae1aaf00`, High from 0.8486,
Medium from 0.4597). The web page is that of 1.3.2 with one new line (a note when the name raised the level) and is not running.

**The result in five lines.** The main aim, fewer ordinary sites called phishing for the ending of their name, was **missed**: under 143 endings 38% of ordinary pages drawn at random are at High, under all others 0.5%, as in 1.5.
A first model of 1.6 passed twelve of thirteen targets and was rejected, because it had learned from its new training data that a path means a harmless page, and one evaluation set had the same habit and rewarded it (D-139).
Released are the weights and thresholds of 1.5, bit for bit, with one rule on top: what follows a lure name can no longer lower its verdict (D-127). On 960 invented addresses that repairs all 169 cases; on 154,138 real addresses it changes no level.
Eight of thirteen measured targets are met. Missed: 3, 4, 5, 9 (the main aim) and 12 (17 typing errors at Low, as in 1.5). Three standing limits of 1.3 are missed as in 1.5.

| v1.6 phase | State |
|---|---|
| A - archive of 1.5, study of the endings, three evaluation sets (F, N, L), baseline of 1.5 | done, all pinned, 1.5 scored first (D-126, D-128, D-129) |
| B - a lure name is judged by the name | done (D-127) |
| C, D - training data for every distrusted ending, first model, evaluation | done and **rejected** (D-130 to D-137, replaced by D-139) |
| E2 - five variants against six rules on spent data | done: none passes, the additions are dropped (D-139) |
| D2 - released model, evaluation | done: 8 of 13 PASS, 5 FAIL (D-140) |
| E - documents, fresh copy, audit | done; the final audit is at the end of `docs/PROGRESS.md`. Target 14 PASS: a fresh copy gives the same model and scorecard by SHA-256, 1,974 tests pass, 1.2 to 1.5 run from the archive, 1.6 is archived |

### v1.6: what a new session must know first

- **F, N and L are spent** (`holdout_v16.csv`, `distrusted_endings_v16.csv`, `lure_names_v16.csv`): scored by the rejected and by the released model (`reports/v16_holdout_uses.json`, two recipes, the last is the released one).
  **Nothing that feeds model 1.6 may change** (data, feature values, lists, thresholds, training code): `test_release_v16.py` recomputes the recipe. The next release needs a new set first.
- **Two sources that are joined must look alike in everything except the label.** A crawl gives sites with their pages, a phishing list gives bare names. Compare share with a path, `www`, scheme and length class by class before a fit, and ask afterwards what a phishing name gets with the path of an
  ordinary page behind it (`scripts/compare_additions_v16.py`). An evaluation set from the same builder cannot show such a habit; it rewards it. Report home pages and deeper pages apart.
- **Never quote a detection rate without its ordinary neighbours.** 57% of new phishing at High sounds good; 38% of the ordinary pages under the same endings are at High as well (`docs/EVALUATION.md`, 21.2).
- **F shows too few false alarms** (1.46%). Its random blocks leave out the blocks read for N, so it has 2.5% of its pages under the 143 endings where E has 4.4% (D-138). Draw random blocks from a crawl that no table has read, and leave out known domains instead of whole blocks.
- **Take no row of CERT Polska's list for training**, of any month, or the list stops being a judge. About 6,000 of its December domains have never been read or scored (`scratch/tmp/v16_cert_free.csv` holds them: do not look into it). They are the reserve for 1.7; "first listed after
  22 December 2026" is worth more and can be read from January on (`scripts/build_certpl_snapshot.py`).
- **`TrainedModel.probabilities(frame)` is not the calibrator's output any more**: for a lure name it is the higher of two (`judge`). Use `probabilities` and `risk_levels(p, frame)`; never derive a level from the two thresholds alone. The table needs the column `url`:
  without it the rule does not run and says nothing. `data.load_feature_frame` has the column, `features.build_feature_frame` alone does not; one of my checks went wrong that way.
- **Two-part endings** (`my.id`, `com.cn`) are endings of their own to the model. Read a name with `features.read_host`, not with `rsplit(".")`.
- **`groupby(...).apply(...)` drops the column it groups by** in the pandas of this project (3.1). One of my trials lost the ending of 11,270 rows that way (`docs/PROGRESS.md`, correction to Phase E2).
- **1.2 to 1.5 run from the archive** (`scripts/rollback_check.py`). There is no reason to put 1.5 back: 1.6 differs from it only for lure names with a page behind them. `scripts/archive_release.py` archives a finished release; 1.6 is archived (model, source, reports). The rollback check can take it in 1.7, once its verdicts are frozen.
- **No test may build into the real folders.** `tests/conftest.py` stops every `prepare...` that is called without a folder of its own. A test of `phishguard data` takes the fixture `build_steps_replaced` and replaces only the steps it checks, so a step that a new release adds is covered
  without editing older tests (D-143). Until then every run of the suite rebuilt the three sets of 1.6 in `data/processed` while other tests read them.
- `reports/archive/v1.6_rejected/` holds the reports of the rejected model. Its scorecard is not to be quoted; the README there says why.
- `data\raw\commoncrawl\` holds about 5 GB of crawl index lines that the one-time scripts have read. No build needs them; they only spare a second download when such a script is run again. The project without them has about 900 MB.

### For a v1.7 (as 1.6 left the list; 1.7 took up items 1 and 2: D-144, D-146)

1. **Decided by the user: "phishing" stays as strict under the 143 endings as elsewhere** ("Keep it strict", D-144). High starts at the same limit for every ending; the later limits of `docs/EVALUATION.md`, 21.4
   (from 0.95 on: ordinary pages at High 38% to 20%, ordinary sites of N 45% to 24%, new phishing at High 57% to 38%, while 81% of it would have stayed at Medium or High) are not taken. Fewer false alarms under these endings have to come from evidence that the address does not carry (item 2).
2. **A sign that the address does not carry: how long a name has been known.** For instance a bundled list of names that a crawl of last summer already had (`CC-MAIN-2026-30` and older are unused). It would be part of the build like the popularity list, and nothing would be looked up.
   Count first, on random pages and spent phishing, what such a list knows; the full list of a million popular domains knows 3.6% of the ordinary sites under the 143 endings and 0.02% of the phishing. A count needs one index block of about 270 KB for each name, so 1,000 names are 0.3 GB;
   the whole list for the 143 endings would mean reading 8 to 9 GB of index lines of one crawl (`scratch/tools/v16e_volume.py`, from the five block tables on disk). **N cannot judge this**: its sites are there because two crawls had seen them.
3. **A new month.** E and F are two samples of the same three weeks. From January on read CERT Polska's list again ("first listed after 22 December 2026"), and take random pages of a crawl that no table has read. Until then the reserve of about 6,000 December domains can judge one more release.
4. **Phishing under a plain `.com`, `.net` or `.org` name** (5%, 4%, 1% at High). The text of the address does not carry it either; item 2 might.
5. **Typing errors of names on no brand list** (17 of 40 at Low), and an ordinary page behind one (lowers the level in 27 of 240 cases). Every rule tried in 1.3 fired on as many real sites as phishing.
6. **Smaller open points:** an ordinary subdomain in front of a look-alike (milder in 0.2% of 7,200 invented cases, never Low), a digit in the name (11.2% of such ordinary sites at High, 1.2% of the others), fake blogs without sign-in words in the name (24% at Low with an ordinary page), sign-in pages on subdomains that get no credit (9 of 229 at High), phishing under sold endings (50% caught), ordinary pages on
   hosting platforms (42 of 84 at High).
7. What a missed phishing address is worth against an accused site in general, and how the page words a Medium: not decided. For the 143 endings the user has put fewer missed phishing before fewer accused sites (item 1).

### Not verified in v1.6

The page with model 1.6 seen by a person; the presumed "ordinary" label of the sites in N; new phishing of another month or list; young ordinary sites with no history; whether anyone uses the trick that the new rule stops; a rebuild on another machine;
a laptop; Python 3.11; `run_all.ps1 -Full`; the dependency audit (run for 1.0 on the same pinned packages).

## Earlier: v1.5.0 (2026-12-22)

Package 1.5.0, model 1.5 (now `models/archive/phishguard_model_1.5.joblib`, SHA-256 `ef417742...ba59d2d4`, High from 0.8486,
Medium from 0.4597). The web page is that of 1.3.2 with one new line (a note when the level was raised) and is not running.

**The result in five lines.** On 4,432 domains that CERT Polska first listed in December, a list that no training row was taken from, model 1.5
catches 57.6% where 1.4 catches 50.8% at the same 117 false alarms (95% interval of the gain +3.3 to +9.6 points). **Most of that comes from three endings**
(`.casa`, `.pro`, `.digital`); for all others it is 54.6% against 53.0%. Ordinary sites under sold endings (`firm.uk.com`) are at High in 10% of cases instead of 87%.
Four of twelve measured targets are missed (5, 9, 10, 11), and ordinary `.pro` sites are a new step back: 20 of 59 at High (D-123).

| v1.5 phase | State |
|---|---|
| A - three evaluation sets (E, S, M), baseline of 1.4 | done, all pinned, 1.4 scored first |
| B - sold endings, wallet names, lowest level for look-alikes | done (D-117 to D-119) |
| C - training data: 15,000 MetaMask domains, one choice among five variants | done (D-120) |
| D - evaluate once | done: 8 of 12 PASS, 4 FAIL (D-121 to D-125) |
| E - documents, fresh copy, audit | done; the final audit is at the end of `docs/PROGRESS.md`. Target 13 PASS: the fresh copy is identical by SHA-256, 1,823 tests pass |

### What v1.5 left behind

- **E, S and M are spent** (`holdout_v15.csv`, `sold_endings_v15.csv`, `metamask_december_v15.csv`): scored by 1.5 once
  (`reports/v15_holdout_uses.json`, one recipe, `8a554980...`). E is a random sample of 4,432 of the 14,917 usable December domains of the list, which this block did not say (D-126).
- **Take no row of CERT Polska's list for training**, of any month, or the list stops being a judge. (102 of its domains are in the training data because other lists name them
  too; none of the 4,432 of E.) A list mostly teaches
  its own style (`docs/EVALUATION.md`, 20.6). The list has no address for a past state and reaches back six months only, so read it again and keep the new
  entries: "first listed after 22 December 2026" is a clean set for 1.6 (`scripts/build_certpl_snapshot.py`).
- **Look at a gain by ending before you quote it** (`scripts/analyze_gain_v15.py`). The +6.8 points of 1.5 are +1.6 without three endings.
- **The look-alike sets hold lure paths only** (`/login`, `/verify`, ...), the other invented phishing sets nearly so. Their counts say nothing about a look-alike with an ordinary page behind the
  name: 73% of those are only Medium, and 1.4 called 62% Low (D-125, `scripts/analyze_lookalike_paths_v15.py`).
- **Two readings of a host exist on purpose.** `features.read_host` and `site_domain` know the sold endings (what the model sees);
  `host_registered_domain` does not (how the tables are grouped and split). Mixing them moves rows between splits.
- **The result has a field `note`**, and the level can be higher than the probability says (`model.risk_levels`). Never derive a level from the two thresholds alone.
- **1.2, 1.3 and 1.4 run from the archive** (`scripts/rollback_check.py`). To put 1.4 back, use its source together with its model: the live code cannot run it, because
  the feature values changed. Unpack `models/archive/source_1.4.zip` into a folder of its own and copy three files into its `models/`: `models/archive/phishguard_model_1.4.joblib` as `phishguard_model.joblib`,
  `models/archive/metadata_1.4.json` as `metadata.json`, and `data/reference/popular_domains_tranco_JZYLY_top100000.txt` under its own name (this is what `unpack` in the script does). The source was rebuilt by undoing the recorded edits and reproduces all 10,723 frozen verdicts.
- Do not run the rollback script and `tests/test_rollback_v12.py` at the same time: both unpack into `scratch/rollback-<release>`.

### What v1.5 listed for a v1.6

Seven items. 4 (look-alikes with an ordinary page) is done. 1 (honest sites under distrusted endings) was tried and not solved. What is left of the others is under "For a v1.7" above.

### Not verified in v1.5

The page with model 1.5 seen by a person; the presumed legitimate labels of crawled pages; the price of the gain for honest `.casa` and `.digital` sites (none in the
sample); phishing that neither CERT Polska nor MetaMask lists; a rebuild on another machine; a laptop; Python 3.11; `run_all.ps1 -Full`;
the dependency audit (run for 1.0 on the same pinned packages).

## Earlier: v1.4.0 (2026-12-22)

Package 1.4.0, model 1.4 (`models/phishguard_model.joblib`, SHA-256 `9213f87d...edd49741`, High from 0.8403,
Medium from 0.4535). The web page is that of 1.3.2 and is not running.

**The result in four lines.** On a set of December 2026, later than all training data, model 1.4 catches 75.2%
of the phishing where 1.3 catches 70.9% at the same 113 false alarms, and at its own threshold it calls 1.45%
of ordinary crawled pages phishing instead of 1.80%. All eleven targets of the brief are met.
Phishing on domains that no list had named yet is caught in 26% of cases (1.3: 24%; 31% at equal false alarms). Two small steps
back were found after the evaluation and are written down, not repaired (D-115, D-116).

| v1.4 phase | State |
|---|---|
| A - first hold-out (H14, November), baseline of 1.3 | done on 2026-12-20 by another agent on Linux; audited on Windows: correct, but it shares its month and its phishing list with the training data, so it is a second opinion (D-110) |
| A2 - December set and August table | done (D-111) |
| B - calibration and false alarms by crawl month | done (D-108, `reports/v14_months.md`) |
| C - spent hold-outs as training data, limits on unseen months, calibration rule | done (D-112, D-113) |
| D - train, evaluate once | done: 11 of 11 targets PASS (D-114) |
| E - documents, fresh copy, audit | done; the final audit is at the end of `docs/PROGRESS.md`. Target 7 PASS: the fresh copy is identical by SHA-256, 1,676 tests pass |

### v1.4: what a new session must know first

(Written for 1.4. What 1.5 changed: the two sets are development data now, and the recipe test of 1.4 is a record.)
- **Both evaluation sets of v1.4 are spent** (`holdout_v14.csv`, `holdout_v14_december.csv`): scored by 1.4 once
  (`reports/v14_holdout_uses.json`, one recipe, `3bceb3c5...`), errors read. **Nothing that feeds model 1.4 may
  change** (data, feature values, lists, thresholds, training code): `test_release_v14.py` recomputes the
  recipe. The next release needs a new set first. A January crawl and a later commit of the list would do;
  `scripts/build_crawl_snapshot_v14.py` and `holdout_december.py` show how the last one was made.
- **The roles of the tables:** training: `train`, both additions, `holdout` (1.1), `holdout_v12`. Thresholds:
  `validation`, `holdout_v13`, `longtail_august`. Judges, now spent: `holdout_v14_december`, `holdout_v14`.
  `model.TRAINING_TABLES` and `model.LONG_TAIL_TABLES` say it in code.
- **An evaluation set must share neither the month nor the phishing list of the training data.** H14 shared
  both and disjoint domains did not make up for it.
- **Rates of crawled pages come in groups.** Use the intervals of `months.py`, which draw index blocks. The
  Wilson intervals of `reports/v14_phase_b.md` are too narrow.
- **1.2 and 1.3 run from the archive** (`scripts/rollback_check.py`). The Linux difference of 1.4e-7 came from other
  builds of the libraries.
- `scratch/venv-linux` and `scratch/tmp/uv-cache` (about 1 GB) belong to the agent of 2026-12-20 and are not
  needed on Windows. They were left alone.
- The whole suite in five parts at once: `bash docs/handover/tools/v14_suite.sh` (about a minute).

### For a v1.5 (each item that feeds the model needs a new evaluation set first)

1. **New phishing on bare domains** (26% caught at the shipped threshold). Many imitate regional banks and crypto wallets that are on no
   brand list (`en-navyfederal.com`, `camdennationalbank-us.com`, `do-ledger.at`). A public list of banks and wallets as
   names that a look-alike can imitate is the most promising step.
2. **Endings that are sold are not platforms** (D-116): `uk.com`, `us.com`, `eu.com`, `gb.net`, `de.com` and others
   come from the private section of the Public Suffix List. Take them out of the platform list. Make a
   targeted set of legitimate sites under them first; there is none.
3. **A look-alike must not be Low** (D-115). A lowest level of Medium when the look-alike reason fires would
   repair `wikipedіa.org` and `vvikipedia.org`; count what it does to real names with digits (`4front`, `level5`).
4. **Judge on new domains.** Report the links that no list had named by the training date as a target of its own.
5. **Refresh.** The gain of 1.4 is knowledge of campaigns of autumn 2026, and it ages.
6. Still open from "For a v1.4" below: 3 (typing errors), 6 (names with digits), 7 (small sites under distrusted
   endings), 8 (what a missed phishing URL is worth), 10 (wording). Done or overtaken: 1, 2, 5 for
   `graph.org` (Medium now), 9 (every table is pinned).

### Not verified in v1.4

The page with model 1.4 seen by a person; the presumed legitimate labels of crawled pages; phishing that
Phishing.Database does not collect; a rebuild on another machine; a laptop; Python 3.11; `run_all.ps1 -Full`;
the dependency audit (run for 1.0 on the same pinned packages).

## Earlier: the handover folder, 1.3.2 and 1.3.1

**2026-12-20: handed over.** The user asked for the chat to be exported so that another agent can continue, and
then for everything to be in the docs folder: `docs/handover/` (D-106), to be started with
`CONTINUE_HERE.md`. Where a block below says "it runs on port 8797", start it first with
`docs\handover\tools\v131_restart_web.ps1`.

**v1.3.2: the page on a wide screen.** The user sent a picture of the page of 1.3.1 in a window of
2000 pixels (a column of 704 pixels in the middle) and wrote: "it would be good to have it full
screen but no compromise". From a width of 68rem (1088 pixels) the page now uses the window: the
question beside "How it works" on the first visit, the verdict beside the reasons in a result
(D-102). "No compromise" was read as: nothing that 1.3.1 does well is given up, and that was
measured (D-103): 748 boxes at four narrower widths, none moved; the order of the document, the
length of a line, the motion and the safety properties are as before. 1,587 tests pass, none skipped.

- **Files:** `web/templates/index.html` (two blocks: `div.start` around the question of the first
  visit, `div.summary` around verdict, address and meter), `web/static/style.css` (one block of
  rules, `@media (min-width: 68rem)`, and two largest widths), `tests/test_web_v132.py`,
  `__init__.py` and `pyproject.toml` (1.3.2), two pictures `docs/images/web_v132_wide_*.png`.
- **Rules that tests hold:** there is exactly one block for the wide window and nothing about
  columns outside it; the order of the elements is that of 1.3.1; no `order` property.
- **To check a change of the layout:** record the boxes before it (`node
  scratch\tools\v131_shots.mjs <chrome.exe> <profile folder> <output folder>
  http://127.0.0.1:8797/ boxes before`), make the change, record them again with `after`, and
  compare with `scratch\tools\v132_compare_boxes.py`. Without the last two words the tool runs its
  36 states and reports how much of the window the page uses.
- **Not verified:** the wide page seen by a person (the user saw 1.3.1 on a real screen, not yet
  1.3.2); other browsers; a browser without container queries (the four examples then stand three
  and one where they do not fit in a row).

**v1.3.1: the web page, and nothing else.** The user looked at the local page and asked for a better
one ("improve the UI UX add animations make the like a professional UI UX dev"). It was redesigned:
a result card with a meter that is cut at the two thresholds of the model, a bar for the weight of
every reason, four examples to try, motion in CSS, a light and a dark theme with measured colours.
It still has no script, no inline style and no link, and its Content-Security-Policy is unchanged.
**Nothing that feeds the model was touched**: the model file (SHA-256 `459f8147...`), the data, the
reports and the hold-out record carry the dates of 2026-12-03. Decisions D-097 to D-101, PROPOSED
like all others; the log is under `# v1.3.1` in `docs/PROGRESS.md`; the tests are
`tests/test_web_v131.py` (1,580 tests pass in all, none skipped).

- **Files:** `src/phishguard/web/templates/index.html`, `web/static/style.css`,
  `web/static/favicon.svg` (new), `web/app.py` (`EXAMPLES`, `gauge`, `reason_strengths`,
  `reason_bars`; the form accepts `example=<key>`), `__init__.py` and `pyproject.toml` (1.3.1), three
  pictures in `docs/images/web_v131_*.png` (the two pictures of 1.0 are still there, not shown).
- **Rules of the page that tests hold:** no `<script`, no `<style`, no ` style=`, no `<a `, no event
  handler, nothing referenced but its own stylesheet and icon; the stylesheet loads nothing and has
  no animation that repeats; the colours are measured (change a risk colour only after measuring
  again, D-099); the level that is marked on the meter is the one the model gave.
- **To look at it here:** it runs on port 8797 as a process of this session
  (`scratch\tools\v131_restart_web.ps1` restarts it, with `-StopOnly` it stops it; the id of the
  process is in `scratch\tmp\v13_web.pid`). Flask keeps the template in memory, so restart after
  changing it; the stylesheet is read anew on every request.
- **To check it in a browser again:** `node scratch\tools\v131_shots.mjs <chrome.exe> <profile
  folder> <output folder> http://127.0.0.1:8797/` (add `docs` for the pictures of the README). It
  needs Node 22 or newer and Chrome. Give it a profile folder inside `scratch\tmp` and delete that
  folder afterwards.
- **Not verified:** other browsers than Chrome 158 without a window, a real phone, a screen reader,
  high contrast on a real system, and a person looking at it on a real screen (the browser pane of
  the desktop app was not on screen, and a page that is not on screen does not run its animations
  there).
- **The user's answer (2026-12-06):** "looks good", after three pictures of the page had been sent
  and while the page was running on port 8797. Whether the live page was opened is not known. No
  decision was approved by it: D-097 to D-101 stay PROPOSED.
- **Seen on the way, not changed:** `pip show phishguard` says 0.1.0 in this folder: the editable
  install was made once at the start, and the folder has no setuptools to refresh it without a
  download. `phishguard --version` and the package say 1.3.1, and a fresh install is right.

v1.0, v1.1, v1.2 and v1.3 are complete (final audits in `docs/PROGRESS.md`; the log ends with "v1.3
final audit", followed by the page of v1.3.1). v1.3 followed `docs/BRIEF_V1_3.md`, which the agent wrote for a task that another
session of the user handed over ("Build PhishGuard v1.3": the six items of "For a v1.3" further
down). Decisions D-078 to D-096, all PROPOSED: the user has approved none of them. Phases A to F are
logged under the heading `# v1.3` in `docs/PROGRESS.md`, each with a PLAN and a REVIEW.

**The result in four lines.** Model 1.3 reads three kinds of address correctly that 1.2 read
wrongly: it recognises 127 instead of 104 of 133 platforms of a phishing list it was not made from,
no invented tenant name can make a bare address on a platform Low, and it catches 95 instead of 49
of 128 invented look-alikes of names that are on no brand list. It adds no training data. Its limit
on false alarms for small sites is 1.5% instead of 2%, by a rule fixed in advance, so that at its
own threshold it raises 163 instead of 232 false alarms on the fresh hold-out and catches 78.3%
instead of 81.7% of the phishing; at an equal number of false alarms the two models are level.
Twelve of its seventeen targets are met and five are recorded as FAIL; nothing that feeds the model
was changed after the hold-out had been scored.

| v1.3 phase | State |
|---|---|
| A - freeze the v1.2 baseline, build the new evaluation sets | reviewed; all exit criteria PASS |
| B - more long-tail training data (item 3) | reviewed; no training row is added (D-085, D-091) |
| C - rule changes: hosting list, tenant names, look-alikes, two corrections (items 1, 2, 4, 6) | reviewed; exit criteria PASS (D-086 to D-093) |
| D - the long-tail limit (item 5), retrain, score the new hold-out once | reviewed; exit criteria PASS. Target table: 12 PASS, 5 FAIL (below) |
| E - explanations (done before the hold-out, amendment 3 of the brief) | reviewed; exit criteria PASS; point 6 of the Definition of Done half met; reader's understanding NOT VERIFIED |
| F - regression tests, docs, fresh copy, rollback check, audit | reviewed; exit criteria PASS. The second fresh copy is identical by SHA-256 (the first found a fault in the build, D-096); 1,548 tests pass |

### Decisions the user may want to look at first

All nineteen are PROPOSED. The ones that shaped the release:

- **D-078 to D-081**: the scope, the new hold-out, the targets. Target 10 of v1.2 (Blogspot set at
  95%) was replaced openly by one that can be met honestly (D-081).
- **D-085 and D-091**: no training data is added. Item 3 (false alarms on hosts with a subdomain and
  under distrusted endings) ends as a measured limit, not a repair.
- **D-086 to D-088**: the hosting list by rule, look-alikes without a brand list, the name of a
  tenant hidden from the n-grams.
- **D-092**: `brand_typo` now means "a look-alike spelling of a well-known name". It replaced part
  of D-087 and D-089 the same day, after single addresses had been probed.
- **D-094**: **the limit on small sites moved from 2% to 1.5%.** This is the one decision that
  changes what a user sees most: fewer false alarms, fewer catches. It followed a rule fixed in the
  brief; the step is close to the line of the rule (a factor of 1.62 against 1.5). To undo it, set
  `config.LONG_TAIL_FPR = 0.02` and retrain (and build a new hold-out to judge the result).
- **D-095**: the release ships with five failed targets, and nothing was tuned after the hold-out.
- **D-096**: a fault in the build, found by the fresh-copy check after the hold-out had been scored
  and repaired without touching the released model: a build from scratch chose 70 other training
  rows than the model had been trained on. Both sets of training additions are pinned now.

### v1.3: what a new session must know first (as of 1.3; the block of 1.4 at the top comes first)

- **The fresh hold-out of v1.3 (`data/processed/holdout_v13.csv`, SHA-256 `804facb0...`) is spent.**
  Model 1.2 was scored on it for the baseline and model 1.3 once, as the final model
  (`reports/v13_holdout_uses.json`: one recipe, `c9618295...`). Its errors have been read. **Nothing
  that feeds model 1.3 may change any more** (data, feature values, the hosting, brand and word
  lists, the reference list, thresholds, limits, training code): a test recomputes the recipe and
  fails if it does. A later release needs a new hold-out before it changes anything, and uses this
  one as validation data.
- **The hold-outs of v1.1 and v1.2 (`holdout.csv`, `holdout_v12.csv`) are validation data.** Their
  legitimate rows set both thresholds together (15,136 URLs).
- The frozen baseline is `tests/fixtures/v12_baseline.json` (model 1.2 on every v1.3 set) and
  `tests/fixtures/v12_baseline_scores.csv` (its verdicts on the new hold-out row by row). The target
  table is code: `scorecard_v13.targets`.
- Model 1.3 is the model in `models/` (SHA-256 `459f8147...2f0e1c7c`, High from 0.8258, Medium from
  0.4539). **Model 1.2 can be run again**: it is archived with its source code
  (`models/archive/phishguard_model_1.2.joblib`, `metadata_1.2.json`, `source_1.2.zip`; reports in
  `reports/archive/v1.2/`), and `scripts\rollback_check.py` unpacks it, scores the hold-out with it
  and compares all 12,000 verdicts with the frozen ones (PASS; a test runs it). Model 1.1 is a
  record only (no source archived).
- **The training data is frozen by hash, not only by rule** (D-096). `train_additions.csv` and
  `train_additions_v12.csv` have pinned SHA-256 values (`config.ADDITIONS_SHA256`,
  `ADDITIONS_V12_SHA256`) and `phishguard data` stops when one comes out different. The selection of
  those tables reads live code (the hosting list; until v1.3 also live brand features). If a later
  release changes a list and the build stops there, that is this check doing its work: give the new
  release a table of its own, do not move the pin.
- **A second v1.3 model has seen the hold-out, by accident.** The first fresh copy trained on 70
  other rows (the fault above), chose isotonic calibration and was scored by `run_all.ps1` in the
  copy; its target lines were read (hold-out PR-AUC 0.9390, legitimate URLs at High 2.38%). No
  choice was made from them, the copy is deleted, and the record in this folder
  (`reports/v13_holdout_uses.json`) holds the one recipe of the released model, whose numbers were
  the first look. It is said here so that nobody finds it out later.
- **The calibration method is chosen on a near tie.** `model.choose_calibration` takes isotonic
  when its cross-validated log-loss on the validation split is lower than that of sigmoid: 0.23485
  against 0.23469 for the released model. Seventy other training rows turned it, and the isotonic
  model is clearly worse on the hold-out (it ties many probabilities). Training code may not change
  after the hold-out, so this is left as it is and is item 1 for a v1.4.
- **There is no newer phishing snapshot.** The phishing of the v1.3 hold-out is a second draw from
  the file that the phishing of the v1.2 hold-out came from (other registered domains). A v1.4 that
  finds a newer public list should build its hold-out from that.
- **A fresh hold-out cannot show changes that are about known platforms**: by its recipe it shares
  no registered domain with any earlier table or with the older phishing file. Items 1 and 2 were
  judged on targeted sets, on the newer phishing file and on the old test split.
- One-time network work of v1.3 is cached under `data/raw/` and bundled in `bundled/`: September
  random pages (the hold-out's legitimate pool), November random pages of 2,800 further blocks and
  August random pages of 1,400 blocks (read for Phase B; no row of any table comes from them), six
  GDELT days. All hashes are pinned in `config.py` (`BUNDLED_FILES_V13`, `GDELT_HOLDOUT_V13_SHA256`).
- To keep the hosting list current: `scripts\find_platforms.py` on a newer phishing file; every
  candidate goes into `config.USER_CONTENT_TENANT_DOMAINS` (or a user-content group) or into
  `config.PLATFORM_REVIEWED` with a reason; a test fails while one is undecided. That is a model
  change and needs a new hold-out.
- Never edit `features.py`, `config.py`, `hosting.py`, `reputation.py`, `crawlindex.py` or `idn.py`
  while a process that loads feature tables is running (the feature cache is named after their
  bytes).
- The scripts behind the numbers of the v1.3 reviews are in `scratch\tools\v13_*.py`, their logs and
  outputs in `scratch\tmp\v13_*`, small API listings in `scratch\research\v13_*`. They are the
  record, not part of the build, and may be deleted. The trial models of Phase C and the fresh copy
  are gone. `scratch\pytest-verify\` belongs to someone else: leave it.

### Where v1.3 stands (model 1.3; numbers from `reports/v13_scorecard.md`)

| # | Target | v1.2 | v1.3 | Verdict |
|---|---|---|---|---|
| 1 | New hold-out: legitimate URLs at High, at most 2.0% | 3.07% | 2.15% (163 of 7,568) | FAIL |
| 2 | New hold-out: crawled home pages at High, at most 2.0% | 3.55% | 2.52% (154 of 6,111) | FAIL |
| 3 | New hold-out PR-AUC: at most 0.02 below validation, at least 0.0001 above v1.2 | 0.9486 | 0.9482 (-0.0004) | FAIL |
| 4 | New hold-out recall at equal false alarms: at least 0.02 points above v1.2 | 78.20% | 78.32% (+0.11) | PASS |
| 5 | New hold-out: hosts with a subdomain at High, at least 2.01 points below v1.2 | 18.63% | 14.29% (46 of 322) | PASS |
| 6 | Validation FPR at most 1% | 0.72% | 0.55% | PASS |
| 7 | Validation recall at least 74.35% | 73.71% | 71.50% | FAIL |
| 8 | Sign-in set: at most 5% High, 10% Medium or High | 2.27% / 5.23% | 2.05% / 4.77% | PASS |
| 9 | Look-alikes of v1.1 caught, at least 117 | 118 | 118 | PASS |
| 10 | Hosted phishing caught, no drop | 78 | 78 | PASS |
| 11 | Legitimate internationalised names at High, at most 10% | 31 of 437 | 28 of 437 | PASS |
| 12 | Blogspot set: 29 of 30 with a page or tell-tale name caught; no bare plain name at Low | 30; 8 of 10 | 30; 10 of 10 | PASS |
| 13 | Tenant set: 95% caught; 95% of the bare plain names not Low | 40 of 40; 37 of 40 | 40 of 40; 38 of 40 | PASS |
| 14 | Unlisted look-alikes caught, at least 90% | 49 of 128 | 95 of 128 | FAIL |
| 15 | Hosting list recognises at least 90% of the platforms of the newer phishing file | 104 of 133 | 127 of 133 | PASS |
| 16 | The table behind the long-tail limit, and the choice by the rule | no table | table; 1.5% | PASS |
| 17 | All tests pass | 1,244 | 1,548 pass | PASS |

- Trained by `phishguard train` in 240 s. The long-tail limit decides both thresholds. No loop-back
  was used, and that was written down before the hold-out was scored; the reasons were read before
  it as well.
- How sure the three comparisons with model 1.2 are (2,000 paired resamples,
  `reports/v13_holdout_intervals.json`): PR-AUC -0.0004 (95% interval -0.0012 to +0.0001); recall at
  equal false alarms +0.11 points (-0.40 to +0.51); hosts with a subdomain 4.35 points fewer (2.22
  to 6.71). Target 4 passes on a difference of the size of chance, target 3 fails on one, and
  target 5 passes because the threshold is stricter.
- The five FAILs are explained one by one in `docs/EVALUATION.md` 18.1 and in D-094 and D-095. Do
  not "fix" them by moving a limit or a threshold.
- Definition of Done of the brief: points 1 to 5 and 7 to 10 met; point 6 half met (a look-alike of
  an unlisted name with a Cyrillic letter is High with a sign-in path and for 27 of 28 such
  entries, Medium as the bare `wikipedіa.org`; a look-alike made by a typing error is not
  recognised, 9 of 20 with a sign-in path are High).
- `phishguard evaluate` runs the v1.3 scorecard now (and the table of the limit). Running it again
  with the same model only reproduces the numbers (same recipe on the record).

### What the phases of v1.3 left behind

- **A**: `holdout.prepare_holdout_v13`, `scorecard_v13.py` (collect, summary, targets, expectations,
  release run), the two new fixtures, the frozen baseline, the archive of release 1.2 with source.
- **B**: nothing in the data. The code for the pooled long-tail limit (`model.LONG_TAIL_TABLES`,
  `load_long_tail`, `guarded_thresholds`) and for the table of the limit
  (`scorecard_v13.limit_options`, `choose_limit`, `write_limit_options`; `phishguard evaluate --what
  limit`). The two pool files in `bundled/` are the record of the negative result.
- **C**: `platforms.py`, `scripts/find_platforms.py`, `config.USER_CONTENT_TENANT_DOMAINS` (186),
  `config.PLATFORM_REVIEWED` (4), `hosting.tenant_labels`, `features.TENANT_MASK` and
  `read_address`, `features.host_spelling` (the fact behind `brand_typo`),
  `PopularDomains.imitable_names`, `idn.is_lookalike_label`; in `explain.py` the sentences for a
  look-alike spelling, for a quote with the mark and for a domain that hands out subdomains. 50
  features as before.
- **D**: model 1.3, `config.LONG_TAIL_FPR = 0.015`, `scorecard_v13.paired_intervals`,
  `scripts/holdout_intervals_v13.py`, `tests/test_regression_v13.py` (the limits a later release
  must keep; `test_regression_v12.py` now holds the archived scorecard of 1.2).
- **E**: `scripts\reasons_examples.py` covers 89 URLs and has a third automatic check (no quote
  shows the name of a tenant). `docs/EVALUATION.md` section 18.7 has the pasted reasons and what
  reading them found.
- **F**: package 1.3.0; `scripts\run_all.ps1` rebuilds 1.3 (15.7 minutes on a fresh copy, model file and scorecard identical by SHA-256; the copy was deleted). `scripts\rollback_check.py`.
  README, MODEL_CARD, CHANGELOG, DATA_CARD (section 13) and EVALUATION (17 and 18) describe 1.3.
- **Tests**: 1,548 pass (`.venv\Scripts\python.exe -I -m pytest -q`), none skipped here. v1.3 files:
  `test_holdout_v13`, `test_data_v13`, `test_targeted_sets_v13`, `test_scorecard_v13`,
  `test_baseline_scores_v13`, `test_cli_v13`, `test_model_v13`, `test_release_code_v13`,
  `test_platforms`, `test_features_v13`, `test_explain_v13`, `test_reporting_v13`,
  `test_release_v13`, `test_regression_v13`, `test_rollback_v12`. Changed expectations of earlier
  releases are listed in the reviews of phases B to E and in the final audit.
- **Speed** with model 1.3: 7.2 ms per URL on a performance core and 11.7 to 13.0 ms on an
  efficiency core; 3,030 to 3,118 and 1,490 to 1,745 URLs per second in batch (four runs, each
  pinned to one core; `reports/performance.md` is the last of them, an efficiency core).

### Not verified in v1.3

Whether readers understand the reasons, the new ones included ("reads as ..." next to "resembles
legitimate addresses"); whether the presumed legitimate labels of crawled pages are right (the one
new false alarm on the hold-out is a site whose name is written with digits for letters); the model
on phishing that is newer than the lists used here; a platform that phishing has not used yet; the
web page in other browsers, on a real phone and with screen readers; a laptop; a rebuild on another
machine; `run_all.ps1 -Full` (its six side scripts belong to 1.0 and 1.1 and were not rerun);
Python 3.11; the dependency audit (run for 1.0 on the same pinned packages). After the hold-out the web page was
looked at with model 1.3 in one browser (the built-in one of the development app, dark theme,
desktop width, on port 8797), with two addresses: a look-alike at High and a bare blog address at
Medium, each with its new reason.

To look at the page in this shared folder: start it by hand on a port of your own
(`.venv\Scripts\python.exe -I -m phishguard.cli web --port 8793`), open it by URL, check that the
title says PhishGuard, and stop only the process whose command line is yours. Never start a preview
server by name here.

### For a v1.4 (the list as 1.3 left it; what became of it: "For a v1.5" at the top)

1. **The choice of the calibration method is a near tie** and decides more than it should (see
   above). Fix the method, or ask for a clear margin before leaving sigmoid, and check what the
   choice does to PR-AUC, not only to log-loss.
2. **The false-alarm rate on a new crawl month is about 1.4 to 1.5 times the limit** (1.5% set,
   2.15% found; 1.2: 2% set, 3.07% found). Either set the limit on more months, or say the promise
   as a range. A target of "limit plus half a point" will fail again.
3. **Typing errors of names that are on no brand list** (9 of 40 caught). A rule that uses only the
   list of widely used names is as often wrong as right; it needs something the list does not have
   (a dictionary of ordinary words, or a much longer brand list with a stop list).
4. **Bare look-alikes of names that are never phished** stay at Medium because the n-grams read the
   resemblance as legitimate. Hiding the look-alike label from the n-grams fixes it and costs 0.8
   points of recall at equal false alarms (D-092); a better way is open.
5. **Platforms without training pages** (`graph.org`): the flag alone is not enough when the ending
   and the path look harmless. At most three rows per site reach the training data.
6. **Names with a digit that reads as a letter** (`shape5`, `i7media`) are called look-alikes. A
   trailing digit is usually a number; a rule for that would also lose real tricks (`onlin3`).
7. **Small sites under distrusted endings and on hosts with a subdomain** are still most of the
   false alarms (103 of 289 and 46 of 322 on the hold-out). Data of the same kind does not help
   (D-085, D-091); the model would need to know something about such a site that its address does
   not say.
8. **The limit itself** (`config.LONG_TAIL_FPR`, now 0.015): the table shows the options; real use
   would say how many false alarms a missed phishing URL is worth.
9. **Other builders that read live code**: the sign-in additions of v1.1 compare with the
   normalised text of the training split, which carries the tenant mark since v1.3. They came out
   identical and are pinned now; a builder should read only what it froze.
10. Wording: a reader test of the new sentences; quotes of three characters (`*.a`).

## v1.2 (complete, 2026-12-03)

v1.0, v1.1 and v1.2 are complete (final audits in `docs/PROGRESS.md`; the log ends with "v1.2
final audit" and one entry after it: the handoff brought in line and the web page looked at with
model 1.2). v1.2 followed `docs/BRIEF_V1_2.md`, which the agent wrote after the user's
instruction "continue phishguard" (decisions D-066 to D-077, all PROPOSED: the user has approved
none of them, the scope of v1.2 included). Phases A to F are logged under the heading `# v1.2` in
`docs/PROGRESS.md`, each with a PLAN and a REVIEW.

**The result in three lines.** Model 1.2 raises about half as many false alarms on ordinary small
sites as 1.1 (2.30% against 4.32% on a fresh hold-out) and no longer calls a site phishing for the
alphabet of its name (31 of 437 against 432). Seven of its twelve targets are met and five are
recorded as FAIL, three of them narrowly; nothing was changed after the hold-out had been scored.
At its own threshold it catches slightly fewer phishing URLs than 1.1; at an equal number of false
alarms 2.5 to 5 points more.

| v1.2 phase | State |
|---|---|
| A - freeze the v1.1 baseline, build the new evaluation sets | reviewed; all exit criteria PASS |
| B - long-tail training data | reviewed; exit criteria PASS, one of them only by a limit that was changed after the result (D-074) |
| C - threshold guard, internationalised names, Blogspot country domains | reviewed; exit criteria PASS. The Blogspot set stays at 75% (limit 95%) |
| D - retrain, score the new hold-out once | reviewed; exit criteria PASS. Target table: 7 PASS, 5 FAIL (below) |
| E - explanations and corrections | reviewed; exit criteria PASS, reader's understanding NOT VERIFIED |
| F - regression tests, docs, fresh copy, audit | reviewed; exit criteria PASS. Fresh copy identical by SHA-256; 1,244 tests pass |

### Decisions the user may want to look at first

All twelve are PROPOSED. The ones that shaped the release:

- **D-066 / D-067**: "continue phishguard" was read as "start v1.2", with this scope.
- **D-069**: the High threshold also has to keep small crawled sites at 2% false alarms, and that
  limit wins over the standing limit on validation recall. This is why target 6 fails and why 1.2
  catches a little less at its own threshold. `config.LONG_TAIL_FPR` is the one number; with 0.03 or
  without the limit the trade goes the other way (retrain, and build a new hold-out to judge it).
- **D-073 / D-074**: what was added to training, and a data check whose limit was changed after
  its result.
- **D-075 / D-076**: how Blogspot country blogs and names in other alphabets are read. These change
  feature values that model 1.1 also read.
- **D-077**: the release ships with five failed targets, and nothing was tuned after the hold-out.

### v1.2: what a new session must know first

- **The fresh hold-out of v1.2 (`data/processed/holdout_v12.csv`, SHA-256 `add55e9c...`) is spent.**
  Model 1.1 was scored on it for the baseline and model 1.2 once, as the final model
  (`reports/v12_holdout_uses.json`: one recipe). Its errors have been read. **Nothing that feeds
  model 1.2 may change any more** (data, feature values, the list, thresholds, limits): a test
  recomputes the recipe and fails if it does. A later release needs a new hold-out before it
  changes anything, and uses this one as validation data.
- **The v1.1 hold-out (`data/processed/holdout.csv`) is validation data now** ("long-tail validation
  set"). It was scored and analysed in v1.1 and is never again reported as a first look.
- The frozen baseline is `tests/fixtures/v11_baseline.json` (model 1.1 on every v1.2 set, with its
  trade-off curve on the new hold-out). The target table is code: `scorecard_v12.targets`.
- Model 1.2 is the model in `models/` (SHA-256 `7a395650...`). Model 1.1 is kept in
  `models/archive/phishguard_model_1.1.joblib`, its reports in `reports/archive/v1.1/`. It is a
  record, not a clean way back: with today's feature code it reads Blogspot country hosts and hosts
  with a punycode label differently from the day it was released (Phase C below). Going back to
  1.1 exactly would need the 1.1 code as well, and the project is not under version control.
- One-time network work (index blocks of two Common Crawl crawls, three small files) is cached
  under `data/raw/` and bundled in `bundled/`; a normal build never repeats it. The November part
  (`..._random_pages_v12.csv.gz`, `..._idn_pages.csv.gz`) is the training pool of Phase B; all four
  bundle hashes are pinned in `config.BUNDLED_FILES_V12`.
- The scripts behind the numbers of the v1.2 reviews are in `scratch\tools\v12_*.py` (36), their
  logs and outputs in `scratch\tmp\v12_*` (40), and eight small API listings that show when the
  phishing files last changed in `scratch\research\`. All were made in the v1.2 session and are
  kept as the record; they are not part of the build and may be deleted. The trial models of Phase
  C and the fresh copy are gone. `scratch\pytest-verify\` belongs to someone else: leave it.
- Outside the project, the v1.2 session left helper scripts and text extracts of the earlier chats
  in its own scratch folder under the user's temp directory. They were not deleted (the rule is
  never to delete from the temp folder).

### What Phase A of v1.2 left behind

- Baseline of model 1.1 on the new sets: new hold-out PR-AUC 0.9462, recall 83.21%, FPR 4.32% (home
  pages 4.63%); 432 of 437 legitimate internationalised names at High; 21 of 40 Blogspot
  country-domain URLs caught. With at most 151 false alarms (2%) model 1.1 catches 76.65% of the
  new hold-out's phishing.
- What v1.2 therefore needs on the new hold-out: FPR and home pages at most 2.5%; PR-AUC at least
  0.9612 and no more than 0.02 below validation; recall at least 5 points above v1.1 at the same
  number of false alarms.
- Evidence that training data is the lever: `docs/PROGRESS.md`, v1.2, "Before the plan".
- Code written here: `idn.py` (alphabets of a name; the features use it since Phase C, the reasons
  since Phase E) and `scorecard_v12.py` (collect, summary, targets; `run_release` and the report
  were added in Phase D).

### What Phase B of v1.2 left behind

- `data/processed/train_additions_v12.csv`: 34,980 training rows on 33,166 new registered domains
  (17,051 home pages and 4,067 other pages of small crawled sites, 1,370 home pages on other hosts
  of those sites, 125 home pages of sites with internationalised names, 12,367 phishing links of
  the older Phishing.Database file). Built by `phishguard data` as its last step
  (`longtail.prepare_additions_v12`); `data.load_training_frame` now returns 227,659 rows.
- Between Phase B and Phase D the command `phishguard evaluate` still ran the v1.1 scorecard and
  model 1.1 was still the model in `models/`. Neither holds any more: Phase D gave the command the
  v1.2 scorecard and moved model 1.1 to `models/archive/`. `tests/test_release_v11.py` checks the
  archived model and the v1.1 hold-out record as it was written.
- What the data alone buys (trial fits, validation data only): at an equal false-alarm rate on
  small sites (2% of the long-tail validation set), recall on the validation split goes from 71.31%
  to 73.48%. The long-tail limit binds, so target 6 (validation recall at least 74.35%) was expected
  to fail by about a point, and it did (73.71% in Phase D); D-069 decided in advance that the limit
  wins. Do not tune around it.
- The gain is far smaller than the trial before the plan suggested (that trial's pages were index
  neighbours of the pages it was judged on). Targets 3 and 4 on the fresh hold-out were at risk from
  here on; both failed narrowly in Phase D.
- Remaining false alarms on small sites sit on hosts with a subdomain (17% of such home pages at
  the rule point, against 1.6% on main hosts).

### What Phase C of v1.2 left behind

- **The feature code changed.** Model 1.1 (in `models/archive/` since Phase D) no longer gets the
  features it was trained with on Blogspot country hosts and on hosts with a punycode label, so
  loading it today does not reproduce v1.1 on such hosts. Its verdicts on the new hold-out were
  frozen before the change: `tests/fixtures/v11_baseline_scores.csv` (no URL in it).
- The operating threshold of v1.2 is in the code: `model.fit_final(long_tail=...)`, limits
  `config.LONG_TAIL_FPR = 0.02` and `LONG_TAIL_MEDIUM_FPR = 0.10`. In every trial the long-tail limit
  decides both thresholds.
- One site, one name (`features._reading`): a host typed in its own alphabet is read in its wire
  spelling; a Blogspot country blog is read as the same blog on `blogspot.com`. Counts, lengths and
  randomness of an internationalised host are read from the name as written (`idn.to_shown`); the
  n-grams read the wire spelling (the other way was tried and taken out). `reputation.vouch` looks
  such hosts up by wire spelling. No new feature: 50 as in v1.1.
- Trial model with all of it (C = 3; not a release; its folder `scratch\models\` was deleted in
  Phase F): validation PR-AUC 0.9448, recall 73.71%, FPR 0.72%; long-tail set PR-AUC 0.9471, recall
  77.73%, FPR 2.00%; legitimate internationalised names 31 of 437 at High; look-alikes 118 of 118;
  hosted phishing 78 of 78; sign-in set 10 High and 13 Medium of 440; Blogspot set 30 of 40;
  challenge 70 of 76.
- Expected to FAIL in Phase D, and both did: **target 6** (validation recall at least 74.35%; D-069
  lets the guard win) **and target 10** (Blogspot set at least 95%; bare blog addresses with
  harmless-looking names are read by their name, D-075). Nothing was tuned for either.
- Never edit `features.py`, `config.py`, `hosting.py`, `reputation.py`, `crawlindex.py` or `idn.py`
  while a process that loads feature tables is running: the cache of a table is named after the
  bytes of those files, and a table computed by old code would be saved under the new name.

### Where v1.2 stands after Phase D (model 1.2; numbers from `reports/v12_scorecard.md`)

| # | Target | v1.1 | v1.2 | Verdict |
|---|---|---|---|---|
| 1 | New hold-out: legitimate URLs at High, at most 2.5% | 4.32% | 2.30% | PASS |
| 2 | New hold-out: crawled home pages at High, at most 2.5% | 4.63% | 2.65% | FAIL |
| 3 | New hold-out PR-AUC: at most 0.02 below validation, at least 0.015 above v1.1 | 0.9462 | 0.9569 (+0.0107) | FAIL |
| 4 | New hold-out recall at equal false alarms: at least 5 points above v1.1 | 78.27% | 81.84% (+3.56) | FAIL |
| 5 | Validation FPR at most 1% | 1.00% | 0.72% | PASS |
| 6 | Validation recall at least 74.35% | 75.70% | 73.71% | FAIL |
| 7 | Legitimate internationalised names at High, at most 10% | 432 of 437 | 31 of 437 | PASS |
| 8 | Look-alikes caught, at least 117 | 118 | 118 | PASS |
| 9 | Hosted phishing caught, no drop | 78 | 78 | PASS |
| 10 | Blogspot country set caught, at least 95% | 21 of 40 | 30 of 40 | FAIL |
| 11 | Sign-in set: at most 5% High, 10% Medium or High | 3.41% / 6.14% | 2.27% / 5.23% | PASS |
| 12 | All tests pass | 918 | 1,200 at the end of Phase D; 1,244 at the end of v1.2 | PASS |

- Trained by `phishguard train` in 257 s. High from 0.7637, Medium from 0.4543; the long-tail limit
  decides both. No loop-back was used, and that was written down before the hold-out was scored.
- At its own threshold v1.2 catches fewer phishing URLs on the new hold-out than v1.1 (3,627
  against 3,688) with 153 fewer false alarms (174 against 327). At an equal number of false alarms
  it is ahead by 2.5 to 5.3 points of recall.
- The five FAILs are explained one by one in `docs/EVALUATION.md` 15.1 and in D-069, D-075, D-077.
  Do not "fix" them by moving a limit or a threshold.
- Found on the hold-out and deliberately not acted on: `graph.org` and `framer.ai` are platforms
  the hosting list does not know.
- `phishguard evaluate` runs the v1.2 scorecard now. Running it again with the same model only
  reproduces the numbers (same recipe on the record).

### What Phases E and F of v1.2 left behind

- **Explanations** (`explain.py`; the model is untouched): a name in another alphabet is stated as
  a fact with its written form (`name_sentence`); only a name that mixes alphabets or imitates Latin
  letters is called a look-alike and always listed; text quoted in its wire spelling comes with its
  written form (`quote_sentence`, `ending_sentence`); the hosting reason names the address that was
  typed and the one that was read; `predict` passes the typed URL to the reasons (`Contributions
  .typed`). `scripts\reasons_examples.py` covers 61 URLs. `docs/EVALUATION.md` section 16 has the
  pasted reasons and five remarks from reading them.
- **Release**: package 1.2.0; `scripts\run_all.ps1` rebuilds 1.2 (13.7 minutes on a fresh copy,
  model file and scorecard identical by SHA-256; the copy was deleted). README, MODEL_CARD,
  CHANGELOG, DATA_CARD (section 12) and EVALUATION (14 to 16) describe 1.2.
- **Tests**: 1,244 pass (`.venv\Scripts\python.exe -I -m pytest -q`), none skipped here; a copy
  without the archived models skips 6. v1.2 files: `test_data_v12`, `test_holdout_v12`,
  `test_targeted_sets_v12`, `test_scorecard_v12`, `test_idn`, `test_cli_v12`, `test_longtail`,
  `test_longtail_pipeline`, `test_additions_v12_real`, `test_baseline_scores_v12`, `test_model_v12`,
  `test_reporting_v12`, `test_hosting_v12`, `test_features_v12`, `test_reputation_v12`,
  `test_release_code_v12`, `test_release_v12`, `test_regression_v12`, `test_explain_v12`,
  `test_web_v12`. Changed expectations of earlier releases are listed in the reviews of phases B to
  E and in the final audit (target 12).
- **Speed** with model 1.2: 11.6 ms per URL, 1,834 to 1,917 URLs per second in batch (four runs,
  each pinned to one core; `reports/performance.md` is the last of them).

### Not verified in v1.2

Whether readers understand the reasons, the longer ones of v1.2 included; the web page in other
browsers, on a real phone and with screen readers (after the audit it was looked at with model 1.2
in one browser, the built-in one of the development app: dark and light theme, desktop width and
375 pixels, nine checks, an address in Cyrillic letters among them; `docs/PROGRESS.md`, "After the
v1.2 final audit"); a laptop; a rebuild on another machine; `run_all.ps1 -Full` (its six side
scripts belong to 1.0 and 1.1 and were not rerun); Python 3.11; the dependency audit (run for 1.0
on the same pinned packages).

To look at the page again in this shared folder: start it by hand on a port of your own
(`.venv\Scripts\python.exe -I -m phishguard.cli web --port 8793`), open it by URL, check that the
title says PhishGuard, and stop only the process whose command line is yours. Never start a preview
server by name here.

### For a v1.3 (each item needs a new hold-out first; use `holdout_v12.csv` as validation data then)

1. Hosting list: `graph.org` and `framer.ai` showed up on the hold-out as platforms the list does
   not know. Adding them is a model change.
2. Tenant names on platforms: a bare blog address with a harmless name is read by its name (10 of
   20 in the Blogspot set, 7 of 18 real ones in the validation data). The model would have to stop
   reading the tenant's chosen name as a site name.
3. Small sites under distrusted endings and hosts with a subdomain are what is left of the false
   alarms (2.65% of home pages, 15.7% with a subdomain). More crawled pages of exactly those kinds,
   or a model that can combine "ending" and "kind of site".
4. Look-alikes of names that are not on the brand list, mixed alphabets included: no training row
   is of that kind, so the model has no weight for it.
5. The trade of D-069 can be revisited with real use: `config.LONG_TAIL_FPR` (0.02) decides how many
   false alarms on small sites are worth how much detection.
6. Wording: "one typing error away" for a brand written with a foreign letter; the word count of
   names with Thai or Indic vowel marks. Both need a feature value to change.

## v1.1 (complete, 2026-12-03)

v1.1 followed the brief "PhishGuard v1.1 (fix false alarms on real sign-in pages)": phases A to F,
logged under the heading `# v1.1` in `docs/PROGRESS.md`, which ends with the v1.1 final audit. Every
phase has a PLAN and a REVIEW. Seven of the eight targets are met; the eighth (hold-out PR-AUC within
0.02 of validation) is a recorded FAIL, and it is what v1.2 is about.

**Everything from here down to "How to run things" describes v1.1 as it was released.** Where v1.2
changed something, the v1.2 sections above are the current state: how a host in another alphabet is
vouched for (it is looked up in its wire spelling now, D-076), the limits behind the two thresholds
(D-069), which scorecard `phishguard evaluate` runs, what a punycode reason takes in, the number of
example URLs (61, not 38), the test counts and the contents of `scratch\`.

| Phase | State |
|---|---|
| A - freeze baseline, build evaluation sets | reviewed; all exit criteria PASS |
| B - legitimate sign-in training data | reviewed; all exit criteria PASS |
| C - reputation signal with hosting guard | reviewed; all exit criteria PASS (its subdomain credit was withdrawn in D) |
| D - retrain, evaluate | reviewed; exit criterion PASS. Target table: 7 PASS, 1 FAIL (hold-out gap, see below) |
| E - explanation clean-up | reviewed; exit criteria PASS, reader's understanding NOT VERIFIED |
| F - regression tests, docs, fresh copy, audit | reviewed; exit criteria PASS (two points NOT VERIFIED, named in the audit) |

## The rule that v1.1 left behind (and why v1.2 froze a new hold-out first)

**The hold-out of v1.1 has been scored. Under v1.1 nothing that feeds the model may change.** v1.2
changes what feeds the model, so it froze a new hold-out before doing so (Phase A above) and uses
the old one as validation data. The paragraph below describes the v1.1 release as it was shipped.
The released model 1.1 is now `models/archive/phishguard_model_1.1.joblib`, SHA-256
`ca4d954781b9a459bdd5f96264ad6fac00d3044712135ddea91e65916a6b8dcb`. `reports/v11_holdout_uses.json`
lists what has been scored on the hold-out of v1.1, by recipe (`scorecard.recipe_fingerprint`: the
training and validation tables as the model sees them, the list, the settings), and
`tests/test_release_v11.py` fails if it holds more than the released model's recipe (`e2a221fc...`).
That recipe can no longer be recomputed: v1.2 changed feature values that model 1.1 reads (D-075,
D-076), so the test holds the record as it was written. The same rule now protects model 1.2 with
its own record (`reports/v12_holdout_uses.json`, `tests/test_release_v12.py`). A rebuild of the same
recipe with other bytes (another CPU) is noted under `rebuilt_as` and is fine; a second recipe is
not. Phases E and F changed wording, tests and documents only. If you change a feature *value*,
the hosting list, the brand list, the word list, the training data, the reference list or the
training code, you are building a new release: freeze a new hold-out first. On the build machine a
rebuild (`scripts\run_all.ps1`) reproduces exactly that hash; a fresh copy did so twice.

## Hard rules since v1.1 (on top of the v1.0 rules; v1.2 kept them and they still hold)

- Touch nothing outside `D:\DOWNLOAD\New folder\phishguard`. The parent folder also holds
  `configsentry`, `netsentinel`, `recontrail` (other sessions). Leave the development app's `launch.json` in the parent folder alone.
- Never delete anything not created in this session without listing it first. `scratch\pytest-verify`
  is NOT mine (left by an independent re-check); do not delete it.
- Temp and caches inside the project: `scratch\tmp` (TEMP/TMP), `scratch\pytest-tmp`, `.cache\mpl`,
  `.cache\pip`. Throw-away scripts go to `scratch\tools`, downloads for research to `scratch\research`.
- No keys, accounts, LLMs; never visit, fetch or resolve a URL that is analysed; no network at
  prediction time. Network only for one-time downloads of public data files and the index reads.
- No blind allowlist: popularity never lowers the risk of a URL on a user-content hosting platform.
- Every check is PASS, FAIL or NOT VERIFIED. Decisions continue at D-078, all PROPOSED.
- Every phase review carries a "Side-effect check" line.

## Where v1.1 stands (model 1.1, numbers from `reports/v11_scorecard.md`)

| # | Target | v1.0 | v1.1 | Verdict |
|---|---|---|---|---|
| 1 | Legitimate sign-in set flagged High: at most 5% | 85.00% (374 of 440) | 3.41% (15 of 440) | PASS |
| 2 | ... flagged Medium or High: at most 10% | 91.36% (402) | 6.14% (27) | PASS |
| 3 | Look-alike set caught: at least 95%, no drop | 117 of 118 | 118 of 118 | PASS |
| 4 | Hosted-phishing set caught: no drop | 78 of 78 | 78 of 78 | PASS |
| 5 | Validation FPR: at most 1% | 1.00% | 1.00% | PASS |
| 6 | Validation recall: at most 2 points below v1.0 | 76.35% | 75.70% | PASS |
| 7 | Hold-out PR-AUC within 0.02 of validation | 0.9193 (0.0252 apart) | 0.9208 (0.0257 apart) | FAIL |
| 8 | All existing tests pass | 492 | 918, no v1.0 expectation changed | PASS |

- Test split (second use, slightly optimistic): PR-AUC 0.9512, recall 75.38%, FPR 0.90% (v1.0:
  0.9505, 77.09%, 1.10%). Hold-out: recall 75.25%, precision 91.34%, FPR 4.18% (v1.0: 76.26%, 90.40%,
  4.74%). Challenge set 70 of 76 (v1.0: 60).
- Target 7 is reported as FAIL and v1.1 ships as measured (decision D-061). v1.0 misses it by the
  same margin on the same set. The gap comes from long-tail legitimate home pages (4.35% flagged on
  the hold-out, 0.81% on validation).
- Definition-of-Done URLs: `github.com/login`, `accounts.google.com/signin`, `www.paypal.com/signin`
  are Low with a popularity reason; `paypal.com.secure-login.xyz/signin`, `paypa1.com/login`,
  `random-verify-acc.github.io/paypal/login`, `192.168.1.10/paypal/login.php` are High;
  `www.wikipedia.org/` is Low.

## How v1.1 works (what is new against v1.0)

- **Data**: `data/processed/train_additions.csv`, 1,970 legitimate sign-in-style URLs on 1,209
  domains of the Tranco top 100,000 (Common Crawl pages with HTTP 200 and Apple's change-password
  list). `data.load_training_frame()` = train + additions. Shortcut check in `additions.py`.
- **User-content hosting** (`hosting.py`, `config.USER_CONTENT_GROUPS`): 152 domains and 11 hosts
  where anyone can publish, plus the private section of the public suffix list, minus government
  services. Feeds the feature `is_hosting_platform` and the vouching rule.
- **Reputation** (`reputation.py`): `data/reference/popular_domains_tranco_JZYLY_top100000.txt`,
  hash-checked at load like the model, recorded in `models/metadata.json`. `vouch()` decides whether
  the popularity of the registered domain may count: not for an IP host, a user part before `@`,
  punycode or non-ASCII hosts, user-content platforms and shorteners, a brand impostor or typosquat
  in the host, or a URL that carries an address which itself would not qualify.
- **Who earns the credit (D-059)**: only the main host (`example.com`, `www.example.com`) and sign-in
  hosts (`login.`, `accounts.`, `sso.`, ... in `crawlindex.HOST_LABELS`). Any other subdomain earns no
  tier (`Vouch.credit` is None), but its sign-in words are not held against it. The first model 1.1
  credited every subdomain and lost 2.86 points of recall on the test split, because tenants of
  platforms nobody listed look exactly like that. Check: `scripts\compare_subdomain_credit.py`.
- **Features** (50): the 45 of v1.0, `brand_typo`, `popular_main_1k / 10k / 100k`,
  `sign_in_words_unvouched`. Four more sign-in words, 17 more brands.
- **Threshold**: lowest probability with validation FPR <= 1% at which legitimate URLs on domains
  outside the Tranco top 1M are flagged no more often than by v1.0 (`evaluate.threshold_with_guard`).
- **Evaluation**: `phishguard evaluate` = baselines + test split + release scorecard
  (`scorecard.run_release`). Frozen inputs, all pinned by SHA-256 in `config.py`: the three targeted
  sets, the hold-out, the v1.0 baseline (`tests/fixtures/v10_baseline.json`, `..._slices.json`).

## What Phase E of v1.1 left behind (explanations; the model is untouched)

- One fact, one reason. Sign-in and account words are one reason with the net effect of their three
  inputs, and the words are named. A fact that makes other features fire takes them in
  (`explain._RESTATED`): an IP host its digits, dots and letters share; a punycode label its hyphens;
  an e-mail address its `@`; a platform or shortener the popularity remark.
- No sentence against its arrow. `FeatureSpec.leans` says how a reader takes a sentence, `note` holds
  a judgement that is only added when the arrow agrees; when the model reads a fact the other way the
  sentence ends in "which counts in its favour here" or "which counts as a sign of phishing here".
  13 of the 50 features are read that way by model 1.1.
- `explain.all_reasons` lists every candidate reason with its fact; `scripts\reasons_examples.py`
  writes `reports/reasons_examples.md` (38 fixed URLs, two automatic checks, the table of all
  features); `docs/EVALUATION.md` section 12 has the pasted reasons and what was checked by reading.
- `tests/test_explain_reasons.py` (64 tests). Whole suite at the end of Phase E: 898 pass.
- `scratch\` holds only `tmp\`, `pytest-tmp\` and `pytest-verify\` (not mine). The Phase C report of
  the first build and the first model's training log are in `reports/archive/v1.1-first-build/`.

## What Phase F of v1.1 left behind (the release)

- `tests/test_regression_v11.py` (15 tests): the three targeted sets against the limits of the brief
  and the v1.0 baseline, the Definition-of-Done URLs, the saved scorecard with its six PASS and the
  recorded FAIL. They need the real model and are skipped without one.
- Package version 1.1.0; `CHANGELOG.md`; README, MODEL_CARD, DATA_CARD (11.4 to 11.7) and
  EVALUATION (10 to 13) describe 1.1; decisions up to D-065.
- Fresh-copy test, twice (the second time with the final code): a copy without `.venv`, `data\`,
  `models\`, `scratch\` and caches ran `scripts\run_all.ps1` in 13.3 minutes, 916 tests passed and 2
  were skipped (no crawl block table, no archived v1.0 model in a copy), and the model file, the
  splits, the hold-out, the additions, the reference list and both scorecard files came out
  identical by SHA-256. The copies were deleted.
- Whole suite at the end: 918 pass (`.venv\Scripts\python.exe -I -m pytest -q`).
- `scripts\run_all.ps1` also writes the example reasons; `-Full` adds six side scripts (about 25
  minutes). The reports of the two v1.0 side scripts were rerun with the v1.1 code; their v1.0
  versions are in `reports/archive/v1.0/`.
- Speed on this machine depends on what else is running: 6.6 to 13.9 ms per URL and 1,403 to 3,369
  URLs per second in seven runs. Do not compare two runs taken at different times.

## Not verified in v1.1

Whether readers understand the reasons; other browsers, the light theme, a real phone and screen
readers for the web page (1.1 was looked at in one browser, dark theme, desktop and phone width); a
laptop; a rebuild on another machine; `run_all.ps1 -Full` in one go; Python 3.11; the dependency
audit (run for 1.0 on the same pinned packages). An independent check that nothing outside the
project folder was touched: a listing of the parent folder was refused, so that rests on the record
of the commands.

## What v1.1 listed for a v1.2 (items 1 to 3 became the scope of v1.2; see "For a v1.3" above)

1. Long-tail legitimate home pages in training. The bundled crawl snapshot has 64,856 pages; the
   hold-out used a part. This is what target 7 needs.
2. Internationalised domain names: all nine legitimate `.xn--p1ai` home pages of the hold-out are
   flagged at 0.998 or more. Punycode should count as a look-alike only next to a brand.
3. Hosting list: country domains of Blogspot (`.blogspot.cz`, `.ca`, `.ie`, ...) are missing; 14
   hold-out misses sit there. Legitimate blogs on listed platforms are mostly flagged (50 of 77 on
   validation); a neutral treatment of platform home pages would help.
4. A tighter optimiser tolerance (D-060) if comparisons at the fourth decimal ever matter.

## How to run things

Run every command from the project folder.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1   # rebuild everything
.venv\Scripts\python.exe -I -m pytest -q                       # whole test suite
.venv\Scripts\phishguard.exe check "<url>" [--json]            # one URL
.venv\Scripts\phishguard.exe batch in.csv out.csv              # a CSV with a `url` column
.venv\Scripts\phishguard.exe web                               # local page on http://127.0.0.1:5000
.venv\Scripts\python.exe -I -m phishguard.cli data             # download/verify, clean, split, features, every hold-out, both sets of additions, the August table
.venv\Scripts\python.exe -I -m phishguard.cli train            # tune, fit, calibrate, thresholds with their three limits, save
.venv\Scripts\python.exe -I -m phishguard.cli evaluate         # baselines, test split, table of the limit, v1.6 scorecard (scores F, N and L)
.venv\Scripts\python.exe -I -m phishguard.cli evaluate --what limit   # only the table behind LONG_TAIL_FPR (validation data; safe at any time)
.venv\Scripts\python.exe -I scripts\compare_additions_v16.py    # why the training additions of 1.6 were dropped (about 10 minutes)
.venv\Scripts\python.exe -I scripts\analyze_endings_v16.py     # what the ending alone does to the verdict of 1.5 and 1.6
.venv\Scripts\python.exe -I scripts\analyze_gain_v15.py        # where the gain of 1.5 comes from, by ending
.venv\Scripts\python.exe -I scripts\analyze_lookalike_paths_v15.py   # look-alikes with real paths behind the name, models 1.3 to 1.5
.venv\Scripts\python.exe -I scripts\analyze_months_v14.py      # false alarms of 1.3 by crawl month (record of v1.4)
.venv\Scripts\python.exe -I scripts\reasons_examples.py        # the reasons of 89 fixed URLs, with three automatic checks
.venv\Scripts\python.exe -I scripts\rollback_check.py          # run releases 1.2 to 1.5 from the archive and compare with their frozen verdicts
.venv\Scripts\python.exe -I scripts\archive_release.py         # put the live release into the archive (refuses to overwrite one)
.venv\Scripts\python.exe -I scripts\find_platforms.py          # platform candidates of the older phishing file that nobody has decided (none)
```

Before running Python by hand in PowerShell, keep temp files inside the project:
`$env:TEMP = (Resolve-Path scratch\tmp).Path; $env:TMP = $env:TEMP; $env:MPLCONFIGDIR = (Resolve-Path .cache\mpl).Path`

For the Linux environment used for the v1.4 checks, use `scratch/venv-linux/bin/python -I` and leave
`TMP` and `TEMP` unset for pytest. Pass an absolute project-local `--basetemp` path instead. The
v1.4 hold-out and baseline can be re-verified with `scripts/build_holdout_v14.py` and
`scripts/score_baseline_v14.py`.

- Python 3.12.10 is installed per-user at `%LOCALAPPDATA%\Programs\Python\Python312\python.exe`.
- `-I` (isolated mode) is used for anything that reads downloaded files.
- Packages are pinned in `requirements.txt`; the project itself is installed with `pip install -e .`.
- Analysis scripts, validation only: `scripts\compare_reputation.py`, `scripts\compare_subdomain_credit.py`,
  `scripts\fit_noise.py` (add `-W ignore` to silence library warnings). One-time builders that need
  the network or the block cache in `data\raw\commoncrawl\`: `scripts\build_crawl_snapshot.py`,
  `scripts\build_crawl_snapshot_v12.py`, `scripts\build_crawl_snapshot_v13.py`,
  `scripts\build_signin_fixture.py`, `scripts\build_idn_fixture.py`,
  `scripts\build_targeted_fixtures_v13.py`. Freezers that refuse to overwrite what they froze:
  `scripts\freeze_baseline.py`, `scripts\freeze_baseline_v12.py`, `scripts\freeze_baseline_scores_v12.py`,
  `scripts\freeze_baseline_v13.py`, `scripts\freeze_baseline_scores_v13.py` (the last two need model
  1.2 as the live model and its code; they cannot be run again in this tree).
- While a process that loads feature tables is running, do not edit `features.py`, `config.py`,
  `hosting.py`, `reputation.py`, `crawlindex.py` or `idn.py` (the cache of a table is named after
  the bytes of those files).

## Key facts of v1.0 (the baseline, kept in `models/archive/` and `reports/archive/v1.0/`)

- Data: 271,930 URLs, 37.84% phishing (PhiUSIIL, Mendeley, GDELT news sample of 2023).
- Model: logistic regression on 45 features + top-level domain + character 3-5-grams, C = 3, sigmoid
  calibration. Thresholds: High / `phishing` from 0.6899, Medium from 0.3994. Model file SHA-256
  `57891bcf2eef2a02482cdc8539dc53b013bbccf91e0287f4786b4f32b16abef8`.
- Validation: PR-AUC 0.9445, recall 76.35%, FPR 1.00%. Test (once): PR-AUC 0.9505, recall 77.09%,
  FPR 1.10%. Challenge set 60 of 76. Hold-out: PR-AUC 0.9193, recall 76.26%, FPR 4.74%.
- The failure v1.1 addresses: real sign-in pages were flagged (`github.com/login` 0.851,
  `accounts.google.com/signin` 0.996, `paypal.com/signin` 0.890).

## Known issues and limits

- The limits of the current model are in `docs/MODEL_CARD.md`. As of v1.2: five targets fail (table above; `docs/EVALUATION.md` 15.1). Legitimate pages on "other
  subdomains" of popular domains get no credit: 10 of 230 such sign-in pages are still High.
  Legitimate pages on user-content platforms are mostly flagged (49 of 87 on validation). Phishing on
  the main host of a popular domain is mostly missed (36 of 38 on validation): the price of the
  credit. Full list: `docs/MODEL_CARD.md`, "Known failure modes".
- The optimiser stops near the optimum (D-060), and since v1.2 the threshold is set by about 150
  URLs of the long-tail validation set: between two fits, validation recall at the operating point
  moves by up to half a point and the count of flagged internationalised names by about 20. Do not
  read smaller differences.
- NOT VERIFIED from v1.0: other browsers, phone width and screen readers for the web page; speed and
  training time on a laptop; `run_all.ps1 -Full`; Python 3.11; whether readers find the reasons clear.
- The hash check on the model and on the reference list protects against corruption and swapped
  files, not against someone who can rewrite `metadata.json` as well.
- During the v1.0 build two folders outside the project were deleted by mistake (`docs/PROGRESS.md`,
  Phase 3 review). Never delete or tidy anything outside this folder, whatever its date.
