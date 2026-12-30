# PhishGuard v1.8 brief

Written on 2026-12-22, after the user's "Start now", the day release 1.7.0 was finished. Phase A (spent data only, no
verdict changed) came first and is done; phase C followed the same evening, before B (D-153): candidate 1 is taken, candidate 2 is
dropped (D-152, section 7). The conditions in section 4 and the targets in section 5 were fixed before the
judge of 1.8 existed: its phishing has not been listed yet. Every decision is PROPOSED except D-144, which the user made.

## 1. Mission

1. **Widen the gain of 1.7 under the 143 endings**: more of the ordinary sites that a crawler fetched before should not
   be judged by their ending, without losing new phishing.
2. **Give back what the rule costs on old phishing**: a name that a phishing list of the build names is never spared.
3. **Judge on data that no version has scored**: set H, built in January.

Done in phase A: 1.7 can be put back from its archive (D-149); the lookup is asked only about rows under the 143
endings, with no verdict changed (D-150).

## 2. What was measured first (spent data only)

`docs/PROGRESS.md`, `# v1.8`, phase A.

**The age of the list.** A sample of 1,500 phishing domains under the endings that CERT Polska first listed in December,
and the 1,993 ordinary sites under the endings that the December crawl showed:

| Crawl | Before the December listings | Phishing fetched | Ordinary fetched | Ordinary, this crawl or an earlier one |
|---|---:|---:|---:|---:|
| July | about 5 months | 0.07% | 54.64% | 54.64% |
| August | about 4 months | 0.00% | 55.24% | 59.66% |
| September | about 3 months | 0.07% | 59.86% | 65.78% |
| October | about 2 months | 0.07% | 65.13% | 73.46% |
| November | about 1 month | 0.07% | 75.21% | 83.49% |

**Listed names.** 1,327 of the July names are on a phishing list that the project reads. On validation they account for 28
of the 55 phishing rows that the rule takes below High; not sparing them gives 69.66% recall instead of 69.48% (no rule:
69.85%). On the test split 8 of 33, 70.65% instead of 70.60%. 1 of the 277 ordinary rows that the rule spares there is listed.

**Speed.** With the shortcut 7.42 ms and 2,522 per second on a performance core, 14.13 ms and 1,263 on an efficiency core.
The garbage collector takes about a third of the batch time; freezing the model's objects after loading gave about 40% more
in a probe, and would freeze the objects of a calling program too, so it is a candidate for the web server only.

## 3. Sources and roles

- **Set H**, built in January and frozen before any score: hosts of every registered domain that CERT Polska first lists
  from 23 December 2026 on (read with `scripts/build_certpl_snapshot.py`) and that no table, set or other list has;
  ordinary root pages of random blocks of the newest crawl that no set has read (a crawl after December if one has been
  published, else unread December blocks; domains of any table or list left out, never whole blocks); ordinary home pages
  of sites under the 143 endings from the same crawl. Release 1.7 scores H once from its archive before any 1.8 model exists.
- **Lists of fetched names**: July's, bundled; for the second candidate also the names that the crawls of August,
  September, October and November 2026 fetched under the 143 endings, read in full (about 34 GB of index lines), bundled
  and pinned.
- CERT Polska's list stays out of every training table and out of every rule.

## 4. Changes that may be made

- **Candidate 1**: a name that a phishing list of the build names (Phishing.Database, MetaMask, the link lists) is never spared.
- **Candidate 2**: "known" means fetched with an answer 200 by any crawl from July 2026 up to the last crawl that ended at
  least a month before the first day of H's listings (for H: July to November 2026).
- Each candidate must meet all of these on spent data, counted before 1.8 scores H: (a) validation recall at least 69.48%
  (1.7); (b) test split recall at least 70.60% (1.7); (c) December phishing of E, F and G: at most 0.3 points fewer at High
  than 1.7; (d) G's ordinary sites under the endings at High not above 21.21% (1.7); (e) the 23,186 older phishing rows at
  High at most 0.2 points below 1.7. A candidate that fails is dropped, and no variant is tried on the same data to rescue it.
- Nothing that feeds the fit changes; the weights and both thresholds stay (D-144).

## 5. Targets on H (compared with 1.7's score of H)

1. Ordinary sites under the 143 endings: at High at least 5 points below 1.7.
2. Ordinary root pages: at High not above 1.7.
3. Phishing: at High and at Medium or High at most 0.5 points below 1.7.
4. Phishing under the 143 endings: at High at most 0.5 points below 1.7.
5. Validation recall and test split recall at least those of 1.7.
6. Look-alikes, lure names and the fixed sets: no count worse than 1.7.
7. Speed: under 50 ms per address, over 1,000 per second in batch.
8. Everything pinned, the suite passes, a fresh copy gives the same model and scorecard, 1.2 to 1.7 can be put back.
9. The note and the reasons as in 1.7.

If neither candidate meets section 4, 1.8 ships without a change of the rule, and targets 1 to 5 are reported, not met.

## 6. Phases

- **A** (done on 2026-12-22): 1.7 restorable, the lookup shortcut, the two studies.
- **B** (January): H built and frozen; 1.7 scores it from its archive.
- **C** (done on 2026-12-22, before B, D-153): the four lists read; the candidates in code, tests first; their conditions counted on
  spent data. Candidate 1 taken, candidate 2 dropped (D-152, section 7).
- **D**: model 1.8 (the data of 1.7), evaluated once on H; nothing tuned afterwards.
- **E**: documents, a fresh copy, the final audit, the archive of 1.8.

## 7. Phase C, run on 2026-12-22 before B

The conditions of section 4 are counted on spent data only, so phase C did not need H and ran the same evening (D-153).
Nothing of H existed, so nothing could be chosen on it.

The four crawls were read in full under the 143 endings (8.15, 8.19, 8.39 and 8.64 GB of index lines): 1,474,967 names
(August), 1,437,759 (September), 1,740,344 (October) and 1,634,559 (November). With July's 1,520,371 they make 2,994,427
(`bundled/commoncrawl_2026-07-to-11_fetched_names_v18.txt.gz`). The phishing lists of the build name 151,686 names under
the endings (`data/processed/listed_names_v18.txt.gz`, written by `phishguard data`). Counted by
`scripts/count_candidates_v18.py` (`reports/v18_candidates.json`):

| | Validation recall | Test split recall | December phishing of E, F, G at High | G, ordinary sites under the endings at High | Older phishing at High | Section 4 |
|---|---:|---:|---:|---:|---:|---|
| 1.7 | 69.48% | 70.60% | 55.67% | 21.21% | 73.75% | |
| Candidate 1 | 69.66% | 70.65% | 55.67% | 21.21% | 73.81% | PASS |
| Candidate 2 | 69.40% | 70.49% | 55.55% | 9.62% | 73.67% | FAIL: (a), (b) |
| Both | 69.59% | 70.54% | 55.55% | 9.62% | 73.81% | FAIL: (b) |

**1.8 takes candidate 1 and drops candidate 2 (D-152).** What this means for H, written before H exists: candidate 1
never spares a name that 1.7 does not spare, so target 1 (ordinary sites under the endings at High at least 5 points
below 1.7) will almost certainly not be met; it is reported as it falls. Candidate 1 serves mission 2: on spent data the
older phishing at High is back at the 73.81% of 1.6, validation recall gets back 0.18 of the 0.37 points that the rule
cost, and test split recall 0.05 of 0.21. Its one cost there that no condition covers: false alarms on the test split
rise from 0.25% to 0.26%.

For phase D: `model.train_and_save` must attach the listed names (`known_names.load_listed()`) as it attaches July's list.
That line changes verdicts, so it comes with version 1.8, test first.

