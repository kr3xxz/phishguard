# Release scorecard, v1.7

Model 1.7 (`87d5d36228f5fbe0...`), High from 0.8486, Medium from 0.4597; names that the crawl of July 2026 fetched: 1,520,371 (`commoncrawl_CC-MAIN-2026-30_fetched_names_v17.txt.gz`).
Set G was scored by release 1.6 from its archive before any 1.7 model existed; this is use 1 of G by a model of 1.7.

## Targets

| # | Target | Measured | Verdict |
|---:|---|---|---|
| 1 | G, ordinary sites under the 143 endings: at High at least 10 points below 1.6 | 21.21% against 33.33% (-12.13 points) | PASS |
| 2 | G, ordinary sites under the 143 endings: at Medium or High not above 1.6 | 50.55% against 80.67% | PASS |
| 3 | G, ordinary root pages: at High not above 1.6 | 2.65% against 3.37% | PASS |
| 4 | G, phishing: at High at most 1.0 point below 1.6, at Medium or High at most 1.0 point below | High 53.59% against 53.63%; Medium or High 79.55% against 79.56% | PASS |
| 5 | G, phishing under the 143 endings: at High at most 1.0 point below 1.6 | 75.82% against 75.87% | PASS |
| 6 | Test split of 1.0 (eighth use): recall at most 0.5 points below 1.6 | 70.60% against 70.81% | PASS |
| 7 | Older phishing (hold-outs, MetaMask's December names, sold endings): at High at most 0.5 points below 1.6 | 73.75% against 73.81% of 23,186 | PASS |
| 8 | Validation recall at most 1.0 point below 1.6 | 69.48% against 69.85% | PASS |
| 9 | Look-alikes and lure names: L and the fixed sets of 1.5 and 1.6, no count worse than 1.6 | no count worse | PASS |
| 10 | Speed: under 50 ms per address, over 1,000 per second in batch | answered by the benchmark (`scripts/benchmark.py`) | NOT VERIFIED |
| 11 | Everything pinned, the suite passes, a fresh copy gives the same model and scorecard, 1.2 to 1.6 can be put back | answered by the build, the suite and the rollback check | NOT VERIFIED |
| 12 | The result says when the rule applied, and then no reason blames the ending | 796 of 796 addresses of G that the rule changed carry the note; 0 reasons blame the ending or quote text | PASS |

## Set G

| Part | Rows | 1.6 High | 1.7 High | 1.6 Medium or High | 1.7 Medium or High | Rule applied |
|---|---:|---:|---:|---:|---:|---:|
| endings | 1,278 | 33.33% | 21.21% | 80.67% | 50.55% | 668 |
| pages | 6,000 | 3.37% | 2.65% | 15.88% | 14.42% | 124 |
| phishing | 6,053 | 53.63% | 53.59% | 79.56% | 79.55% | 4 |
| phishing_under | 4,169 | 75.87% | 75.82% | 98.92% | 98.90% | 4 |

Test split of 1.0: recall 70.60% (1.6: 70.81%), false-positive rate 0.25% (1.6: 0.34%). Validation recall 69.48% (1.6: 69.85%).
