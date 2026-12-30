# v1.4 Phase B analysis

This report measures calibration and threshold drift without changing the frozen v1.3 model.
The v1.4 hold-out was not rescored. Its counts come from `reports/v14_baseline.json`.

## Calibration

| Method | Grouped-CV log-loss | Grouped-CV PR-AUC |
|---|---:|---:|
| sigmoid | 0.234693 | 0.944600 |
| isotonic | 0.234845 | 0.943185 |

Precommitted margin: `0.0010` log-loss improvement, with no PR-AUC decline.
Decision: keep **sigmoid**. Isotonic log-loss improvement is `-0.000152` and its PR-AUC change is `-0.001415`.

## High-risk false-positive rates

| Slice | Rate | Wilson 95% interval |
|---|---:|---:|
| validation | 0.55% | 0.47% to 0.65% |
| v1.4 holdout | 1.36% | 1.12% to 1.65% |
| source:commoncrawl | 1.59% | 1.31% to 1.93% |
| source:gdelt_2026 | 0.23% | 0.08% to 0.69% |

Month-to-month drift is **NOT VERIFIED** because the project has no later pinned crawl
month. The Common Crawl slice is November 2026, the same month used by the v1.3 pools.
Source slices are descriptive and must not be read as a later-month comparison.
