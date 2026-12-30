# The model that was trained as 1.6 and not released

These are the reports of the first model of 1.6, SHA-256 `ea6935959d0d15a295ebc9f3d32078b9dd2436b8e4464b391841ca9682cb44c7`, scored once on the evaluation sets F, N and L on 2026-12-22. It passed twelve of the thirteen targets that a scorecard can answer, and it was rejected on the same day (decision D-139 in `DECISIONS.md`).

**Do not quote `v16_scorecard.md` as a result.** The model had learned from its additions that under the 143 distrusted endings a path means a harmless page. Set N came from the same builder with the same habit, so targets 3, 4, 5 and 9 were passed by the shortcut:

* a phishing name under these endings with the path of an ordinary page: Low in 62% of cases (1.5: 25%);
* ordinary home pages of N at High, endings weighted by how common they are: 27.7% (1.5: 31.6%), not the 16.1% against 29.1% of the scorecard;
* real phishing pages with a path under these endings at High: 95.9% (1.5: 99.0%).

What was tried instead: `reports/v16_additions.md`. What was released: `reports/v16_scorecard.md`.

| File | What it is |
|---|---|
| `metadata.json`, `training.*` | how the model was trained, with the hashes of its tables |
| `v16_scorecard.*`, `v16_holdout_uses.json`, `v16_long_tail_options.md`, `final_evaluation.*` | its evaluation |
| `v16_change.*`, `analyze_change_v16.py` | the change against 1.5 by ending, and the script that wrote it |
| `train_additions_v16.json` | what its additions held, by ending |
