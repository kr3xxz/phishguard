# PhishGuard v1.7 brief

Written on 2026-12-22, after 1.6.0 was released and archived and after the user decided D-144 ("Keep it strict").
The study on spent data (section 2) came first. The targets in section 5 were fixed before set G was built, read
or scored, and before a 1.7 model existed. Every decision is PROPOSED except D-144, which the user made.

**Outcome, added on the same day after the release: aim 1 was reached and aim 2 kept** (section 7). Sections 1 to 6 are left as they were written.

## 1. Mission

1. **Fewer ordinary sites called phishing under the 143 distrusted endings, from evidence that the address does
   not carry**: whether the crawl of July 2026 fetched the name (D-146). Not from a softer limit: both thresholds
   stay as they are (D-144).
2. **Lose no new phishing.** A name that a crawler fetched five months before is rarely one that a phishing list
   names for the first time now.
3. **Judge on data that no version has scored** (set G).

**The price is known.** A phishing site on a name that already existed in July, one that lasts or one that was broken
into, is judged without its ending held against it. On spent data that cost 0.21 points of recall on the test split of
1.0 and 0.06 points on 23,186 older phishing rows.

## 2. What was measured first (spent data only)

`docs/PROGRESS.md`, phases A and A2. The rule: an address whose ending is one of the 143, whose host is the registered
domain or that domain with `www.`, that is no lure name, holds no brand name and is not on a hosting platform, gets the
lower of its probability and the probability of the same address with `.com` in place of its ending (text and
category read with `.com`, every number as it is, popularity from the real name).

| What counts as known | 772 random ordinary pages under the endings: High | New phishing of E and F: High | Validation recall | Test split recall |
|---|---:|---:|---:|---:|
| Nothing (1.6) | 37.6% | 57.11% | 69.85% | 70.81% |
| Common Crawl's domain graph of May to July 2026: fetched or linked to (D-145, rejected) | 16.2% | 57.08% | 68.88% | not measured |
| The crawl of July 2026 fetched it with an answer 200 (D-146) | 19.2% | 57.10% | 69.48% | 70.60% |

The graph also knows names that pages only link to, among them phishing names of 2024 that lists still name, and it
failed the condition on validation that was written before the count. The fetched names passed all five conditions,
three of them on data that the first count had not touched.

## 3. Sources and roles

**The July names.** 1,520,371 registered domains under the 143 endings that CC-MAIN-2026-30 fetched with an answer 200,
read once from its index (30,614 blocks), bundled and pinned (`known_names.py`). No table takes pages of that crawl.

**Set G**, built by the project's code from bundled material and frozen by SHA-256 before any score:

- **Phishing:** every registered domain that CERT Polska first listed between 1 and 22 December 2026, usable as in E
  and F, that is neither in E nor in F nor in any table nor on another phishing list (about 6,000; all of them, not a
  sample). One address per domain, the bare name, as in E and F.
- **Pages:** ordinary home pages of random blocks of the December crawl (CC-MAIN-2026-51). The blocks are drawn from all
  blocks; a domain that a table, a set or a list has is left out instead of its whole block. F drew only from blocks that
  no set had read, and so had too few pages under the 143 endings (D-138).
- **Endings:** ordinary sites under the 143 endings, from random December blocks of these endings that no table has read:
  the home page of each site, at most ten sites a block. No second crawl is asked for: N asked for one, and with it kept
  mostly sites that last, which a rule about old names favours.

Ordinary means: on no phishing list and in no table. That is presumed, not verified.

**Limits, known beforehand.** G's phishing comes from the same list and month as E and F, which took part in the
conditions of section 2. Its pages come from the crawl that F and N read; a block can be read again, but no domain
twice. G is scored by 1.6 once before a 1.7 model exists, and by 1.7 once at the end.

## 4. Changes that may be made

- The rule of D-146: in the code that judges an address (`model.py`), with a note in the result and reasons that do
  not blame the ending when the rule applied; the bundled list and its check.
- Nothing that feeds the model: training data, feature values and lists stay those of 1.6; model 1.7 has its weights.
  Both thresholds stay (D-144).

## 5. Targets

On G (1.6 scored first; the targets compare 1.7 with that score):

1. **Ordinary sites under the endings: at High at least 10 points below 1.6.**
2. Ordinary sites under the endings: at Medium or High not above 1.6.
3. Ordinary home pages: at High not above 1.6.
4. **Phishing: at High at most 1.0 point below 1.6, and at Medium or High at most 1.0 point below.**
5. Phishing under the 143 endings: at High at most 1.0 point below 1.6.

On spent data, with the code that is released:

6. Test split of 1.0 (eighth use): recall at most 0.5 points below 1.6.
7. Phishing of the older hold-outs, MetaMask's December names and the sold endings: at High at most 0.5 points below 1.6.
8. Validation recall at most 1.0 point below 1.6.
9. Look-alikes and lure names: L and the fixed sets of 1.5 and 1.6, no count worse than 1.6.

Release:

10. Speed: under 50 ms per address, over 1,000 per second in batch.
11. Everything pinned, the suite passes, a fresh copy gives the same model and scorecard, 1.2 to 1.6 can be put back.
12. The result says when the rule applied, and then no reason blames the ending.

**Standing limits that 1.6 misses** (validation recall of 74.35%, 116 of 128 unlisted look-alikes at High, 29 of 30 fake
blogs) are reported, not targets of 1.7.

## 6. Phases

- **A, A2** (done): the study of section 2.
- **B**: set G built and frozen; 1.6 scores it once.
- **C**: the rule in the code, tests first; the note and the reasons.
- **D**: model 1.7 trained (the data of 1.6), evaluated once on everything; nothing tuned afterwards.
- **E**: documents, a fresh copy, the final audit, the archive of 1.7.

## 7. Outcome (added after the release)

**Result of the released model** (`reports/v17_scorecard.md`): PASS on targets 1 to 9 and 12; 10 and 11 PASS as well (the final audit in `docs/PROGRESS.md`).
On G the ordinary sites under the 143 endings at High fell from 33.33% to 21.21% (10 points were asked), at Medium or High from 80.67% to 50.55%; phishing at High fell by 0.04 points
(4 of 6,053 domains touched), at Medium or High by 0.01. The test split of 1.0 lost 0.21 points of recall, the older phishing 0.06, validation 0.37.

**How it came out.** The first form of the evidence, names in Common Crawl's web graph, passed three of its four conditions and failed the one on validation, by 0.96 points where 0.5
were allowed: the graph counts names that pages only link to (D-145). The second form, names that the July crawl fetched, was a new hypothesis with conditions of its own on data that
the first count had not touched, and passed them all (D-146). One change of plan came from counts alone, before G was built: the 300 blocks of the endings held 1,290 home pages,
not the 2,000 that the module asked for, so G took every free one (1,278).

**For the next brief.** The rule does not leave out link shorteners that the model does not know, and its list ages; both are in "For a v1.8" (`docs/HANDOFF.md`).

