# Model card: PhishGuard 1.7

All numbers come from `reports/training.md`, `reports/v17_scorecard.md`, `reports/v17_baseline.json` and
`reports/v17_long_tail_options.md`, generated on 2026-12-22 (seed 42), unless a release is named; the rates on spent
data were measured with the released model (`scratch/tools/v17e_card_numbers.py`).
Details and tables: `docs/EVALUATION.md`, section 22. Data: `docs/DATA_CARD.md`. What changed since 1.6:
`CHANGELOG.md`. The models 1.0 to 1.7 are kept in `models/archive/` (1.2 to 1.7 with their source code);
their numbers are in sections 1 to 22 of `docs/EVALUATION.md`.

**1.7 has the weights and the thresholds of 1.6 and 1.5, bit for bit.** New is one rule: a name that the crawl of July 2026 fetched is not judged by its ending
("Decision rule"). On set G, which no version had seen, it calls 21.2% of the ordinary sites under the 143 distrusted endings High instead of 33.3%, and 53.6% of
the new phishing, as 1.6 did. Where a rate below differs from 1.6, both are given.

## What the model is

| | |
|---|---|
| Task | Decide from the text of a URL alone whether it looks like phishing |
| Output | Calibrated probability of phishing, a label (`phishing` / `legitimate`) and a risk level (Low / Medium / High) |
| Type | Logistic regression (scikit-learn 1.9.1) followed by sigmoid (Platt) calibration. Since 1.6 a lure name is judged twice, with and without what follows it, and the higher probability counts. Since 1.7 a name that the crawl of July 2026 fetched is judged once more with `.com` in place of its distrusted ending, and the lower probability counts |
| Inputs | 379,244: 50 hand-made numeric features, 469 categories for the ending of the address, 378,725 character 3-5-grams (TF-IDF) of the normalised URL |
| Normalisation | Scheme, leading `www.`, lone trailing slash and fragment are removed before anything else. One site has one name: a host typed in another alphabet is read in its wire spelling (`xn--...`), and a Blogspot country address is read as the same blog on `blogspot.com`. Since 1.3, in the text that the n-grams read, the name that a tenant of a user-content platform chose is one mark (`some-blog.blogspot.com` is read as `*.blogspot.com`); the numeric features still read the name. Since 1.5 the 124 endings that are sold as domain names (`uk.com`) are endings, not platforms |
| Reference list | The 100,000 most widely used registered domains (Tranco list `JZYLY`), a file in `data/reference/` whose SHA-256 is recorded in `models/metadata.json` and checked before every load. Since 1.3 it also says which names a look-alike can imitate (names of six letters or more) |
| Training | 266,659 URLs, the same rows as for 1.5 (the 1.0 training split, 1,970 legitimate sign-in-style URLs added in 1.1, 34,980 long-tail URLs added in 1.2, the 24,000 URLs of the hold-outs of 1.1 and 1.2 since 1.4, and since 1.5 15,000 phishing domains of MetaMask's list); `C` = 3 chosen by 3-fold cross-validation grouped by registered domain; 378 s on a desktop CPU that was busy with other work (1.5: 277 s) |
| File | `models/phishguard_model.joblib` (4.6 MB), SHA-256 `fd8f0087...ae1aaf00`, recorded in `models/metadata.json` and checked before every load |
| Network use | None at prediction time. The URL is never opened, resolved or pinged, and nothing is looked up (proved by a test) |
| Not used | No LLM, no API, no page content, no WHOIS, no online reputation feed |

## Intended use

An educational and defensive helper: a second opinion on a link, with reasons a person can read.
It is **not** a replacement for browser protection, mail filtering or any security product, and it
must not be the only check before entering a password or paying.

Out of scope: blocking traffic automatically; deciding whether a *site* is safe (it reads one URL);
URLs longer than 8,192 characters; anything that is not an http(s) address.

## Training data in one paragraph

The 1.0 data, unchanged: 271,930 URLs, 37.84% phishing, from PhiUSIIL (UCI, CC BY 4.0), the Mendeley
"Web page phishing detection" table (CC BY 4.0) and 28,686 news-article URLs sampled from GDELT,
split 70/15/15 by registered domain. Added to the training split in 1.1: 1,970 legitimate sign-in,
account and password URLs of well-known sites. Added in 1.2: 34,980 URLs on 33,166 registered
domains that no other set uses, 22,613 of them legitimate home pages and other pages of small sites
that Common Crawl fetched successfully in November 2026, 12,367 phishing links of the
Phishing.Database project. 1.3 added nothing. Added in 1.4: the hold-outs of 1.1 and 1.2, 24,000 URLs
that had judged a release each and could not judge another: pages of small sites from November and
October, news articles, and phishing of both lists of Phishing.Database. What they add is recent
phishing: on the hold-out of 1.3 the model catches 4.6 points more at the same number of false alarms. Added in 1.5: 15,000
phishing domains of MetaMask's public block list, state of 30 November 2026. **1.6 added nothing**: a table of 27,134 rows was tried and dropped, because it taught
the model a shortcut (`docs/DATA_CARD.md`, section 17.3). The legitimate labels of crawled pages are presumed: a public
crawler fetched the page and no phishing list used here knows the domain.

## The reputation signal, and why it is not an allowlist

Three of the 50 features say "the registered domain is among the 1,000 / 10,000 / 100,000 most widely
used". A fourth counts sign-in and account words on addresses that nothing vouches for. The rule
that decides whether popularity may count (`reputation.vouch`) says no whenever the page could
belong to someone other than the owner of the domain, or the address is built to look like
something it is not:

| Case | Example | Popularity counted? |
|---|---|---|
| Main host or sign-in host of a listed domain | `github.com/login`, `accounts.google.com/signin` | yes |
| Any other subdomain of a listed domain | `events.<bank>.com/forgot.php` | no; its sign-in words are not held against it either |
| The listed name is not the registered domain | `paypal.com.secure-login.xyz` | no (looked up as `secure-login.xyz`) |
| User-content platform or link shortener | `<name>.github.io`, `sites.google.com/view/...`, `<name>.blogspot.cz`, `bit.ly/...`; since 1.3 also a customer's address under one of 186 domains that hand out subdomains (`<name>.mystrikingly.com`) and pages on `graph.org` | no, and the reasons say so |
| A name under an ending that is sold (since 1.5) | `paypal.uk.com`, `login.us.com` | no: `uk.com` lends nothing, and no name there is a brand's own |
| IP address, user part before `@` | `paypal.com@198.51.100.23` | no |
| A brand name or a look-alike spelling in the host of another domain | `paypal.<popular-site>.com`, `xn--pypal-4ve.com`; since 1.3 also a look-alike of a name that is on no brand list (`b00king.<popular-site>.com`) | no |
| An address carried inside the URL that would not qualify itself | `google.com/url?q=https://evil.example/login` | no |

Popularity is one term of the sum, not a switch: a listed domain with enough other warning signs is
still called phishing.

## Decision rule

| Risk level | Probability | Meaning |
|---|---|---|
| High, label `phishing` | 0.8486 or more | Lowest value at which all three hold: at most 1% of the legitimate validation URLs are flagged; legitimate validation URLs on domains outside the top million are flagged no more often than by 1.0; at most **1.5%** of the legitimate URLs of the two long-tail tables together are flagged. The third limit decides (the first two alone would give 0.7181) |
| Medium, label `legitimate` | 0.4597 to 0.8486 | Lowest value with at most 5% of the legitimate validation URLs and at most 10% of the legitimate long-tail URLs at Medium or High. The second limit decides (0.4145 without it). Since 1.5 also every address with a look-alike spelling, whatever its probability; the result then carries a note |
| Low, label `legitimate` | below 0.4597 | |

**A lure name is judged by the name (since 1.6).** When the host is a look-alike spelling of a well-known name, or a name with sign-in words on a platform that hands out free addresses, the bare name is
scored as well, and the higher probability counts. What follows the name (a page, a query, a port) can raise the verdict and cannot lower it. The reasons are then about the name, and a note says so when the level would have been milder.
Typing errors of names on no brand list are not covered: no rule recognises them. An ordinary subdomain in front of a look-alike makes the level milder in 11 of 7,200 invented cases (0.2%), never Low. On 100,305 ordinary addresses the rule raised one probability and no level.

**A name that the crawl of July 2026 fetched is not judged by its ending (since 1.7, D-146).** When the ending is one of the 143 distrusted ones, the host is the registered domain or
its `www.`, the name is no lure, holds no brand name and is not on a hosting platform, and Common Crawl's crawl of July 2026 (CC-MAIN-2026-30) fetched the registered domain with an
answer 200, the address is scored once more with `.com` in place of its ending, and the lower probability counts. Only the text of the address and its ending as a category are read
with `.com`; every number (popularity included) stays that of the real address. The 1,520,371 names are part of the build (`bundled/`), and their file and hash are recorded in
`metadata.json`; nothing is looked up when an address is checked. A note says when the rule applied, and the reasons then leave out the ending and quoted pieces of text. The
thresholds were chosen without the rule, as in 1.6, and the validation figures in `metadata.json` are those without it.

The long-tail tables are, as in 1.4, the hold-out of 1.3 (12,000 URLs, pages of September) and 6,291 legitimate
pages of August; 13,859 legitimate URLs together. No training row is from either month. Until 1.3 one of
the two sets was from November, the month of the training data.

The limit is one number in `config.py` (`LONG_TAIL_FPR`); 1.3 moved it to 1.5% by a rule. What each value
means for this model (validation data only, `reports/v16_long_tail_options.md`):

| Limit | High from | Validation recall / FPR | Recall on the hold-out of 1.3 | Crawled pages at High, August / September |
|---|---:|---:|---:|---:|
| 1.0% | 0.9064 | 66.56% / 0.31% | 76.51% | 0.65% / 1.53% |
| **1.5% (chosen)** | 0.8486 | 69.85% / 0.43% | 80.57% | 1.19% / 2.07% |
| 2.0% | 0.7981 | 71.94% / 0.58% | 83.73% | 1.61% / 2.75% |
| 2.5% | 0.7651 | 73.23% / 0.72% | 85.18% | 2.08% / 3.35% |
| 3.0% | 0.7301 | 74.33% / 0.83% | 86.42% | 2.62% / 3.91% |
| none | 0.7181 | 74.67% / 0.90% | 86.69% | 2.86% / 4.07% |

Nobody has approved the choice of 1.5%. To take another value, set `LONG_TAIL_FPR` and train again.

## Results

**Set G** (13,331 rows, built and frozen before 1.7 existed; scored once by 1.6 from its archive and once by 1.7):

| | Rows | 1.6: High / Medium or High | 1.7: High / Medium or High |
|---|---:|---:|---:|
| Ordinary sites under the 143 endings | 1,278 | 33.33% / 80.67% | **21.21%** / 50.55% |
| Ordinary root pages of random December blocks | 6,000 | 3.37% / 15.88% | 2.65% / 14.42% |
| Phishing first listed in December (CERT Polska) | 6,053 | 53.63% / 79.56% | **53.59%** / 79.55% |
| ... of it under the 143 endings | 4,169 | 75.87% / 98.92% | 75.82% / 98.90% |

PR-AUC on all of G 0.8313 (1.6: 0.7956), ROC-AUC 0.8626 (0.8355). Phishing under the endings that is found when one in ten of the ordinary sites there is flagged: 37.51% (1.6: 30.06%).

**Spent sets, with the rule:**

| | E: new phishing of December (10,723) | F: another sample of the same (10,723) | Validation (40,157) | Test split of 1.0 (41,064), eighth use |
|---|---:|---:|---:|---:|
| PR-AUC (primary metric) | 0.9186 | 0.9143 | 0.9431 | 0.9506 |
| ROC-AUC | 0.9252 | 0.9228 | 0.9518 | 0.9562 |
| Precision | 97.04% | 97.25% | 99.05% | 99.43% |
| Recall | 59.09% (1.6: 59.12%) | 55.10% | 69.48% (1.6: 69.85%) | 70.60% (1.6: 70.81%) |
| F1 | 73.45% | 70.34% | 81.67% | 82.57% |
| False-positive rate | 1.27% (1.6: 2.02%) | 1.10% (1.6: 1.46%) | 0.39% (1.6: 0.43%) | 0.25% (1.6: 0.34%) |
| Confusion matrix (TP / FP / FN / TN) | 2,619 / 80 / 1,813 / 6,211 | 2,442 / 69 / 1,990 / 6,222 | 10,304 / 99 / 4,527 / 25,227 | 11,166 / 64 / 4,650 / 25,184 |
| Legitimate URLs rated Low / Medium / High | 89.40% / 9.33% / 1.27% | 90.41% / 8.49% / 1.10% | 96.36% / 3.25% / 0.39% | 96.49% / 3.25% / 0.25% |
| Phishing URLs rated Low / Medium / High | 17.98% / 22.92% / 59.09% | 19.20% / 25.70% / 55.10% | 18.93% / 11.59% / 69.48% | 17.90% / 11.50% / 70.60% |

**Quote two numbers together, never one alone.** At its threshold the model calls 57% of new phishing domains High (E and F together, 5,061 of 8,864). It also calls **19% of ordinary pages High when they stand under one of the 143 endings that phishing uses most**
(148 of 772 pages drawn at random from three months; 1.6: 290, 38%), and 0.5% of all others (134 of 24,392). E and F hold domains that CERT Polska first listed in December 2026; no training row is from that list. Both are random samples of the same three weeks; F has too few
ordinary pages under the 143 endings, so its false-positive rate is too low (`docs/EVALUATION.md`, 21.6). Legitimate labels of crawled pages are presumed, not verified.

| N: ordinary sites under 139 of these endings that two crawls have seen (3,685) | At High (1.6) | At Medium or High (1.6) |
|---|---:|---:|
| all | 18.59% (45.29%) | 37.99% (80.73%) |
| an address without a path (2,039) | 20.30% (49.98%) | 40.26% (91.42%) |
| an address with a path (1,646) | 16.46% (39.49%) | 35.18% (67.50%) |

N asked that two crawls had seen a site, so it favours old names: the July crawl fetched 78% of them. Against ordinary sites of the same ending only, the AUC on N is 0.865 (1.6: 0.692); set G, which asked for no second crawl, gives the fair figures above.

### Targeted sets (High / Medium / Low)

| Set | 1.6 | 1.7 |
|---|---:|---:|
| Legitimate sign-in pages of well-known services (440) | 9 / 9 / 422 | 9 / 9 / 422 |
| Look-alikes and brand tricks (118) | 118 / 0 / 0 | 118 / 0 / 0 |
| Phishing on hosting platforms (78) | 78 / 0 / 0 | 78 / 0 / 0 |
| Legitimate sites with names in other alphabets (437) | 19 / 72 / 346 | **5 / 55 / 377** |
| Blogspot country addresses (40) | 27 / 13 / 0 | 27 / 13 / 0 |
| Names that tenants chose on platforms (80) | 76 / 2 / 2 | 76 / 2 / 2 |
| Look-alikes of names on no brand list (128) | 96 / 15 / 17 | 96 / 15 / 17 |

New in 1.6: 240 invented lure names of the four kinds that the rule reads, each with four paths of real ordinary pages. In 0 of 960 cases the level is milder than that of the bare name (1.5: 169).

## Known failure modes

From the error analysis (`docs/EVALUATION.md`, sections 18 to 21). The counts were measured again
with 1.6 unless a point names another release.

1. **Phishing under a plain name is missed.** Of 8,864 domains first listed in December (E and F) 43% are not at High and 19% are at Low. Under `.com`, `.net` and `.org`
   5%, 4% and 1% of those in F are caught. Nothing in such an address gives it away. 2,379 of the 2,442 domains of F at High stand under the 143 endings that phishing uses most.
2. **Small, unknown legitimate sites are still flagged more often than well-known ones**: 1.1% of 25,164 crawled pages of three months (1.6: 1.7%); in 1.6 21 of 251 (F) and 33 of 279 (E) when the host has a subdomain.
   About half of these false alarms come from failure mode 3 (148 of 282; in 1.6 two thirds, 290 of 424).
3. **The ending of an address weighs too much. This is the worst known fault; 1.7 repairs part of it.** A name that the crawl of July 2026 fetched is no longer judged by its ending: on set G 21.2% of the
   ordinary sites under the 143 endings are at High (1.6: 33.3%), against 0.5% of ordinary pages under all other endings. Any other site still is. In 1.6, before the rule, ordinary sites of N were at High in 100% of the cases under `.xyz` and `.sbs`, over 90% under `.gq`, `.ml`, `.top`, `.vip` and `.icu`,
   74% under `.cloud`, 68% under `.live` and `.online`, 58% under `.digital`, 35% under `.pro`, also with harmless names (`garden-tools.xyz`: 96%, a name the July crawl did not fetch). Under 42 of the 106 endings with ten or more sites in N it was more than half.
   Phishing uses these endings a lot, and the training data hardly has honest sites under them. Adding honest sites to them lowers these false alarms, but at the same number of false alarms on the whole crawl it finds less new phishing (`docs/EVALUATION.md`, 21.4): the text of a bare name does not show which kind it is.
   Under sold endings (`firm.uk.com`) 9.8% of the ordinary sites are at High.
4. **What the model knows about campaigns ages**, and a list mostly teaches its own style: older entries of a list help with its new
   entries and little elsewhere. Retrain with fresh lists of several kinds.
5. **A subdomain that is not a main or sign-in host gets no credit.** 9 of the 229 real sign-in
   pages on such subdomains are still called phishing (none of the 211 on main and sign-in hosts),
   and two legitimate challenge URLs (`outlook.office.com/mail/...`,
   `store.steampowered.com/app/...`). The model cannot tell these from a tenant of a platform, and
   it is built not to guess.
6. **The price of the credit: phishing on the main host of a widely used domain is mostly missed.**
   37 of 39 such rows on validation and 60 of 63 on the test split are missed.
7. **A name in another alphabet is judged by everything else about its address.** 5 of 437 real
   home pages are called phishing (1.6: 19); most of them sit under endings the model distrusts for any site and were not fetched by the July crawl.
   The count on that set moves by a handful between two fits that differ in nothing concerning it.
8. **A typing error of a name that is on no brand list is not recognised.** Of 40 invented ones 10
   are caught, by the rest of their address, and 17 are Low; `wikipedai.org/login` is Low. Every rule tried for it
   in 1.3 fired on about as many real sites as phishing sites. Typing errors of the listed brands (110
   names since 1.5) are recognised: with `/login` behind them all of 253 made by a rule are at High, bare 174 of the 253 and the rest at Medium (`githuub.com`: 73%).
9. **A fake blog with a tell-tale name and nothing after the host can be Medium.** Three of the 10 invented Blogspot addresses of this kind are at 0.82 to 0.84 (High starts at 0.85). None is Low (D-121).
   With an ordinary page behind the name 57% of 1,500 such addresses are High and 24% Low (1.5: 52% and 24%): the rule of 1.6 reads a name on a platform only by its sign-in words. `wikipedіa.org` and `vvikipedia.org` are Medium (72% and 75%),
   and an address in which the look-alike rule fires cannot be Low (D-119).
10. **A real site whose name has a digit that reads as a letter is called a look-alike.** The reading fired on 7
    of the about 191,000 legitimate rows that 1.3 had. `shape5`, `region3`, `inf0rmati0n`, `m4ster` and `i7media` are
    at High, the real sites `www.4front.jp` and `www.level5.co.jp` at Medium (both names under `.com` are High). A digit weighs also where it reads as
    nothing: of the ordinary crawled sites with a digit in the name 11.2% are at High, of those without one 1.2%; under `.com`, `.net` and `.org` 5.6% and 0.3%.
11. **Legitimate pages on user-content platforms are mostly flagged.** 42 of 84 on validation and 11 of 12 on the test split, personal blogs such as
    `<name>.wordpress.com` among them. The sites under `.uk.com` that 1.4 counted here (11 of 22 at High) are read as sites of their own since 1.5; none of
    the 22 is at High.
12. **A bare address on a platform is judged by the platform.** With a meaningless name it is Medium
    on Blogspot and High on most hosting platforms; on Tumblr, which the training data knows mainly
    from legitimate blogs, it is Low whatever the name. Bare Blogspot addresses are also most of
    the real platform phishing that is missed (24 of 5,647 platform rows on validation are below
    High).
13. **The platform list knows the platforms that phishing has used.** It is kept by a rule that
    reads a phishing list, so a platform that phishing starts to use tomorrow is unknown until the
    finder is run again (`scripts/find_platforms.py`). And a platform without a training page is
    known by its flag alone: with 1.3 three real phishing pages on `graph.org` were Low although the
    platform is listed. They are training rows now, and Medium (0.74 to 0.77).
14. **The reputation list ages** (it is a snapshot of November 2026), and it reflects traffic, not
    trust: a widely used site is not a safe site. Rebuild it with the model.
15. **Link shorteners are always High**, including the shorteners' own pages, because the
    destination cannot be seen. The rule of 1.7 does not change that for the shorteners the model knows (`bit.ly`, `cutt.ly`, `tiny.cc`, `t.ly`, `ow.ly` stay above 0.97); a shortener it does not know is judged like any other name.
16. **News-style paths are trusted.** Hyphens, a long path and a run of digits lower the score,
    because the legitimate deep URLs in training are news articles. An attacker can imitate that. For a look-alike and for a name with sign-in words on a platform it no longer helps (since 1.6): of 4,200 look-alikes with the path of a real ordinary page
    93% are High and 7% Medium, as without the page (1.5: 27% and 73%). For every other name it does: of 400 new phishing names under the 143 endings 1% are Low as bare names and 21% to 25% once an ordinary path follows (three random pairings). Applied to all hosts, the same rule would have cost 4.4 points
    of recall on validation, because an ordinary path is also what clears ordinary sites (D-127). **A typing error on no brand list profits as well**: in 27 of 240 invented cases the address with a page is a level lower than the bare name.
17. **The rule of 1.7 spares a name that existed in July 2026, whatever it does now.** Phishing on a broken-into site under the 143 endings, on a name that was bought months ahead, or behind
    an unknown link shortener on such an ending that the crawl fetched, is judged without its ending. On set G that was 4 of 6,053 phishing domains (2 of them went from High to Medium); on the test
    split of 1.0 the rule applies to 101 of 15,816 phishing rows, on 23,186 older phishing rows of other lists to 26, and validation recall falls by 0.37 points. **The list ages**: a site created
    after July 2026 never profits, so the rule grows weaker over 2027 until the list is renewed, which needs new data to judge it.

## Ethical notes

- A false positive harms a legitimate site, and small or unusual sites are hit hardest (failure
  modes 2, 3, 7, 10 and 11). Do not publish or act on a verdict without checking the reasons.
- A false negative gives false comfort. "Low risk" means "nothing suspicious in the text of the
  address", not "safe". A popularity reason means "many people use this domain", not "this page is
  genuine".
- The legitimate labels of the crawled pages are presumed. Some of those sites may deserve a
  warning, and the model has learned not to give one.
- A platform is listed because phishing was found on it. The same list lowers trust in every
  honest page on those platforms (failure mode 11).
- The reputation list favours large, established sites over small and new ones, and a look-alike
  can only be recognised as one when the name it imitates is on that list or on the brand list.
- The model ages: phishing techniques and hosting platforms change within months. Retrain with fresh
  feeds, a fresh list and a new hold-out before relying on it.
- Probabilities are calibrated to a mix with 37% phishing (on E and F, with 41%, 96 of 100 flagged addresses
  were phishing). In ordinary browsing phishing is far rarer,
  so the true chance that a flagged link is phishing is lower than the number shown.
- The training data are public lists; labels were taken as published and at least 43 sites were
  listed under both labels (removed).

## Explanations

Each result comes with up to five reasons. The model is a sum of terms and each reason is one or
more of them, so the reasons are exact, not an approximation. Every reason states one fact, and no
sentence contradicts its arrow: where the model reads a fact the other way than a reader would (a
port number lowers the risk in this model), the sentence says so. A reason that shows an address in
another spelling than the one that was typed says so, and a name in another alphabet is stated as a
fact. Since 1.3 a look-alike spelling is described by how it was made and what it reads as (a
typing error, a letter of another alphabet, a digit in place of a letter, two letters in place of
one; 1.2 called a brand with a foreign letter "one typing error away"), a quoted piece of an
address on a platform shows `*` for the name the tenant chose and says so, and a domain that hands
out subdomains is named as that. The reasons of 89 fixed URLs were read before the hold-out was
scored; one sentence was corrected afterwards (`docs/EVALUATION.md`, section 18.7). In 1.6 the two reasons about one
letter of another alphabet became one, which also says how the address is sent and shown (D-136); the three automatic checks pass on the same 89 URLs. Whether readers
find the sentences clear has not been tested with readers.

## Reproducing

`scripts\run_all.ps1` rebuilds the data, the reference list, the model and every report from
scratch. On the build machine the same seed gives the same tables, the same model file and the same
scorecard; the check on a copy built from nothing is in `docs/PROGRESS.md` (v1.6, final audit). On another
CPU the file may differ in its last bits; that has not been tried. Every table a model learns from or is
judged on is pinned by its SHA-256, so that a build which would use other rows stops. The fit itself stops
close to its optimum, not on it, and the threshold is set by about 207 URLs of the long-tail tables: do not
read differences below 0.001 of PR-AUC or half a point of recall between two variants. Releases 1.2 to
1.5 can be run again from `models/archive/` (`scripts\rollback_check.py` unpacks their source and compares
every verdict with the frozen ones).
