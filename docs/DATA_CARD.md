# PhishGuard data card

Every number here comes from `phishguard data` (seed 42, run on 2026-12-02); the generated tables
are in `reports/data_audit.md` and `reports/data_audit.json`. Exact download URLs, sizes, SHA-256
hashes and licences are in `data/SOURCES.md`. No URL from any dataset was ever opened: the data is
text to be analysed.

Sections 1 to 10 describe the data of version 1.0. What later versions added is in sections 11
(v1.1: sign-in pages, the first hold-out, the reference list), 12 (v1.2: pages of small sites, the
second hold-out), 13 (v1.3: no new training row, the third hold-out, the hosting list kept by
rule), 14 and 15 (v1.4: later months, spent hold-outs as training data), 16 (v1.5: MetaMask's list, sold
endings, CERT Polska's list as a judge) and 17 (v1.6: ordinary sites under the endings that phishing uses most).

## 1. What the dataset is

271,930 labelled URLs: 169,031 legitimate (62.16%) and 102,899 phishing (37.84%), from 186,543
registered domains. Label 1 = phishing, 0 = legitimate.

| Source | Role | Columns used | Rows used | Licence |
|---|---|---|---:|---|
| PhiUSIIL Phishing URL Dataset (UCI id 967) | primary, both classes | `URL`, `label` | 232,241 | CC BY 4.0 |
| Web page phishing detection, dataset_B (Mendeley Data, Hannousse & Yahiouche) | supplement, both classes | `url`, `status` | 11,003 | CC BY 4.0 |
| GDELT 1.0 Event Database, six daily exports of 2023 | supplement, legitimate deep URLs only | `SOURCEURL` (last column) | 28,686 | GDELT Terms of Use (unrestricted use, citation required) |

All other columns are ignored on purpose. In PhiUSIIL and Mendeley they are features computed from
the page content or from external services, which a detector that reads only the URL text can never
have, so using them would leak information.

Licences were checked on the day of download: the UCI page states "This dataset is licensed under a
Creative Commons Attribution 4.0 International (CC BY 4.0) license"; the Mendeley public API returns
`CC BY 4.0` for the dataset and the file hash it publishes equals the hash of the downloaded file;
the GDELT terms state that all its datasets "are available for unlimited and unrestricted use for any
academic, commercial, or governmental use of any kind without fee" and that redistribution must cite
the GDELT Project and link to https://www.gdeltproject.org/.

## 2. Label direction (proven, not assumed)

The UCI page currently says "Label 1 corresponds to a legitimate URL, label 0 to a phishing URL", but
its own edit history shows the sentence was flipped several times in 2024, so the text alone is not
proof. The data settles it:

- raw label 1 has 134,850 rows and raw label 0 has 100,945 rows; the dataset abstract states
  "134,850 legitimate and 100,945 phishing URLs";
- raw label 1 rows are plain organisation home pages; raw label 0 rows include 638 URLs whose host
  is a dotted IP address (label 1 has none) and thousands of free-hosting subdomains.

So raw 1 = legitimate and raw 0 = phishing, and the loader maps them to 0 and 1
(`config.PHIUSIIL_LEGITIMATE_VALUE`, tested in `tests/test_data.py`). Mendeley uses the words
`legitimate` / `phishing`.

## 3. Cleaning

One gate, `features.validate_url`, is used here and in `predict`: strip surrounding whitespace, reject
empty input, control characters, inner whitespace, invisible/text-direction characters, non-web
schemes, missing or malformed hosts and anything over 8,192 characters. Duplicates and conflicting
labels are judged on the normalised URL (section 5), because that is the text the model sees.

| Step | Rows in | Empty | Invalid | URLs with both labels | Rows dropped as conflicts | Exact duplicates | Duplicates after normalisation | Rows out |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| PhiUSIIL | 235,795 | 0 | 0 | 43 | 86 | 425 | 3,043 | 232,241 |
| Mendeley | 11,430 | 0 | 4 | 0 | 0 | 1 | 203 | 11,222 |
| PhiUSIIL + Mendeley | 243,463 | 0 | 0 | 0 | 0 | 42 | 177 | 243,244 |
| + GDELT sample | 271,930 | 0 | 0 | 0 | 0 | 0 | 0 | 271,930 |

- The 4 invalid Mendeley rows contain control characters (3) or a space (1).
- The 43 conflicts are sites listed in PhiUSIIL both as a legitimate `https://www.` home page and as a
  phishing URL that differs only in scheme, `www.` or a trailing slash. Both rows of each pair are
  dropped.

## 4. The primary dataset on its own (PhiUSIIL after cleaning)

232,241 rows, 41.95% phishing, 175,467 registered domains.

| | Legitimate | Phishing |
|---|---:|---:|
| Rows | 134,807 | 97,434 |
| Distinct registered domains | 132,074 | 43,470 |
| Rows held by the 10 largest domains | 0.48% | 24.63% |
| Scheme `https` / `http` | 100.00% / 0.00% | 48.58% / 51.42% |
| Host starts with `www.` | 100.00% | 41.81% |
| Subdomain besides `www` | 2.88% | 54.17% |
| Bare home page (nothing after the host) | 100.00% | 71.38% |
| Only a `/` after the host | 0.00% | 32.12% |
| Has a path | 0.00% | 27.42% |
| Has a query | 0.00% | 6.14% |
| Has a fragment | 0.00% | 0.74% |
| Host is an IP address | 0.00% | 0.62% |
| URL length: min / 5th pct / median / mean / 95th pct / 99th pct / max | 16 / 20 / 27 / 27.2 / 36 / 40 / 58 | 14 / 21 / 34 / 46.3 / 100 / 232 / 6,097 |

Most common public suffixes: legitimate `com` 68,758, `org` 16,519, `net` 3,996, `co.uk` 3,806, `de`
3,310, `edu` 1,856; phishing `com` 42,301, `app` 6,154, `co` 4,694, `io` 3,596, `net` 2,998, `ru`
2,940, `top` 2,282. The largest phishing "domains" are hosting platforms: `web.app` 5,593,
`firebaseapp.com` 5,444, `repl.co` 3,582, `weeblysite.com` 2,889, `ipfs.io` 1,509, `workers.dev` 1,344.

## 5. Shortcut check

A shortcut is a trivial pattern that separates the classes in this dataset but would not hold for
real links. Each rule below is scored as if it were the whole classifier (PhiUSIIL after cleaning).

| # | Rule | True for legitimate | True for phishing | Accuracy as a one-line classifier |
|---|---|---:|---:|---:|
| S1 | scheme is `https` | 100.00% | 48.58% | 79.62% |
| S2 | host starts with `www.` | 100.00% | 41.81% | 82.46% |
| S3 | no slash at all after the host | 100.00% | 40.45% | 83.03% |
| S1+S2+S3 | URL is exactly `https://www.<host>` | 100.00% | 0.37% | **99.85%** |
| S4 | nothing after the host (bare home page) | 100.00% | 71.38% | 70.05% |
| S5 | has a query string | 0.00% | 6.14% | - |
| S6 | host is the registered domain only (no subdomain besides `www`) | 97.12% | 45.83% | 79.10% |
| S7 | URL is at most 35 characters long | 94.52% | 53.55% | 74.35% |
| S8 | has a fragment | 0.00% | 0.74% | - |

Every legitimate URL in PhiUSIIL is a bare `https://www.` home page. A model given the raw text would
score about 99.85% by checking that pattern, and would then call every real-world link with a path,
without `www.` or with `http://` phishing.

Actions (each is implemented or scheduled for a named phase):

| Shortcut | Action |
|---|---|
| S1 scheme, S2 `www.`, S3 lone trailing slash | Removed before anything else: `features.normalise_url` drops the scheme, a leading `www.` and a lone root slash for every URL in training and prediction. None of them is a feature. Phase 3 reports the score on the raw text next to the honest one to show the size of the inflation. |
| S4 nothing after the host | Normalisation cannot fix this, only data can. Two sources of real legitimate URLs with paths were added (section 6) until both classes have the same number of deep URLs. Phase 3 reports bare-URL and deep-URL slices separately and an ablation trained without the supplement. |
| S5 query string | Partly fixed: the GDELT pool was sampled query-first, but it only holds 1,968 usable URLs with a query. After the supplement 1.28% of legitimate and 7.10% of phishing URLs have a query. Remaining bias is listed in section 9 and gets its own slice in Phase 3. |
| S6 subdomains | Partly real (phishing on hosting platforms), partly an artefact (the legitimate list is made of ranked registered domains). Not removed. Phase 2 uses the public-suffix list to tell hosting platforms from ordinary subdomains; Phase 3 reports the false-positive rate on legitimate URLs that have a subdomain. |
| S7 length | A consequence of S4; after the supplement the rule scores 65.96%. Length features are kept. |
| S8 fragment | The fragment is dropped by `normalise_url` (real legitimate links use `#section` all the time, yet in the combined data only 24 legitimate URLs have one, against 740 phishing URLs). One explicit feature keeps the genuinely suspicious case, an e-mail address inside the URL. |

## 6. The supplement of legitimate URLs with paths

Why: section 5, S4. Without it "has a path" means phishing with probability 1.

How it is built (`data.prepare`, deterministic for seed 42):

1. The Mendeley table is added whole (both classes). Its 5,538 legitimate URLs are ordinary web pages:
   63% have a path, 56% are `http`, 22% have a subdomain.
2. After cleaning PhiUSIIL + Mendeley there are 32,206 phishing and 3,520 legitimate deep URLs
   (deep = a path beyond `/` or a query). The difference, 28,686, is the size of the GDELT sample.
3. The GDELT pool is the `SOURCEURL` column of six daily event files (14 Feb, 18 Apr, 20 Jun, 17 Aug,
   10 Oct, 12 Dec 2023): 942,133 rows, 194,945 unique URLs of news articles.
4. The pool is validated, de-duplicated on the normalised URL, sorted, shuffled with the seed and
   capped at 10 URLs per registered domain. URLs with a query string are taken first (all 1,968 that
   survive the cap; the phishing class has 7,303), then URLs without a query until 28,686 are chosen.
   They come from 7,577 registered domains.

Assumption: a URL that GDELT recorded as the source of a news article is legitimate. This was not
verified per URL.

## 7. The combined dataset

| | Legitimate | Phishing |
|---|---:|---:|
| Rows | 169,031 | 102,899 |
| Distinct registered domains | 140,724 | 45,955 |
| Rows held by the 10 largest domains | 0.54% | 23.42% |
| Scheme `https` / `http` (removed by normalisation) | 97.63% / 2.37% | 47.77% / 52.23% |
| Host starts with `www.` (removed by normalisation) | 93.76% | 40.67% |
| Subdomain besides `www` | 3.65% | 53.88% |
| Bare home page | 80.93% | 68.54% |
| Has a path | 18.96% | 30.26% |
| Has a query | 1.28% | 7.10% |
| Host is an IP address | 0.00% | 0.68% |
| URL length: min / 5th pct / median / mean / 95th pct / 99th pct / max | 12 / 20 / 28 / 41.1 / 120 / 159 / 557 | 14 / 21 / 35 / 47.8 / 106 / 242 / 6,097 |

Rows by source and label: PhiUSIIL 134,807 legitimate + 97,434 phishing; Mendeley 5,538 + 5,465;
GDELT 28,686 legitimate. Median URL length by source: PhiUSIIL 28, Mendeley 48, GDELT 103.

The one-line rule "exactly `https://www.<host>`" still scores 87.29% on the raw text of the combined
data, which is why normalisation stays mandatory. On the normalised text the remaining structural
rules score 62.21% (bare home page) and 80.28% (no subdomain).

## 8. Splits

Split by registered domain (ICANN public suffixes only, from the suffix list bundled with tldextract;
no live fetch). `GroupShuffleSplit` with seed 42 draws 100 candidate 70/15/15 splits and the one
closest to the target sizes and to the overall mix of class, source and URL structure is kept. No
registered domain appears in two splits (asserted in `tests/test_data.py`).

| Split | Rows | Share | Phishing share | Domains | Legitimate URLs that are deep | Phishing URLs that are deep |
|---|---:|---:|---:|---:|---:|---:|
| train | 190,709 | 70.13% | 37.89% | 130,580 | 18.97% | 32.35% |
| validation | 40,157 | 14.77% | 36.93% | 27,981 | 19.26% | 24.26% |
| test | 41,064 | 15.10% | 38.52% | 27,982 | 19.22% | 33.07% |

Rows by source: train PhiUSIIL 162,723 / GDELT 20,025 / Mendeley 7,961; validation 34,316 / 4,273 /
1,568; test 35,202 / 4,388 / 1,474.

Because private suffixes are ignored when grouping, a whole hosting platform is one group and lands
in one split. Train holds `web.app` (5,608 phishing URLs) and `firebaseapp.com` (5,472); validation
holds `weeblysite.com` (2,889) and `workers.dev` (1,344); test holds `repl.co` (3,583) and `glitch.me`
(490). The validation and test scores therefore measure whether the model recognises phishing on
platforms it has never seen, which is harder than a random split and is the reason the deep-URL
share of phishing differs between splits (24% to 33%).

## 9. Known biases and limits

- The legitimate bare home pages are almost all "registered domain only" hosts from a popularity
  list; legitimate sites served from a subdomain are under-represented (3.65%).
- Legitimate deep URLs are mostly news articles from 2023 (GDELT, 28,686 of the 32,206) plus 3,520
  mixed pages from 2020 (Mendeley). Shops, web apps, login pages, document links and long tracking
  URLs are rare, so the model has seen little of what such legitimate links look like.
- Legitimate URLs with a query string are rare (2,159, against 7,303 phishing).
- Phishing URLs date from 2020 (Mendeley) and about 2022-2023 (PhiUSIIL). Phishing changes quickly;
  the model ages.
- A quarter of the phishing rows sit on ten hosting platforms.
- Non-ASCII URLs (4) and punycode hosts (157 phishing, 1 legitimate) are nearly absent, so the data
  cannot teach the model much about look-alike characters.
- 7 URLs are longer than 2,048 characters (maximum 6,097), all phishing.
- Class shares (37.84% phishing) reflect how the sources were assembled, not how often phishing occurs
  in real traffic. Probabilities are calibrated to this mix.
- Labels are taken from the sources as published. PhiUSIIL contains at least 43 sites listed under
  both labels (dropped), so some label noise certainly remains.

## 10. Rebuilding

`.venv\Scripts\python.exe -I -m phishguard.cli data` downloads the eight raw files if they are missing
(about 81 MB), verifies each against the SHA-256 pinned in `config.py`, and rewrites
`data/SOURCES.md`, `data/processed/*.csv` and `reports/data_audit.*`. Raw files are read in place
(zip members are never extracted) and never modified.

## 11. v1.1: what was added, and why it is not a new shortcut

Everything in sections 1 to 10 describes v1.0 and still holds: the three splits are byte-identical
(a test compares their SHA-256). v1.1 adds data next to them. Numbers come from
`reports/train_additions.json`, `reports/holdout.json` and `data/SOURCES.md`, all written by
`phishguard data`.

### 11.1 New sources

| Source | Used for | Licence or terms |
|---|---|---|
| Common Crawl URL index, crawl `CC-MAIN-2026-47` (6 to 19 November 2026); 3,515 index blocks read once, result bundled in `bundled/` | legitimate sign-in-style URLs for training; legitimate home pages and mixed pages for the hold-out; evidence for the sign-in test set | Common Crawl Terms of Use |
| Tranco list `JZYLY` (top 1M pay-level domains, 2 November to 1 December 2026) | which registered domains count as well-known | free of charge, citation requested; contains Cloudflare Radar data under CC BY-NC 4.0 and Chrome UX data under CC BY-SA 4.0, so it is downloaded by the build and not redistributed here |
| Apple `password-manager-resources`, commit `d2174060` (970 change-password URLs) | legitimate account URLs for training and for the sign-in test set | MIT |
| Phishing.Database, commit `12a20bf8` of 2 October 2026 (789,054 active phishing links) | phishing for the hold-out; list of domains to keep out of the additions | MIT |
| GDELT daily event files of 2026-05-12 and 2026-09-15 | legitimate news URLs for the hold-out | GDELT terms: unrestricted use with citation |

An index line of Common Crawl says that its crawler fetched a URL and what the server answered.
Nothing in this project fetched any of those pages.

### 11.2 Training additions: 1,970 legitimate sign-in-style URLs

The problem they address: of the training URLs that contain a sign-in word (`login`, `signin`,
`account`, `verify`, `password`, ...; 22 words since Phase C added `logon`, `signon`, `sign-in` and
`log-in`), 5,893 were phishing and 579 legitimate. To the model, a sign-in word was close to proof.
(With the 18 words of v1.0, which is what Phase B counted at first: 5,817 and 576.)

| Step | URLs |
|---|---:|
| Pool: sign-in-style index lines on Tranco-ranked domains + Apple's list | 13,388 + 970 |
| not a successful page (redirects, errors) | -3,596 |
| registered domain beyond the top 100,000 | -4,351 |
| registered domain reserved for evaluation or known to a phishing source | -2,640 |
| longer than 200 characters | -168 |
| return address on another site | -46 |
| personal or session parameter in the query | -33 |
| duplicate after normalisation | -15 |
| user-content host | -13 |
| home page, not an account page | -9 |
| candidates left | 3,487 |
| more than 4 per registered domain | -1,517 |
| **added to training** (`data/processed/train_additions.csv`) | **1,970** |

- 1,333 rows are pages that Common Crawl fetched with HTTP 200, 637 are entries of Apple's list.
- 1,209 registered domains: 128 rows on top-1,000 domains, 601 top-10,000, 1,241 top-100,000.
- Styles: 931 sign-in, 535 password, 457 account, 47 verification. 584 rows (29.6%) have a query
  string. Hosts: 762 on the main host, 210 on a sign-in host (`login.`, `accounts.`, ...), 998 on
  another subdomain. The most frequent path, `/login`, is 7.7% of the rows (cap 10%).
- 1,634 of the rows contain one of the 22 sign-in words: legitimate training URLs with such a word
  go from 579 to 2,213, against 5,893 phishing. The rule would have allowed up to 5,314 additions
  (full balance); the pool gives 1,970 under the conditions above.
- The training split grows from 190,709 to 192,679 rows (1.0%).

"Reserved for evaluation or known to a phishing source" means: every registered domain of the
validation split, the test split, the fresh hold-out, the legitimate sign-in set and the challenge
set; every registered domain that carries a phishing row in the training split; every registered
domain in the Phishing.Database snapshot. In total 309,324 domains are excluded. That keeps the
evaluation sets clean, at a price: the best-known services of all are in the sign-in test set, and
many large sites have a phishing record somewhere, so neither can teach the model.

### 11.3 Shortcut check for the additions

Criteria were fixed in the Phase B plan before the check was run (`docs/PROGRESS.md`).

(a) The one-line rules of section 5, scored on the training split and on training + additions. No
rule may gain more than one point of accuracy.

| Rule | Train | Train + additions | Change |
|---|---:|---:|---:|
| scheme is https | 80.69% | 80.87% | +0.18 |
| host starts with `www.` | 80.75% | 80.23% | -0.52 |
| no slash at all after the host | 73.21% | 72.46% | -0.75 |
| matches `https://www.<host>` exactly | 87.32% | 86.43% | -0.89 |
| no path, query or fragment | 62.63% | 62.00% | -0.63 |
| host is the registered domain only | 80.08% | 79.65% | -0.42 |
| URL is at most 35 characters long | 65.59% | 65.03% | -0.56 |

Passed: the largest gain is 0.18 points. (Scheme and `www.` never reach the model anyway.)

(b) The additions must not be all one format. Largest first path segment 11.1% (limit 30%); all four
styles present; 29.6% with a query string (allowed 10% to 40%); main hosts 38.7%, sign-in hosts
10.7%, other subdomains 50.7% (each at least 10%). Passed.

(c) Among the 8,106 training URLs with a sign-in word (5,893 phishing, 2,213 legitimate after the
additions), no single format may tell the classes apart. Measured as balanced accuracy, where 50%
means "no information" (plain accuracy would reward a rule that never fires, because the subset is
lopsided); limit 90%.

| One-line rule | Legitimate | Phishing | Balanced accuracy |
|---|---:|---:|---:|
| has a query string | 24.4% | 30.0% | 52.8% |
| has a subdomain | 47.4% | 59.2% | 55.9% |
| has exactly one path segment | 20.7% | 19.6% | 50.6% |
| contains the word `login` | 31.5% | 47.0% | 57.8% |
| has a return or redirect parameter (`next=`, `ReturnUrl=`, ...) | 12.0% | 3.2% | 54.4% |

Passed. The last line is the one to watch: return parameters are four times as common among the
legitimate sign-in URLs. It is far from a rule, but an attacker can add such a parameter for free.

### 11.4 User-content hosting list

`config.USER_CONTENT_GROUPS` names 152 registered domains and 11 single hosts where anyone can
publish; `hosting.py` adds the private section of the public suffix list (several thousand more).
On training + validation, 35,226 rows are on such a host: 34,832 phishing and 394 legitimate
(98.9% phishing); 8,513 of them are recognised only through the public suffix list.

| Group | Entries | Phishing rows (train + validation) | Legitimate rows |
|---|---:|---:|---:|
| named in the v1.1 brief (`github.io`, `web.app`, `sites.google.com`, `docs.google.com`, ...) | 26 | 14,267 | 222 |
| site builders and blog hosts (`weeblysite.com`, `godaddysites.com`, `tumblr.com`, ...) | 22 | 4,862 | 77 |
| storage, gateways and code sandboxes (`ipfs.io`, `aliyuncs.com`, `windows.net`, `sharepoint.com`, ...) | 19 | 3,462 | 1 |
| free hosting and test domains (`xsph.ru`, `tw1.ru`, `rf.gd`, ...) | 23 | 2,620 | 0 |
| link shorteners (the 44 of v1.0 plus 6) | 50 | 746 | 1 |
| forms, mail tracking, link pages and guides (`typeform.com`, `sendgrid.net`, `linktr.ee`, ...) | 16 | 304 | 0 |
| dynamic DNS (`zzux.com`, `longmusic.com`, ...) | 8 | 169 | 0 |

Every entry is either named in the brief or was seen carrying phishing in training or validation
and is, by its nature, a place where anyone can publish. Nothing was taken from the test split or
from the hold-out. Private suffixes below a government ending (`service.gov.uk`) are official
services and are not treated as user content. The legitimate rows on these platforms are real blogs
(`blogspot.com` 128, `tumblr.com` 77, `wordpress.com` 64): for them the model has no way to know.

Limits. A list lags behind the platforms that exist: on validation alone, 325 phishing rows sit on
`windows.net` (Azure storage), a top-1,000 domain that the public suffix list covers only in part.
It was added here because validation showed it; the next such platform will not be on the list.

That limit shaped the release. Because the list was built with what train and validation showed,
validation contains no platform the list does not know, and a feature that depends on the list
looks better there than it is. The first model 1.1 gave popularity credit to every subdomain of a
widely used domain and lost 2.86 points of recall on the test split, where such platforms exist
(`mystrikingly.com`, rank 3,691 and not on the list, is one). The released model therefore credits
only a site's main and sign-in hosts (decision D-059, `docs/EVALUATION.md` section 11.5). The check
that shows the effect without the test split takes the 16 entries off the list that have no
phishing row in training and are not named in the brief (`scripts/compare_subdomain_credit.py`). The
fresh hold-out shows the next
gap: 14 of its missed phishing URLs sit on country domains of Blogspot (`.blogspot.cz`, `.ca`,
`.ie`, ...), which the list does not have.

### 11.5 Fresh hold-out (evaluation only)

`data/processed/holdout.csv`: 12,000 URLs, 36.93% phishing, 10,899 registered domains, none of which
occurs in training or validation. Built by `holdout.py`; the recipe is in `docs/EVALUATION.md`
section 10. Composition:

| Part | Rows | Source | Notes |
|---|---:|---|---|
| phishing, bare | 3,357 | Phishing.Database | 1,508 on a subdomain, 375 on a public-suffix platform |
| phishing, deep | 1,075 | Phishing.Database | 277 with a query string, 17 on an IP address |
| legitimate home pages | 6,111 | Common Crawl, random blocks | one per registered domain; only 199 on Tranco-ranked domains |
| legitimate news articles | 1,277 | GDELT 2026 | 771 registered domains |
| legitimate mixed pages | 180 | Common Crawl, random blocks | |

1,203 rows are on registered domains of the v1.0 test split (hosting platforms such as `pages.dev`
and `repl.co`, which the model never trained on). The legitimate labels of crawled pages are
presumed, not verified: a page that a public crawler fetched on a domain unknown to every phishing
source used here. Some of them may deserve a warning.

The hold-out was scored by the released model once (`reports/v11_holdout_uses.json`). For a later
release it is spent: its errors have been read (`docs/EVALUATION.md` section 11.4), so a new
hold-out has to be built before the next change is judged.

### 11.6 The reference list of widely used domains

`data/reference/popular_domains_tranco_JZYLY_top100000.txt`: the first 100,000 registered domains of
the Tranco list `JZYLY`, one per line in rank order, 1.4 MB, SHA-256 `29bce3b2...63da0840e` pinned in
`config.py`. `phishguard data` writes it from the downloaded Tranco archive; the model records its
hash and refuses to load with a changed or missing list.

- What it says: many people use this registered domain (Tranco combines several traffic rankings
  over 30 days). It says nothing about whether a page is genuine. 100,000 was chosen because v1.0's
  false alarms sit on well-known sites and stop beyond that rank (D-058).
- Bias: it favours large, established, mostly English-language sites. Small and new sites get no
  credit, and that is where the hold-out shows the false alarms (4.35% of crawled home pages).
- It contains user-content platforms: `sharepoint.com` is rank 29, `windows.net` 49, `blogspot.com`
  98, `wordpress.com` 101, `github.io` 125. That is why popularity is never counted without the
  hosting rule of section 11.4, and only on main and sign-in hosts.
- Age: a snapshot of November 2026. Domains change hands; rebuild the list when the model is rebuilt.
- Redistribution: the Tranco list contains Cloudflare Radar data (CC BY-NC 4.0) and Chrome UX
  report data (CC BY-SA 4.0). This project downloads it during the build and does not ship it, the
  derived file included (`data/` is not part of the repository). Anyone who distributes a built
  model has to distribute the list with it and is bound by those terms.

### 11.7 Rebuilding in v1.1

`phishguard data` now downloads 13 files, about 171 MB (the eight of section 10, two GDELT days of
2026, the Tranco archive, the Phishing.Database link list and Apple's JSON file), verifies each
against its pinned SHA-256, and then writes the three unchanged splits, the reference list, the
hold-out and the training additions. The hold-out and the additions are built from the downloads and
from the Common Crawl snapshot bundled in `bundled/`; the build itself never reads the crawl index.
A test fails if the rebuilt hold-out or any targeted set differs from its pinned hash.

## 12. v1.2: pages of small sites, and what the evaluation sets are now

Sections 1 to 11 still hold: the three splits and the sign-in additions of v1.1 are byte-identical.
v1.2 adds training rows next to them and changes the role of one evaluation set. Numbers come from
`reports/train_additions_v12.json`, `reports/holdout_v12.json` and `data/SOURCES.md`, all written by
`phishguard data`.

### 12.1 New sources

| Source | Used for | Licence or terms |
|---|---|---|
| Common Crawl URL index, crawl `CC-MAIN-2026-47` (November 2026) again: 1,400 index blocks chosen at random, none of them a random block of v1.1 or a neighbour of one, and 193 blocks that hold internationalised names; result bundled in `bundled/` | legitimate pages of small sites and of sites with internationalised names, for training | Common Crawl Terms of Use |
| Common Crawl URL index, crawl `CC-MAIN-2026-43` (October 2026): 700 index blocks chosen at random and 189 that hold internationalised names; result bundled | legitimate pages for the fresh hold-out of v1.2 and for the internationalised-name test set | Common Crawl Terms of Use |
| Phishing.Database, same commit `12a20bf8`, the newer file `phishing-links-ACTIVE/phishing-links-ACTIVE1.txt` (58,809 links) | phishing for the fresh hold-out of v1.2, on domains that the older file does not list | MIT |
| GDELT daily event files of 2026-07-14 and 2026-11-10 | legitimate news URLs for the fresh hold-out of v1.2 | GDELT terms: unrestricted use with citation |

The older Phishing.Database file (789,054 links, section 11.1) now also gives phishing for training.
It was last changed on 22 December 2025; the commit that pins it is of 2 October 2026.

### 12.2 Long-tail training additions: 34,980 rows

The problem they address: v1.0 and v1.1 learned "legitimate" from famous sites, a few thousand
mixed pages and news articles. Of 6,111 home pages of ordinary crawled sites, model 1.1 flagged
4.35% where its threshold promised 1% (`docs/EVALUATION.md` 11.4).

| Part | Rows | Rule |
|---|---:|---|
| legitimate home pages | 17,051 | one per registered domain, the main host if the crawl has it; only sites with at least 5 crawled pages in their index block (the rule of the hold-outs). Every eligible site of the pool is taken |
| legitimate other pages | 4,067 | one per registered domain, from sites whose home page is not in the set (30,580 to choose from) |
| legitimate home pages on other hosts of the chosen sites (`shop.example.de`) | 1,370 | at most 3 per site, on 902 sites (1,983 to choose from); decision D-073 |
| legitimate home pages of sites with internationalised names | 125 | see below (2,333 to choose from) |
| phishing, bare | 9,367 | older Phishing.Database file, at most 3 per site (74,803 to choose from) |
| phishing, with a path or query | 3,000 | the same (217,992 to choose from) |
| **added to training** (`data/processed/train_additions_v12.csv`) | **34,980** | 33,166 registered domains |

- The first, second, fifth and sixth lines are in the mix of the validation split: 36.93% phishing,
  75.74% of the phishing and 80.74% of the legitimate URLs bare. The third and fourth come on top.
- New registered domains only. Excluded are the 209,635 registered domains of the three splits, the
  sign-in additions, both hold-outs, the five targeted sets and the challenge set (tests hold the
  real file against each of them). No legitimate row sits on one of the 238,294 registered domains
  that either Phishing.Database file lists, or on a host where anyone can publish.
- The pool: 154,258 index lines of pages that the crawler fetched with HTTP 200 (random blocks) and
  27,400 from blocks that hold internationalised names. Nothing in this project fetched a page.
- The legitimate pages are the long tail: 2.8% of the 21,118 crawled rows are on a registered domain
  of the Tranco top 1M and 0.4% on one of the top 100,000. 133 different endings (`.com` 47.1%,
  `.org` 5.4%, `.de` 4.3%); 89.3% `https`; 41.4% with `www.`.
- The phishing rows: 366 different endings (`.com` 41.5%, `.top` 6.4%, `.xyz` 3.9%), 31.9% with a
  subdomain, 0.5% on an IP address, 0.28% on a user-content platform.
- The training data grows from 192,679 to 227,659 rows (18.2%); its phishing share goes from 37.50%
  to 37.17%.

**Internationalised names.** Before v1.2 the training data held 100 phishing URLs on sites with an
internationalised name (`xn--...`) and one legitimate URL. A name in another alphabet was close to
proof of phishing; model 1.1 flags 432 of 437 real home pages with such names. The additions bring
58 more phishing URLs on such sites and, without any special rule, 32 legitimate ones. 125 home
pages from the guided blocks level the count: 158 against 158. A candidate must be the home page of
the site itself, on a site with at least 5 crawled pages; names that mix two alphabets in one label
and names that read as a brand are never taken, and no ending gives more than an eighth. Among the
157 legitimate rows: 64 accented Latin, 62 East Asian, 26 Cyrillic, 4 Hebrew, 1 South-East Asian.
Equal counts are a choice, not a measured base rate.

### 12.3 Shortcut check for the long-tail additions

Criteria were fixed in the Phase B plan before the check was run; one was changed afterwards and
that is said below.

(a) The one-line rules of section 5, scored on the training data without and with the additions. No
rule may gain more than one point of accuracy.

| Rule | Before | With the additions | Change |
|---|---:|---:|---:|
| scheme is https | 80.87% | 78.54% | -2.33 |
| host starts with `www.` | 80.23% | 76.51% | -3.72 |
| no slash at all after the host | 72.46% | 62.64% | -9.82 |
| matches `https://www.<host>` exactly | 86.43% | 78.16% | -8.27 |
| no path, query or fragment | 62.00% | 61.94% | -0.06 |
| host is the registered domain only | 79.65% | 78.10% | -1.56 |
| URL is at most 36 characters long | 65.03% | 64.64% | -0.39 |

Passed: every rule loses accuracy. The crawled pages are written the way sites write themselves
(with a trailing slash, often without `www.`), not the way the main dataset wrote famous sites.

(b) Depth must not become a class signal. Share of bare URLs per class of the training data:
legitimate 79.71% before and 80.08% with the additions; phishing 67.65% and 68.83%. The difference
between the classes goes from 12.07 to 11.25 points; the limit is that it may not grow by more than
one point. Passed. **As first planned the limit was on the move of each class by itself (at most one
point), and by that wording this part fails: the phishing class moves by 1.18 points.** The reason
is that the additions are in the mix of validation, and the training data holds fewer bare phishing
URLs than the validation split (67.65% against 75.74%). The move is towards the other class, and the
rule "no path, query or fragment" in table (a) does not gain. Decision D-074.

(c) The classes of the additions may not be told apart by how a source writes its URLs. Letters
outside ASCII in the host: no row of either class. An explicit port: 0.03% of the legitimate and
0.43% of the phishing rows, balanced accuracy 50.2% (limit 55%). Passed.

### 12.4 The evaluation sets of v1.2

| Set | Role in v1.2 |
|---|---|
| `data/processed/holdout.csv` (the fresh hold-out of v1.1, section 11.5) | **validation data now**: the "long-tail validation set". v1.1 scored it and read its errors, so it can no longer be a first look (D-068). It is not trained on |
| `data/processed/holdout_v12.csv`, 12,000 rows on 11,298 registered domains | the fresh hold-out of v1.2: same recipe, other sources (section 12.1). Scored by model 1.1 for the baseline and by model 1.2 once, at the end |
| `tests/fixtures/legit_idn.csv`, 437 rows | real home pages of sites with internationalised names (October crawl), read one by one |
| `tests/fixtures/blogspot_country.csv`, 40 rows | invented phishing-style URLs on Blogspot country domains |

Composition and baseline numbers: `docs/EVALUATION.md` section 14.

### 12.5 Limits of the v1.2 data

- The legitimate labels of crawled pages are presumed, as in section 11.5.
- No legitimate page on a user-content platform is added, and almost no phishing on one (0.28%):
  the large platforms are registered domains of the splits already, and the additions take new
  registered domains only.
- The phishing rows come from the same file as the phishing of the long-tail validation set, on
  other registered domains. Recall measured on that set flatters the additions; the validation split
  and the fresh hold-out of v1.2 do not have that tie.
- A host with a subdomain stays rarer among the legitimate additions (4.1% of the crawled rows, plus
  the 1,370 rows on other hosts) than among the phishing additions (31.9%).

### 12.6 Rebuilding in v1.2

`phishguard data` downloads 16 files, about 190 MB (the 13 of section 11.7, the newer phishing file
and two GDELT days), verifies each against its pinned SHA-256, and builds in this order: the three
splits and the reference list; the hold-out of v1.1; the sign-in additions; the hold-out of v1.2,
which avoids the domains of those additions; the long-tail additions, which avoid everything before
them. The crawl index is not read: both crawls are bundled in `bundled/`, with the list of the index
blocks they came from. A test fails if a rebuilt hold-out or a targeted set differs from its pinned
hash.

## 13. v1.3: no new training row, a third hold-out, and a hosting list that is kept by rule

Sections 1 to 12 still hold: the three splits, the sign-in additions of v1.1 and the long-tail
additions of v1.2 are byte-identical, and **the training data of model 1.3 is that of model 1.2**
(227,659 rows). v1.3 changes how some hosts are read (section 13.4), adds evaluation data, and
changes the role of one more evaluation set. Numbers come from `reports/holdout_v13.json` and
`data/SOURCES.md`, written by `phishguard data`, and from `docs/PROGRESS.md`, v1.3, Phases A to C.

### 13.1 New sources

| Source | Used for | Licence or terms |
|---|---|---|
| Common Crawl URL index, crawl `CC-MAIN-2026-39` (September 2026): 800 index blocks chosen at random; result bundled in `bundled/` (87,125 index lines) | legitimate pages for the fresh hold-out of v1.3 | Common Crawl Terms of Use |
| Common Crawl URL index, crawl `CC-MAIN-2026-47` (November 2026) a third time: 2,800 further random blocks (313,613 lines), and crawl `CC-MAIN-2026-34` (August 2026): 1,400 random blocks (155,961 lines); both bundled | a pool for more long-tail training data. **No row of any table comes from them** (section 13.3); they are kept so that the measurement can be repeated | Common Crawl Terms of Use |
| Phishing.Database, same commit `12a20bf8`, the newer file again | phishing for the fresh hold-out of v1.3, on registered domains that no table uses and that the older file does not list (16,559 such links were left after the hold-out of v1.2 took its share) | MIT |
| GDELT daily event files of 2026-04-21, 2026-06-16, 2026-08-18, 2026-09-22, 2026-10-13 and 2026-11-24 | legitimate news URLs for the fresh hold-out of v1.3 | GDELT terms: unrestricted use with citation |

The Phishing.Database repository has no newer snapshot: its last commit is still that of 2 October
2026 (checked on 2026-12-03). The phishing of the third hold-out is therefore a second draw from the
list that the phishing of the second came from, on other registered domains.

### 13.2 The evaluation sets of v1.3

| Set | Role in v1.3 |
|---|---|
| `data/processed/holdout.csv` (hold-out of v1.1, "L") | validation data, as in v1.2: its legitimate rows take part in setting the thresholds |
| `data/processed/holdout_v12.csv` (hold-out of v1.2, "H12") | **validation data now**: model 1.2 scored it and its errors were read. Its 7,568 legitimate rows set the thresholds together with those of L (15,136 URLs, decision D-082); its phishing rows are used for comparing variants, never for a threshold. It is not trained on |
| `data/processed/holdout_v13.csv`, 12,000 rows on 11,367 registered domains, SHA-256 `804facb0...` | the fresh hold-out of v1.3. Scored by model 1.2 for the frozen baseline and by model 1.3 once, at the very end |
| `tests/fixtures/tenant_names.csv`, 80 rows | invented phishing-style addresses on 20 user-content platforms: 40 bare addresses with a name without meaning (two per platform), 20 bare addresses with a tell-tale name, 20 with a page |
| `tests/fixtures/lookalike_unlisted.csv`, 128 rows | invented look-alikes of 41 well-known names that are on no brand list: 28 with a letter of another alphabet, 24 with digits, 20 with a pair of letters, 40 with a typing error, 16 that mix alphabets; half bare, half with a sign-in path |
| the five targeted sets of v1.1 and v1.2, the challenge set | unchanged |

The third hold-out follows the recipe of the first two, so that the three are comparable: 4,432
phishing URLs (3,357 bare, 1,075 with a path or query; at most 3 per site) and 7,568 legitimate ones
(6,111 home pages of crawled sites that show at least 5 crawled pages, 180 other crawled pages, 1,277
news articles), the mix of the validation split. It is stricter in one point: it shares no
registered domain with **any** table that existed before it (the three splits, both sets of
training additions, both earlier hold-outs: 242,801 domains), with a targeted set or the challenge
set, or with the older phishing file (220,041 domains).

What it can and cannot show:

- It is fresh in the sense that matters for the model: no training row comes from the newer phishing
  file or from the September crawl, and no row of it was read before the release was final.
- It is not later in time than the validation data, and a phishing campaign can have domains both
  in H12 and in it.
- A platform that an earlier table or the older phishing file knows cannot occur in it in either
  class. It therefore says little about the hosting list and about tenant names; those are judged
  on the targeted sets and on the newer phishing file (section 13.4).
- Its legitimate labels are presumed, as in sections 11.5 and 12.5.

### 13.3 Why no training row was added

The scope of v1.3 named the false alarms on legitimate hosts with a subdomain and under endings the
model distrusts, and "more crawled pages of exactly those kinds" was the obvious remedy. It was
measured on validation data and not taken (decisions D-085 and D-091):

- Fifteen variants of the November and August pools (23,737 to 104,875 rows, both classes or only
  the legitimate one, with and without a second crawl month) were added to the training data of
  model 1.2. Measured on H12, which shares neither a crawl month nor a phishing file with the
  additions, none catches more phishing at an equal number of false alarms than the unchanged data
  (81.88% at 174 false alarms; the variants reach 79.67% to 81.41%).
- Only legitimate pages on a host with a subdomain (6,662 rows) cut such hosts among H12's false
  alarms from 43 to 18 and cost 2.2 points of that recall: on H12 a bare host with a subdomain that
  is on no platform is phishing 888 times and legitimate 245 times.
- Only legitimate pages under endings the model distrusts (1,533 rows of the November pool) cut the
  flagged legitimate URLs under those endings on L, which shares the crawl month with them, from 78
  to 54, and on H12 from 85 to 84, while 26 fewer phishing URLs are caught there. Under those 29
  endings L and H12 hold 617 legitimate and 3,481 phishing URLs.
- On L every variant with phishing rows looks like progress. L shares the crawl month and the
  phishing file with the pools: a validation set must not share a source with what it sizes.

What the address alone does not show cannot be learned from more addresses. The remaining false
alarms on such hosts are a prior that the data supports, and the lever that is left is the limit on
the threshold (`docs/EVALUATION.md`, section 18).

### 13.4 The hosting list in v1.3

Section 11.4 described a list made by hand, and section 12 added one name that is a platform under
every ending. v1.3 keeps the list current by a rule (`src/phishguard/platforms.py`,
`scripts/find_platforms.py`, decision D-086):

- **Candidate**: a registered domain among the 100,000 most widely used under which a phishing file
  lists at least 5 different hosts (IP addresses aside, `www.` ignored) or at least 30 URLs, and
  which the list does not read as user content.
- Every candidate is **listed**, or **reviewed and recorded as no platform** with its reason
  (`config.PLATFORM_REVIEWED`), or **set aside by rule** as an institution (academic and school
  endings: a compromised university server is not a place where anyone can publish). A test fails
  while a candidate of the older phishing file is none of the three, so running the finder on a
  later phishing file and deciding its candidates is all that keeping the list current takes.
- The rule reads training material only: the older phishing file. The newer file is never read for
  it; it measures the list instead.

Result for the older file: 205 candidates. 186 are **tenant domains**
(`config.USER_CONTENT_TENANT_DOMAINS`): domains that hand out subdomains to their customers, such as
site builders, free hosting, cloud storage and dynamic DNS. Every host under such a domain is user
content, except its main host and its sign-in hosts (`login.`, `account.`, ...), which stay the
company's own (2 of the 8,679 phishing hosts under these domains carry such a label). 5 are listed
as whole domains, one through a single host (`cloudapp.azure.com`), 4 are recorded as reviewed, 9
are institutions. `graph.org` and `telegra.ph`, where pages of many authors sit under one host, were
added by hand: they were seen on H12.

Measured on the newer phishing file: of its 133 registered domains in the top 100,000 with at
least five phishing hosts, the list of v1.2 recognises 104 (8,669 of 9,799 hosts) and the list of
v1.3 127 (9,742 hosts).

Two more things changed in how a host on a platform is read, both without touching a table:

- **The name a tenant chose is not read by the n-grams.** In the text that the character n-grams
  read, `some-blog.blogspot.com` is `*.blogspot.com` (decision D-088). Lengths, counts, sign-in
  words and the look-alike features still read the name. `normalise_url`, which cleans the data and
  finds duplicates, is unchanged: two blogs are still two rows.
- A platform without a training row is known by its flag alone. The three `graph.org` pages of H12
  are recognised as pages on a platform and still score Low (0.30 to 0.38): the training data holds
  no `graph.org` row and one `telegra.ph` row, because a site gives at most three rows.

### 13.5 Limits of the v1.3 data

- Everything of section 12.5.
- The two new targeted sets are invented. They say what the model does with a pattern, not how
  often the pattern occurs: of the 291,816 real rows of the training data, V, L and H12, a
  look-alike spelling made with look-alike characters or mixed alphabets is on 268 phishing and 5
  legitimate ones.
- The tenant domains were found in a phishing file, so the list knows the platforms that phishing
  used until December 2025. A platform that phishing has not used yet is unknown unless the public
  suffix list has it.
- The reference list of widely used names decides what a look-alike can imitate (names of at least
  six letters among the 100,000 most used domains). A name outside it has no look-alike.

### 13.6 Rebuilding in v1.3

`phishguard data` downloads 22 files, about 235 MB (the 16 of section 12.6 and six GDELT days),
verifies each against its pinned SHA-256, and builds in the order of section 12.6, then the
hold-out of v1.3, which avoids everything before it. The crawl index is not read: every crawl read
is bundled in `bundled/`, with the lists of the index blocks it came from. A test fails if a
rebuilt hold-out or a targeted set differs from its pinned hash.

**Both sets of training additions are pinned as well since v1.3** (`config.ADDITIONS_SHA256`,
`config.ADDITIONS_V12_SHA256`; the build stops when a table comes out different). The reason is a
fault that the fresh-copy check of v1.3 found: the 125 internationalised home pages of section 12.2
are chosen after leaving out look-alikes, and the code asked the live brand features which names
those are. v1.3 changed what one of those features means, one of 2,478 candidates dropped out, and
a copy built from scratch chose 70 other pages of the 125 and trained a different, worse model. The
released model 1.3 was trained on the rows of release 1.2, which were on disk. The top-up now asks
what release 1.2 called a look-alike (`longtail.look_alike_for_release_12`), and a build from
scratch gives the tables of sections 11.2 and 12.2 byte for byte (decision D-096).

## 14. v1.4 Phase A hold-out

`data/processed/holdout_v14.csv` has 12,000 rows on 11,632 registered domains and SHA-256
`d68c06c286fdf5fae4f2503787f8b68179e272ea2f490d0f560861f16bf7ab3e`. It contains 4,432 phishing
links, 6,111 Common Crawl home pages, 180 other Common Crawl pages and 1,277 GDELT news URLs. The
requested validation mix was available in full. Every registered domain is absent from the three
splits, both training-additions tables, the three earlier hold-outs, the targeted fixtures and the
challenge set. Each registered domain has one label.

The legitimate pool comes from the November 2026 Common Crawl material bundled for v1.3. News rows
come from the pinned GDELT files already present in the project. Both pinned Phishing.Database files
supply candidate URLs. The result is a same-month, domain-disjoint evaluation set and does not show
performance on a later crawl month. Legitimate labels of crawled pages remain presumed, as in the
earlier hold-outs.

The released v1.3 model was scored once before any v1.4 model or input change. The baseline has
PR-AUC `0.943210`, ROC-AUC `0.953781`, High-risk FPR `1.36099%`, recall `71.3448%`, 3,162 true
positives and 103 false positives. Full metrics and hashes are in `reports/v14_baseline.json`.

**Its role since the audit of 2026-12-22 (D-110): a second opinion.** The rebuild and every count above were
confirmed on Windows. What the paragraphs above do not say: 4,367 of its 4,432 phishing rows are on
registered domains that the older Phishing.Database file names, the file that the phishing of the training
additions came from (0 for the hold-outs of 1.2 and 1.3), and its pages are from the crawl month of all
training pages. It shares no domain with the training data, but it shares the sources.

## 15. v1.4: a later month, a fifth month, and the spent hold-outs as training data

### 15.1 New sources

| Source | What was read | Pinned by |
|---|---|---|
| Common Crawl, crawl CC-MAIN-2026-51 (1 to 14 December 2026) | index lines of 800 random blocks; 85,904 pages after the rules of the earlier snapshots, bundled in `bundled/commoncrawl_CC-MAIN-2026-51_random_pages.csv.gz` | block table `6e58ab92...`, bundled file `ea16fd7b...` |
| Phishing.Database, the newer file at commit `93ad4b2b` (21 December 2026) | the whole file, 60,160 usable links on 24,129 registered domains | `64249a38...` |
| Common Crawl, crawl CC-MAIN-2026-34 (August) | nothing new: the pool that 1.3 bundled, measured and did not use | as in 13.1 |

Only index lines and one public list were downloaded. No page and no listed address was opened.

### 15.2 The December set (`data/processed/holdout_v14_december.csv`)

7,708 rows on 7,688 registered domains, SHA-256 `c6d5e45f...`: 6,111 home pages and 180 other pages of the
December crawl, and 1,417 phishing links (1,073 with nothing after the host, 344 with a path). It avoids
the 265,864 registered domains of every earlier table, hold-out and targeted set and all 220,041 of the
older phishing file.

- **Its size is set by the bare phishing links.** The newer list keeps only 1,073 usable ones after the
  exclusions and the limit per site; the links with a path were taken in the proportion of the validation
  split. The legitimate part has the size of the earlier hold-outs, so it holds 18% phishing, not 37%.
- **There are no news articles in it.** The pinned GDELT days have few unused domains left.
- **228 phishing rows are on domains that the October state of the list does not name.** They are the nearest
  thing to new phishing that the project has. The other 1,189 were known by October, but to no table
  that the model learned from.

### 15.3 The August table (`data/processed/longtail_august.csv`)

6,291 legitimate pages (6,111 home pages, 180 others), SHA-256 `46da9268...`, chosen after both evaluation
sets and avoiding them. With the 7,568 legitimate rows of the hold-out of 1.3 it sets the thresholds. No
training row is a page of August or September.

### 15.4 The spent hold-outs of 1.1 and 1.2 are training data

`holdout.csv` and `holdout_v12.csv`, 12,000 rows each: 6,291 crawled pages (November and October), 1,277
news articles, 4,432 phishing links (of the older and of the newer list). They judged one release each and
set the thresholds of a later one. The training data has five parts now:

| Table | Rows | Legitimate | Phishing |
|---|---:|---:|---:|
| Training split of 1.0 | 190,709 | 118,457 | 72,252 |
| Sign-in additions (1.1) | 1,970 | 1,970 | 0 |
| Small sites and phishing (1.2) | 34,980 | 22,613 | 12,367 |
| Hold-out of 1.1 | 12,000 | 7,568 | 4,432 |
| Hold-out of 1.2 | 12,000 | 7,568 | 4,432 |
| Together | 251,659 | 158,176 | 93,483 |

All of the gain comes from the hold-out of 1.2; that of 1.1 adds nothing measurable (`docs/EVALUATION.md`,
19.5). It was kept because the variant that was judged is the one that is released.

### 15.5 Limits of the v1.4 data

- The labels of crawled pages are presumed, as before: a public crawler fetched the page and none of the
  three phishing files knows its domain.
- One list says what phishing is. The gain on December is a gain on what Phishing.Database collects.
- The interval of a rate has to be drawn by index block. Pages of one block are neighbours in the alphabet,
  often under one ending or one hoster.
- **December is spent.** Its errors have been read. The next release needs a new set before it changes
  anything, and may use this one as validation or training data.

### 15.6 Rebuilding in v1.4

`phishguard data` downloads 23 pinned files (239 MB), and builds the second hold-out, the December set and
the August table last, each against its pinned SHA-256. `scripts\build_crawl_snapshot_v14.py` made the
December snapshot once; a normal build reads the bundled file.

## 16. v1.5: two lists that are new here, sold endings, and three evaluation sets

### 16.1 New sources

| Source | What was taken | Role |
|---|---|---|
| MetaMask `eth-phishing-detect`, commit `50556366` (30 November 2026) | 15,000 of 75,285 unused registered domains, one host each | training |
| The same list, commit `6bfc7ff5` (22 December 2026) | 2,000 domains that the first state does not have | evaluation (M) |
| Warning list of CERT Polska, read on 22 December 2026 (131,075 hosts, 22 June to 22 December) | hosts and day of listing | evaluation (E) and development. **Never training** |
| Common Crawl `CC-MAIN-2026-51`, 800 more index blocks | 85,949 home and other pages | evaluation (E) |
| The same crawl, up to 12 blocks for each sold ending | 8,570 pages | half development, half evaluation (S) |

"First listed in December" means: not on the list between 22 June and 30 November. The list as it was read reaches back no further. CERT Polska
names no licence for the data; the copy in `bundled/` must not be published again. Not used: the OpenPhish feed, whose terms
exclude product development, and the list of JPCERT/CC, which states no licence and ends in September.

### 16.2 The tables

| Table | Rows | SHA-256 |
|---|---:|---|
| `holdout_v15.csv` (E) | 10,723: 4,432 phishing, 6,111 home pages, 180 other pages | `1f9e5b26...` |
| `sold_endings_v15.csv` (S) | 5,141: 3,100 ordinary names, 2,041 phishing names, in two halves by a hash of the name | `8182cbb4...` |
| `metamask_december_v15.csv` (M) | 2,000 phishing | `b2e2d5c6...` |
| `train_additions_v15.csv` | 15,000 phishing | `6fed486e...` |

No registered domain is in two of them or in any older table. Under a sold ending the name that was bought counts (`firm.uk.com`).

*Added with 1.6:* the phishing rows of E are a random sample of 4,432 of the 14,917 usable domains that the list first named in December. This card did not say so (D-126).

### 16.3 Sold endings

124 endings whose operators sell the names under them as domain names, taken from the private section of the Public Suffix List and kept by operator in
`config.SOLD_ENDING_GROUPS`. Free endings (`eu.org`, `pp.ua`) are not among them. The model reads them as endings. **The tables are still split by the
registered domain of the Public Suffix List's public section**, so no row of an older table changed its split.

### 16.4 Limits of the v1.5 data

- The training additions are phishing only, and they are the style of one list: 34% of them are under `.com`, many name wallets.
- They hold few rows under some endings that the model then learned to distrust. The ordinary sites that use such endings are
  hardly in the training data (`docs/EVALUATION.md`, 20.3).
- E, S and M are spent: scored by 1.5 once, and E has been taken apart by ending.

### 16.5 Rebuilding in v1.5

`phishguard data` downloads 25 pinned files (247 MB) and builds the three sets and the additions last, each against its pinned SHA-256. The crawl
pages and the warning list were read once (`scripts\build_crawl_snapshot_v15.py`, `build_certpl_snapshot.py`); a normal build reads the bundled files.

## 17. v1.6: three evaluation sets, and training rows that were collected and not used

### 17.1 New sources

| Source | What was taken | Role in the released model |
|---|---|---|
| Common Crawl `CC-MAIN-2026-43` (October) and `CC-MAIN-2026-51` (December), 1,510 index blocks that cover the 143 endings | 16,002 sites that both crawls know | evaluation (N); the training part is not used |
| The same two crawls, 1,052 more blocks for the 35 endings with most phishing | 13,176 sites | none |
| `CC-MAIN-2026-51`, 800 more random index blocks | 85,514 home and other pages | evaluation (F) |
| Warning list of CERT Polska, as read for 1.5 on 22 December 2026 | 4,432 of the 10,485 December domains that set E had not taken | evaluation (F). **Never training** |
| Phishing.Database, list of active domains, commit `12a20bf8` (2 October 2026), 392,178 lines | 22,538 of 36,055 usable registered domains under the 143 endings | none |

**The training data of 1.6 are those of 1.5** (section 16). "Distrusted" are the 143 endings under which 1.5 called at least 5% of 400 names of ordinary `.com` sites High (`config.DISTRUSTED_ENDINGS`, `reports/v16_endings.md`). No
feature reads that list; it only says where data was collected. In the training data 22,557 phishing domains stand under them and 1,428 ordinary ones.

**What counts as an ordinary site.** Both crawls, eight weeks apart, have seen it, with five pages or more in the two together, and none of the phishing lists used here names it.

### 17.2 The tables

| Table | Rows | SHA-256 |
|---|---:|---|
| `holdout_v16.csv` (F) | 10,723: 4,432 phishing, 6,111 home pages, 180 other pages | `3836dfc5...` |
| `distrusted_endings_v16.csv` (N) | 6,331 ordinary sites: 2,646 for development (127 endings), 3,685 frozen (139 endings, 2,038 of them home pages) | `8c02aa2b...` |
| `lure_names_v16.csv` (L) | 1,500 invented addresses: 300 lure names of five kinds, each alone and with four paths of real ordinary pages | `36a803e6...` |

No registered domain of F or N is in another table. **In N a whole index block has one role.** The crawl index is in alphabetical order, so a split by single names would put a neighbour with the same first
letters on both sides for more than half of the names.

### 17.3 The training rows that were not used

A table of 27,134 rows was built, by a rule for every ending: 4,596 ordinary sites and 22,538 listed phishing domains. The first model of 1.6 was trained with it and not released (D-139).

| Under the 143 endings | Ordinary, with a path | Phishing, with a path |
|---|---:|---:|
| training data of 1.5 and 1.6 | 16% | 16% |
| the table that was not used | **45%** | **0%** |

The crawl gives sites with their pages and the phishing list gives names without pages. Put together, the two lists teach that a path means a harmless page. **Before two sources are joined, compare what their addresses look like, class by class**: share with a path, `www`, scheme, length.
`phishguard data` does not build the table. `scripts/compare_additions_v16.py` builds it when it is missing and shows what it does to a model (`reports/v16_additions.md`).

### 17.4 Limits of the v1.6 sets

- **F holds too few ordinary pages under the 143 endings** (2.5%; E 4.4%). Its random blocks leave out the blocks that were read for N, and N was read where these endings are. Its rate of false alarms is too low for the crawl as a whole (`docs/EVALUATION.md`, 21.6).
- F comes from the same list and month as E of 1.5. It shows new names of a known kind, not a new month.
- The label "ordinary" in N is presumed. A phishing site that lived for eight weeks and that no list names counts as ordinary.
- N holds sites with some history and at least five known pages. It says nothing about a site that opened last week. 45% of its rows are deeper pages, which the model treats more mildly than home pages.
- L is invented. It tests a rule; its shares are not rates of anything on the web.
- F, N and L are spent: scored by the first model of 1.6 and by the released one. About 6,000 December domains of CERT Polska have still not been read by any version.

### 17.5 Rebuilding in v1.6

`phishguard data` downloads 26 pinned files (258 MB; the new one is the list of domains, which only the comparison script reads) and builds F, N and L last, each against its pinned SHA-256. The crawl index was read
once (`scripts\build_crawl_snapshot_v16.py`, `build_crawl_training_v16.py`); a normal build reads the bundled files. A later crawl script should draw its random blocks
from a crawl that no table has read and leave out known domains, not whole blocks: leaving out blocks is what made F too mild.

## 18. v1.7: names that a crawl fetched in July 2026, and set G

### 18.1 New sources

- **Common Crawl, crawl CC-MAIN-2026-30 (July 2026).** Its block table (`cluster.idx`, 103,946,392 bytes, SHA-256 `b73f1413...6fd51`, pinned in `config.py`) and the 30,614 index blocks that can
  hold a name under the 143 distrusted endings (8,121,818,794 bytes, read once in 210 requests by `scripts\build_known_names_v17.py july`). Only index lines were read; the blocks are not kept.
  Kept: every registered domain under these endings with at least one capture answered 200, 1,520,371 names in `bundled/commoncrawl_CC-MAIN-2026-30_fetched_names_v17.txt.gz` (SHA-256 `ce6c70ea...e029`).
  No table takes pages of this crawl. Terms: Common Crawl Terms of Use.
- **Common Crawl's domain-level web graph `cc-main-2026-may-jun-jul`** (crawls CC-MAIN-2026-21, -25 and -30): its list of domains, 878,981,361 bytes, SHA-256 `e9fa4813...a1a4a8`, downloaded once
  into `data/raw/commoncrawl/hyperlinkgraph/`. Its 9,784,114 names under the endings are in `bundled/commoncrawl_cc-main-2026-may-jun-jul_known_names_v17.txt.gz` (SHA-256 `d8edf605...e72052`).
  They were tried for the rule and not taken (D-145): the graph also counts names that pages only link to. A normal build does not read either file.
- **The December crawl again, for set G**: 800 random index blocks drawn from all blocks and 300 random blocks of the 143 endings that no version had read
  (`scripts\build_crawl_snapshot_v17.py`; every block in `bundled/commoncrawl_v17_blocks.csv`). `commoncrawl_CC-MAIN-2026-51_random_pages_v17.csv.gz` holds 88,518 pages,
  `commoncrawl_distrusted_endings_v17.csv.gz` 2,393 sites (at most ten a block). Both pinned in `config.BUNDLED_FILES_V17`.

### 18.2 Set G

`data/processed/holdout_v17.csv`, 13,331 rows, frozen in `holdout_v17.py` (SHA-256 `2e27af71...3e1c`) before any version scored it: 6,053 phishing hosts, one for every registered domain
that CERT Polska first listed between 1 and 22 December 2026 and that no table, set or other list has (the reserve that E and F left); 6,000 ordinary root pages of the random blocks
(280 of them under the endings); 1,278 ordinary home pages of sites under the endings (all that were free: the 300 blocks held 1,290 home pages). No domain is in G twice, and none is in
any table, any set of an earlier release or either snapshot of 1.6. It is evaluation data only. G has been scored by 1.6 once (from its archive) and by 1.7 once.

### 18.3 Limits of the v1.7 data

- **The label "ordinary" in G is presumed**: on no list and in no table. Unlike N, G asks for no second crawl, so it holds young sites too, and a phishing site that no list names counts as ordinary.
- **G's phishing comes from the same list and month as E and F.** It shows new names of a known kind, not a new month. Phishing first listed after 22 December 2026 can be read from January on.
- **The July names say that a crawler fetched a name, not who owned it.** A name that changed hands after July, a broken-into site and a link shortener count as known like any other.
- The July list was read from one crawl; a site that the crawler happened to miss in July counts as unknown. The graph knows six times as many names but cannot tell fetched from linked.

### 18.4 Rebuilding in v1.7

`phishguard data` downloads 26 pinned files and builds G last, against its pinned SHA-256; it reads the bundled lists and never the crawl index or the graph. A fresh copy needs neither the
July block table nor the graph file. Rebuilding the July list itself means reading its 30,614 blocks again (`scripts\build_known_names_v17.py july`, about seven minutes here);
renewing it from a later crawl is a change of the model's rule and needs data that no version has seen.
