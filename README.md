# PhishGuard

[![Version](https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fkr3xxz%2Fphishguard%2Fmain%2Fpyproject.toml&query=%24.project.version&label=version&color=blue)](CHANGELOG.md)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)](#install-and-rebuild-everything)
[![Model: logistic regression with scikit-learn](https://img.shields.io/badge/model-logistic%20regression-F7931E?logo=scikitlearn&logoColor=white)](docs/MODEL_CARD.md)
[![Checks: the URL text only, offline](https://img.shields.io/badge/checks-URL%20text%20only%2C%20offline-2ea44f)](#safety-properties)
[![Web page: Flask](https://img.shields.io/badge/web%20page-Flask-000000?logo=flask&logoColor=white)](#use-it)

PhishGuard reads the text of a web address and says whether it looks like phishing. It returns a
label (`phishing` or `legitimate`), a calibrated probability, a risk level (Low / Medium / High)
and the top reasons in plain English.

It only analyses the characters of the URL. It never opens, resolves or contacts the address, it
uses no API keys and no accounts, and there is no LLM inside: the model is a logistic regression
trained on this machine with scikit-learn. Since version 1.1 it also knows which registered domains
are widely used, from a list that is part of the build; nothing is looked up online.

| First visit | A result (High risk) | A result (Medium risk, dark theme) |
|---|---|---|
| ![The page before a check: a field for the address, four examples and three steps on how it works](docs/images/web_v131_first_visit.png) | ![Result for an address with numbers instead of a name: High risk, 100.0%, five reasons with bars](docs/images/web_v131_high_risk.png) | ![Result for a bare blog address in the dark theme: Medium risk, 67.9%, reasons that point both ways](docs/images/web_v131_medium_risk_dark.png) |

(The local web page as Chrome draws it at a width of 800 pixels, taken with model 1.3. Since 1.5 the page has
one new line, a note when the name of the site raised the level; some numbers and the order of some reasons
differ from the examples below.)

| On a wide screen: first visit | On a wide screen: a result |
|---|---|
| ![The first visit at 1920 pixels in the dark theme: the question on the left, how it works on the right](docs/images/web_v132_wide_first_visit.png) | ![A Medium result at 1920 pixels: the verdict and the meter on the left, the reasons on the right](docs/images/web_v132_wide_result.png) |

(Since version 1.3.2 the page uses the width of a wide window. In a window narrower than 1088
pixels it is the page of the three pictures above.)

## What changed in 1.7

**Fewer ordinary sites are called phishing for the ending of their name, and new phishing is caught as before.** Under 143 endings (`.xyz`, `.top`, `.shop`, `.cn`
and others) 1.6 called about a third of ordinary sites phishing. In 1.7 a name that Common Crawl's web crawl had already fetched in July 2026 is judged as if it ended in
`.com`; everything else about the address still counts, and both thresholds are those of 1.6, because you asked to keep "phishing" strict under these endings.

On set G, which no version had seen before 1.7 existed:

| | 1.6 | 1.7 |
|---|---:|---:|
| Ordinary sites under the 143 endings (1,278), called phishing | 33.3% | **21.2%** |
| ... at Medium or High | 80.7% | 50.6% |
| Ordinary pages of all kinds (6,000), called phishing | 3.4% | 2.6% |
| New phishing (6,053 domains that CERT Polska first listed in December), called phishing | 53.6% | **53.6%** |
| ... at Medium or High | 79.6% | 79.6% |

- Only 4 of the 6,053 new phishing domains had been fetched by the crawler in July; 2 of them went from High to Medium.
- The price on older phishing: recall on the test split of 1.0 falls from 70.81% to 70.60%, on validation from 69.85% to 69.48%.
- The list of 1.5 million names is part of the build, like the list of popular domains: nothing is looked up when you check an address. When the rule was used the
  result says so, and no reason then blames the ending.
- A first try with Common Crawl's web graph, which also counts names that pages only link to, was dropped: it knew old phishing names that lists still link to.
- Every count on the fixed sets is that of 1.6, except real sites with a name in another alphabet: 5 of 437 at High instead of 19.

## What changed in 1.6

**The main aim was not reached.** Version 1.6 was to stop calling ordinary sites phishing because of the ending of their name. Under 143 endings
(`.xyz`, `.top`, `.vip`, `.live`, `.online`, `.pro` and others) PhishGuard calls 38% of ordinary pages phishing; under all other endings it is 0.5%.
That was so in 1.5 and is so in 1.6.

A first model of 1.6 seemed to have solved it (45% down to 19% on a new test set). A closer look showed why: in its new training data only ordinary
sites had pages, so it had learned that a page behind the name means "harmless", and the test set, made the same way, rewarded that. A phishing page
with a harmless-looking path would have passed more easily than before. That model was not released. Four repaired mixtures were tried against rules
written down beforehand, and none was good enough. The model of 1.6 is therefore that of 1.5, weight for weight, with one new rule:

- **A harmless-looking page no longer helps a look-alike.** `paypa1.com/news/2026/12/22/garden-show-opens-on-saturday` was Medium in 1.5, although
  `paypa1.com` alone was High. Now such a name is judged by the name, and the result says so. Of 960 invented addresses of this kind 169 got a milder
  level than their bare name in 1.5, and none does in 1.6.
- This closes a door that a forger could use. It is no gain in detection: on 154,138 real addresses both versions give the same level.
- For a letter of another alphabet the reasons now have one sentence instead of two.

## What changed in 1.5

Version 1.5 caught more phishing that was really new. It was judged on 4,432 domains that CERT Polska, the Polish
national response team, first listed in December 2026. None of them is in the training data, and the model takes no row from that list.

- **New phishing: 58% caught, up from 51%**, when both versions raise the same number of false alarms.
  **Most of that gain comes from three endings**: `.casa`, `.pro` and `.digital`. For all other endings it is
  55% against 53%.
- **Sites under endings that are sold as domain names** (`firm.uk.com`, `firm.us.com`) are no longer taken for pages on a hosting
  platform. 1.4 called 87% of the ordinary ones phishing, 1.5 calls 10%.
- **It knows 36 wallets, exchanges and crypto services by name** (`do-ledger.at` is High now) and learns from 15,000 domains
  of MetaMask's public block list.
- **An address with a look-alike spelling is at least Medium**, whatever the rest of it says. This matters when the path of an
  ordinary page follows the name (`vvikipedia.org/news/2026/12/22/story.html`): of 4,200 constructed
  ones 1.4 rated 62% Low, 1.5 rates none Low.
  The two bare look-alikes of `wikipedia.org` that 1.4 rated Low are Medium again.

What it cost, written down instead of repaired:

- **Ordinary sites under `.pro` are often called phishing**: 20 of 59 in the December crawl (1.4: 3 of 59).
- Under the sold endings half of the phishing is caught. 1.4 caught 97%, by calling nearly everything there phishing.
- Three invented fake blogs with a tell-tale name and nothing after the host are Medium instead of High.
- Phishing under a plain `.com`, `.net` or `.org` name is still almost never caught: 6%, 4% and 0% of the December domains.

## What changed in 1.4

- **It learns from 24,000 more addresses**: the test sets of 1.1 and 1.2, which had each judged a release
  and could not judge another. What helps is their recent phishing.
- **The limit on false alarms is set on two months that the model never trained on** (August and
  September). The limit itself is the 1.5% of 1.3.
- **False alarms were measured month by month**, for five months. The rate moves between 1.6% and 2.5%, and
  much of that is chance: pages of one part of the crawl resemble each other.

## What changed in 1.3.1 and 1.3.2

Only the web page. Since 1.3.1 it shows the probability on a meter that is cut where Medium and
High begin, gives every reason a bar for its weight, offers four examples to try, has a light and a
dark theme and moves a little: the meter fills, the reasons arrive in order. It still has no
JavaScript; the motion is CSS, and it is off for readers who asked their system for less of it.

1.3.2 lets the page use a wide window. From 1088 pixels on, the question and "How it works" stand
side by side on the first visit, and a result shows the verdict and the meter on the left and the
reasons on the right, in one card across the screen. On a full-HD screen the whole result of the
example with the shortest reasons is on screen at once; the other examples need 25 to 108 pixels
of scrolling. Narrower windows and phones show the page of 1.3.1, box for box.

The model of both was that of 1.3.

## What changed in 1.3

Version 1.2 read three kinds of address wrongly, and it had one number that had been set by
judgement. Version 1.3 is about those four things. It adds no training data.

- **Platforms it did not know.** The list of places where anyone can publish a page is now kept by a
  rule: a widely used domain under which a phishing list shows many different hosts is a platform,
  unless someone records why it is not. 186 such domains were found this way (site builders, free
  hosting, cloud storage, dynamic DNS). Of the 133 platforms that a second phishing list shows, the
  model now recognises 127; 1.2 recognised 104.
- **Names that tenants choose.** On such a platform the name in front (`some-blog.blogspot.com`) is
  picked by whoever opened the page. The model no longer reads it as if it were the name of a site,
  so an invented, harmless-looking name cannot make an address look safe. Sign-in words, hyphens and
  digits in the name still count.
- **Look-alikes of names that are on no brand list.** `wikipedіa.org` with a Cyrillic letter,
  `b00king.com`, `vvalmart.com`: a name that reads as one of the 100,000 most widely used sites once
  its look-alike characters are undone is called a look-alike, and so is any name that mixes two
  alphabets. The reasons say which trick it is and what the name reads as.
- **The limit on false alarms for small sites** moved from 2% to 1.5%. Not silently: a table shows
  what every value from 1% to 3% means for false alarms and for phishing caught
  ([reports/v13_long_tail_options.md](reports/v13_long_tail_options.md) and section 18.2 of the
  evaluation), and the step follows a rule that was fixed before any 1.3 model existed. Whoever
  prefers 2% changes one number (`LONG_TAIL_FPR` in `config.py`) and retrains.

What 1.1 and 1.2 changed stays: real sign-in pages of well-known sites are not called phishing, a
site is not called phishing because its name is written in another alphabet, and a blog on a
Blogspot country domain is the same blog as on `blogspot.com`. Full list: [CHANGELOG.md](CHANGELOG.md).

## Results in one table

Details, intervals and every other number: [docs/EVALUATION.md](docs/EVALUATION.md), section 22 (sections 1 to 21 for the older versions).
1.7 has the weights of 1.6 and 1.5. It differs from 1.6 only where its rule acts, and 1.6 from 1.5 only in the row marked.

| | 1.6 | 1.7 |
|---|---:|---:|
| **Set G, ordinary sites under the 143 endings that phishing uses most** (1,278), called phishing | 33.3% | **21.2%** |
| Set G, ordinary pages of all kinds (6,000), called phishing | 3.4% | 2.6% |
| **Set G, new phishing** (6,053 domains first listed in December), called phishing / at Medium or High | 53.6% / 79.6% | **53.6%** / 79.6% |
| Set G, phishing under those endings found when one in ten of the ordinary sites there is flagged | 30.1% | 37.5% |
| New phishing of the earlier sets E and F (8,864 domains of December), called phishing / at Medium or High | 57.1% / 81.4% | 57.1% / 81.4% |
| Ordinary pages under the 143 endings (772 drawn at random from three months), called phishing | 37.6% | 19.2% |
| Ordinary pages under all other endings (24,392, the same samples), called phishing | 0.5% | 0.5% |
| Ordinary sites under 139 of the 143 endings that two crawls have seen (3,685), called phishing / at Medium or High | 45.3% / 80.7% | 18.6% / 38.0% |
| Look-alikes and lure names followed by the path of a real ordinary page (960 invented addresses): milder than the bare name | **0** (1.5: 169) | 0 |
| Real sign-in pages of well-known services called phishing (440 URLs) | 9 | 9 |
| Real sites with a name in another alphabet, called phishing (437 home pages) | 19 (4.3%) | 5 (1.1%) |
| Look-alike and brand-trick URLs caught (118) | 118 | 118 |
| Look-alikes of well-known names that are on no brand list, caught (128 invented URLs) | 96 | 96 |
| Phishing-style URLs on hosting platforms caught (78) | 78 | 78 |
| Invented fake blogs with a page or a tell-tale name, caught (30) | 27 | 27 |
| Ordinary sites under endings that are sold (`firm.uk.com`; 1,535), called phishing; phishing there (1,046), caught | 9.8%; 50.2% | 9.8%; 50.2% |
| Hand-made challenge set (76 URLs) | 70 correct | 70 correct |
| Validation: recall / false-positive rate | 69.85% / 0.43% | 69.48% / 0.39% |
| Test split of 1.0 (seventh and eighth use): PR-AUC / recall / false-positive rate | 0.9503 / 70.81% / 0.34% | 0.9506 / 70.60% / 0.25% |
| Speed on a desktop CPU (targets: under 50 ms, over 1,000 per second) | 7.3 ms, 2,932 per second | 7.6 ms, 2,398 per second (on a slower core of the same processor: 13.8 ms, 1,198) |

Read these numbers with six things in mind:

- **Set G judges 1.7; the other rows are spent data.** G was built and frozen before 1.7 existed, then scored once by 1.6 and once by 1.7.
- **Under those endings the ending is still much of the verdict.** One ordinary site in five there is still called phishing (21% on G), against 0.5% elsewhere, and a site that
  came up after July 2026 gets nothing from 1.7. Nearly all new phishing that is caught stands under these endings as well.
- **Expect almost half of new phishing domains to be missed at High**, and one in five to be Low. Many of them are plain names that give nothing away.
- **The row of N overstates the gain**: its sites had to be seen by two crawls, and 78% of them were fetched in July. G asked for no second crawl; its rows are the fair ones.
- The public dataset this is built on has a shortcut: every legitimate URL in it is exactly
  `https://www.<host>`. A model that looks at the raw text scores 0.9996 and learns nothing. Here
  the scheme, `www.`, a lone trailing slash and the fragment are removed first, and real legitimate
  URLs with paths were added. The honest scores are the ones above.
- Numbers of different rows cannot be compared: each set has its own kind of phishing.

## Install and rebuild everything

Requirements: Windows 10 or 11, Python 3.11 or newer (the build used 3.12.10), about 900 MB of
disk, an internet connection for the one-time download of packages and datasets. No GPU.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1
```

That one command creates `.venv`, installs the pinned packages, downloads and verifies the 26
dataset files (258 MB), cleans and splits the data, builds the reference list, the hold-outs, the
training additions and the evaluation sets, trains and saves the model, evaluates it and runs the tests. It stops at
the first failing step with a message and exit code 1. On the build machine (a desktop CPU) a
complete run on a fresh copy took 19 minutes, with 25 of the 26 dataset files already downloaded; expect longer on a laptop. Add `-Full` to also rerun the
six slow side scripts of 1.0 and 1.1 (about 25 more minutes), or `-Only tests` (or `setup`, `data`,
`train`, `evaluate`) to run one step.

The build is deterministic: the fresh copy produced a model file with the same SHA-256
(`fd8f0087...ae1aaf00`), the same eighteen data tables, the same reference list and the same scorecard, byte
for byte. That was checked on one machine. Every table that the model learns from, that sets its thresholds or that judges it is pinned
by its SHA-256, so a build that would use other rows stops instead. On another CPU the numerical libraries
may round differently and the model file may get other bytes; the scorecard then calls it a rebuild of the
same recipe (same data, list and settings), and the tests still pass.

The evaluation step scores the three evaluation sets. With the released model that reproduces the numbers
above. If you change the model, they are no longer a first look, and the scorecard says so
(`reports/v16_holdout_uses.json` keeps the record): build a new set before you trust the result.

If Python is missing: `winget install Python.Python.3.12`, then run the script again.

## Use it

All commands are run from this folder.

**Command line**

```powershell
.venv\Scripts\phishguard.exe check "http://192.168.1.10/paypal/login.php"
```

```text
URL:          http://192.168.1.10/paypal/login.php
Verdict:      PHISHING (High risk)
Probability:  100.0% phishing
Reasons:
  [+] Uses a raw IP address instead of a domain name
  [+] The text 'paypal/login.php' resembles phishing addresses in the training data
  [+] A well-known brand name appears in the path of an unrelated domain
  [+] Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site
  [+] The part after the host uses a wide mix of characters
  ([+] raises the risk, [-] lowers it)
Model 1.6. Analysis of the URL text only; the link was not visited.
```

```powershell
.venv\Scripts\phishguard.exe check "https://github.com/login"
```

```text
URL:          https://github.com/login
Verdict:      LEGITIMATE (Low risk)
Probability:  0.0% phishing
Reasons:
  [-] Contains the sign-in or account word 'login', on a widely used domain, where that is expected
  [-] github.com is a widely used site (top 1,000)
  [-] The text 'github.com/login' resembles legitimate addresses in the training data
  [+] The part after the host uses a wide mix of characters
  [-] The address ends in '.com', an ending that leans towards legitimate sites in the training data
  ([+] raises the risk, [-] lowers it)
Model 1.6. Analysis of the URL text only; the link was not visited.
```

The same words on someone else's page give the opposite answer:

```text
URL:          https://random-verify-acc.github.io/paypal/login
Verdict:      PHISHING (High risk)
Probability:  100.0% phishing
Reasons:
  [+] Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted
  [+] A well-known brand name appears in the path of an unrelated domain
  [+] The part after the host uses a wide mix of characters
  [+] Contains 2 sign-in or account words ('verify', 'login'), on an address that is not known to belong to a widely used site
  [+] The host name contains 2 hyphen(s)
  ([+] raises the risk, [-] lowers it)
Model 1.6. Analysis of the URL text only; the link was not visited.
```

A name in another alphabet is a name, typed either way (`https://сайт.рф/` or
`https://xn--80aswg.xn--p1ai/`):

```text
URL:          https://сайт.рф/
Verdict:      LEGITIMATE (Low risk)
Probability:  9.9% phishing
Reasons:
  [-] The text 'xn--80aswg.xn--p1ai' resembles legitimate addresses in the training data (сайт.рф is sent as xn--80aswg.xn--p1ai; the model compares the text as sent)
  [-] Nothing follows the host name (no path)
  [-] Not hosted on a platform where anyone can publish pages
  [-] The host name is short (7 characters)
  [-] The host name is written in Cyrillic letters ('сайт.рф'), which counts in its favour here
  ([+] raises the risk, [-] lowers it)
Model 1.6. Analysis of the URL text only; the link was not visited.
```

A brand written with one letter of another alphabet is something else:

```text
URL:          https://xn--pypal-4ve.com/signin
Verdict:      PHISHING (High risk)
Probability:  99.9% phishing
Reasons:
  [+] The name 'pаypal' in the host is written with a letter of another alphabet and reads as the well-known brand 'paypal' ('xn--pypal-4ve.com' shows as 'pаypal.com')
  [+] Contains the sign-in or account word 'signin', on an address that is not known to belong to a widely used site
  [+] The part after the host uses a wide mix of characters
  [-] The address ends in '.com', an ending that leans towards legitimate sites in the training data
  [-] The text 'pypal-4ve.com/signin' resembles legitimate addresses in the training data (pаypal.com is sent as xn--pypal-4ve.com; the model compares the text as sent)
  ([+] raises the risk, [-] lowers it)
Model 1.6. Analysis of the URL text only; the link was not visited.
```

A look-alike does not get better by the page behind it. The name alone decides here, the reasons are about the name, and a note says so (new in 1.6):

```text
URL:          https://paypa1.com/news/2026/12/22/garden-show-opens-on-saturday
Verdict:      PHISHING (High risk)
Probability:  99.8% phishing
Note:         Judged by the name of the site alone. The name looks like a lure, and a harmless-looking page behind it does not make it safer.
Reasons:
  [+] The name 'paypa1' in the host is written with a digit in place of a letter and reads as the well-known brand 'paypal'
  [+] The text 'paypa1.com' resembles phishing addresses in the training data
  [-] The address ends in '.com', an ending that leans towards legitimate sites in the training data
  [-] Not hosted on a platform where anyone can publish pages
  [-] Has no subdomain
  ([+] raises the risk, [-] lowers it)
Model 1.6. Analysis of the URL text only; the link was not visited.
```

The same trick with a letter of another alphabet and a name that is on no brand list (new in 1.3):

```text
URL:          https://wikipedіa.org/login
Verdict:      PHISHING (High risk)
Probability:  99.1% phishing
Reasons:
  [+] The name 'wikipedіa' in the host is written with a letter of another alphabet and reads as 'wikipedia', the name of a widely used site ('xn--wikipeda-zhh.org' shows as 'wikipedіa.org')
  [-] The text 'xn--wikipeda-zhh' resembles legitimate addresses in the training data (wikipedіa.org is sent as xn--wikipeda-zhh.org; the model compares the text as sent)
  [+] Contains the sign-in or account word 'login', on an address that is not known to belong to a widely used site
  [-] The address ends in '.org', an ending that leans towards legitimate sites in the training data
  [+] The part after the host uses a wide mix of characters
  ([+] raises the risk, [-] lowers it)
Model 1.6. Analysis of the URL text only; the link was not visited.
```

On a platform where anyone can publish, the name in front is not read as the name of a site. A bare
blog address with a meaningless name is neither waved through nor called phishing (new in 1.3):

```text
URL:          https://qevradul.blogspot.cz/
Verdict:      LEGITIMATE (Medium risk)
Probability:  63.9% phishing
Reasons:
  [+] Hosted on a platform where anyone can publish pages (blogspot.cz, read here as the same address on blogspot.com); its popularity is not counted
  [-] The text '*.blogspot.com' resembles legitimate addresses in the training data (the * stands for the name that the author of the page chose on the platform; the model does not read it)
  [-] The address ends in '.com', an ending that leans towards legitimate sites in the training data
  [+] Has 1 subdomain level(s) in front of the registered domain
  [+] The text 'com' resembles phishing addresses in the training data
  ([+] raises the risk, [-] lowers it)
Model 1.6. Analysis of the URL text only; the link was not visited.
```

```powershell
.venv\Scripts\phishguard.exe check "https://www.wikipedia.org/" --json
.venv\Scripts\phishguard.exe batch urls.csv results.csv
```

`batch` reads the column `url` of a CSV file and writes `url, label, probability, risk_level,
reasons, error`. A row that cannot be analysed gets an `error` value and the run continues.

Exit codes: 0 done (whatever the verdict), 1 the input could not be analysed, 2 the model or its
reference list is missing or does not match its recorded hash.

**Python**

```python
from phishguard.predict import predict

result = predict("https://paypal.com.secure-login.xyz/")
result.label          # "phishing"
result.probability    # 0.9999997...
result.risk_level     # "High"
result.reasons        # [{"text": "...", "direction": "increases", "weight": 3.854}, ...]
result.error          # None; a message when the input cannot be analysed
```

`predict_many(urls)` is much faster for many URLs.

**Web page**

```powershell
.venv\Scripts\phishguard.exe web
```

Then open http://127.0.0.1:5000 (`web --port 8080` for another port). The server listens on this
computer only. Paste an address or try one of the four examples. The result is a card with the
level in words and an icon of its own, the probability on a meter that is cut at the two thresholds
of the model, and the reasons, strongest first, each with a bar: to the right it raises the risk, to
the left it lowers it. In a wide window the verdict and the reasons stand side by side. The page
follows the light or dark theme of the system and its setting for less motion. `POST /api/check`
with `{"url": "..."}` returns the same result as JSON (limit 2,048 characters).

## What the answer means

| Risk | Probability | Label |
|---|---|---|
| High | 0.85 or more | `phishing`. Of the well-known sites and news pages in the validation data 0.43% reach this level; of ordinary pages crawled in three months of 2026, 1.1% (1.7% in 1.6). **Under the 143 endings that phishing uses most it was 38% in 1.6 and is 19% in 1.7 (21% on set G): there the word still proves less than elsewhere.** |
| Medium | 0.46 to 0.85 | `legitimate`, but look twice. 11 to 26% of phishing URLs sit here, and 3 to 10% of legitimate ones. An address with a look-alike spelling is never below Medium. When the name of the site raised the level, a note says so, and so it does when a name that the July 2026 crawl fetched was not judged by its ending. |
| Low | below 0.46 | `legitimate`. It means nothing suspicious was found in the text, not that the site is safe. Of the new phishing of December 19% is here. |

Reasons are exact: the model is a sum of terms and each reason is one or more of them. Each reason
states one fact. `[+]` raises the risk and `[-]` lowers it; when the model reads a fact the other way
than you would expect, the sentence says so ("Contains 9 hyphen(s), which counts in its favour
here"). A reason such as "github.com is a widely used site" means that many people use that domain.
It does not mean the page is genuine. Where the model reads an address in another spelling than the
one you typed, the reason says so ("сайт.рф is sent as xn--80aswg.xn--p1ai", "blogspot.cz, read
here as the same address on blogspot.com"). On a platform where anyone can publish, a quoted piece
of the address shows `*` in place of the name that the author of the page chose, because the model
does not read that name as text; the sign-in words, hyphens and digits in it are still counted and
named. A look-alike is described by how it was made ("is written with a digit in place of a letter
and reads as ..."). When the name alone decided, the reasons are about the name and not about the page behind it.

## What it gets wrong

Full list with numbers in [docs/MODEL_CARD.md](docs/MODEL_CARD.md).

- **An ordinary site under some endings is still called phishing too often.** 1.7 spares a name that Common Crawl's crawl fetched in July 2026; any other site under `.xyz`, `.top`, `.vip`,
  `.icu` or `.ml` is nearly always called phishing, two times in three under `.live`, `.online` and `.site`, one time in three under `.pro` (`garden-tools.xyz`: 96%, `dental-care.pro`: 86%).
  On set G one ordinary site in five under the 143 endings is at High (1.6: one in three). Phishing uses these endings far more often than the honest sites the model knows.
- **The rule of 1.7 spares names that existed in July 2026, whatever they do now**: a broken-into site, a name bought months ahead for phishing, or an unknown link shortener
  under such an ending is judged without its ending. In set G that was 4 of 6,053 phishing domains; the list also ages, so a site created after July never profits.
- **More than four in ten new phishing domains are not called phishing.** Of 8,864 domains first listed in December 57% are at High,
  24% at Medium and 19% at Low. A plain name under `.com`, `.net` or `.org` is almost never caught (5%, 4%, 1%), because nothing in
  such a text gives it away.
- Small, unknown legitimate sites are still flagged more often than well-known ones: 1.1% of 25,164 random pages
  of 2026 (1.7% in 1.6), about one in ten when the host has a subdomain (54 of 530). About half of these false alarms are the endings above (148 of 282; in 1.6 290 of 424).
- A site with a name in another alphabet is not flagged for its alphabet. It is flagged, like any
  small site, when its ending is one the model distrusts (`.site`, `.xyz`, `.top`, `.online`) and the July crawl did not fetch it (5 of 437 real ones at High, 19 in 1.6).
- A look-alike made by a typing error is recognised only for the 110 names on the brand list
  (`paypall`, `githuub`). For any other name no rule could tell a typing error from an ordinary
  name: of 40 invented ones 10 are caught, by the rest of their address, and an ordinary page behind one can make the verdict milder. A real site
  whose name has a digit that reads as a letter (`shape5`, `i7media`) is called a look-alike.
- **Paths that look like news articles are trusted**, and whoever builds a fake can write one. For look-alikes and for names with sign-in words on free platforms this no longer
  helps (1.6 judges them by the name). For any other name it still does: of 400 new phishing names
  under the endings above 1% are Low by themselves and 21% to 25% with an ordinary path behind them.
- A subdomain that is not a site's main or sign-in address gets no credit for the site's popularity,
  because a URL cannot tell `events.<bank>.com` from a tenant of a hosting platform. 9 of 229 real
  sign-in pages on such subdomains are still called phishing (none of the 211 on main and sign-in
  addresses).
- Phishing that really sits on the main address of a widely used site is mostly missed. That is the
  price of no longer flagging those sites' own sign-in pages.
- Legitimate pages on platforms where anyone can publish (a personal blog on `wordpress.com`, a
  shared document) are mostly flagged, and link shorteners always, because nothing vouches for them.
  A bare address with a meaningless name is High on most platforms and Medium on Blogspot; on a
  platform that the training data knows mainly from legitimate blogs (Tumblr) it is Low.
- The model ages. Two thirds of its phishing data (67%) is from 2020 to 2023, the rest from autumn 2026, and the list
  of widely used domains is from November 2026. Retrain with fresh lists before relying on it.

Use it as a learning aid and a second opinion, not as a replacement for the protection built into
your browser and mail service.

## Safety properties

- No network access at prediction time: tests block every outgoing socket call and name lookup and
  then run the Python API, the CLI and the web API, also in a fresh process. The popularity of a
  domain comes from a file, never from a lookup.
- The only code that can download is in `data.py`: `fetch_url` refuses everything except the 26
  dataset files in `config.py`, each verified against a pinned SHA-256, and `fetch_range` reads
  nothing but the URL index of five pinned Common Crawl crawls (used once per release, by the
  `scripts/build_crawl_snapshot*.py`, to make the bundled snapshots; a normal build never calls it). No URL that is analysed is ever
  fetched.
- The model file is a pickle, which can run code when loaded. Its SHA-256 and that of the reference
  list are stored in `models/metadata.json` and checked before loading; a mismatch gives exit code
  2. This protects against corruption and swapped files, not against someone who can rewrite all
  three files. Only load models you built yourself.
- The web page has no JavaScript, a strict Content-Security-Policy, a CSRF token on the form,
  autoescaped templates, and never turns the analysed address into a link. It loads nothing from
  anywhere else (no font, no image), what moves on it is CSS, and the button of an example sends
  a key, not an address. A run in a real browser recorded every request of the page: all of them
  went to 127.0.0.1.
- `pip-audit` on the 38 pinned packages: no known vulnerabilities (`reports/pip_audit.txt`, checked
  for 1.0; the pinned versions are unchanged).

## Layout

```
README.md, CHANGELOG.md, DECISIONS.md   every design choice is in DECISIONS.md, marked PROPOSED
docs/        PROGRESS.md (plan and review of each phase, final audits), HANDOFF.md,
             DATA_CARD.md, MODEL_CARD.md, EVALUATION.md, the briefs of 1.2 to 1.7, handover/
src/phishguard/
  config.py      paths, seed, limits, data sources, word, brand and platform lists, pinned hashes
  features.py    URL parsing, validation, normalisation, 50 features, look-alike spellings
  idn.py         names in other alphabets: wire spelling, written spelling, alphabet, look-alikes
  hosting.py     platforms where anyone can publish, and the part of a host that a tenant chose
  platforms.py   candidates for that list, found in a phishing file (kept current by a test)
  reputation.py  the list of widely used domains and the rule for when it may count
  data.py        download, verify, clean, split, feature tables, reference list
  crawlindex.py, holdout.py              crawl index lines, the hold-outs of 1.1 to 1.3
  holdout_v14.py, holdout_december.py    the two evaluation sets of 1.4
  holdout_v15.py, additions_v15.py       the three evaluation sets and the training additions of 1.5
  holdout_v16.py, additions_v16.py       the three evaluation sets of 1.6, and training rows that were tried and dropped
  holdout_v17.py, known_names.py         set G of 1.7; the names that the crawl of July 2026 fetched, and the rule of 1.7
  months.py      the August table, rates by crawl month, intervals by index block
  additions.py, longtail.py              the training additions of 1.1 (sign-in pages) and 1.2 (small sites)
  audit.py, reporting.py, plots.py       statistics, markdown reports, figures
  model.py, calibration_v14.py           pipelines, tuning, calibration, thresholds, save / verified load
  evaluate.py    protocol, baselines, error analysis, challenge set
  scorecard.py, scorecard_v12.py to scorecard_v17.py   targeted sets, target tables, hold-out records,
                 the table behind the limit on small sites, paired comparisons
  explain.py     reasons
  predict.py     predict(url) -> Result
  cli.py, web/   command line and Flask app (one page: a template, a stylesheet, an icon; no script)
tests/       2,051 tests; fixtures/: challenge set, seven targeted sets, frozen baselines of 1.0 to 1.2
scripts/     run_all.ps1, reasons_examples.py, benchmark.py, find_platforms.py, rollback_check.py,
             archive_release.py, compare_additions_v16.py, analyze_endings_v16.py, build_known_names_v17.py, score_baseline_v17.py,
             analyses of older releases and one-time builders
bundled/     Common Crawl index snapshots, the names that the crawl of July 2026 fetched under the 143 endings, the list of
             well-known services and the warning list of CERT Polska (inputs of the build)
data/        raw downloads, processed tables, reference list (rebuilt, not committed); SOURCES.md
models/      phishguard_model.joblib and metadata.json; archive/ holds versions 1.0 to 1.7
             (1.2 to 1.7 with their source code, so that they can be run again)
reports/     generated tables and figures; archive/ holds the reports of 1.0 to 1.7
             and, in v1.6_rejected/, those of the model that was not released
```

## Data and credits

| Source | Used for | Licence |
|---|---|---|
| PhiUSIIL Phishing URL Dataset, UCI Machine Learning Repository (id 967). Prasad, A. & Chandra, S. (2024), Computers & Security, 103545, https://doi.org/10.1016/j.cose.2023.103545 | Primary data: `URL` and `label` columns only | CC BY 4.0 |
| Web page phishing detection, Mendeley Data V3. Hannousse, A. & Yahiouche, S. (2021), https://doi.org/10.17632/c2gw7fy2j4.3 | Supplement, both classes: `url` and `status` columns only | CC BY 4.0 |
| The GDELT Project, https://www.gdeltproject.org/ (six daily event exports of 2023, ten of 2026) | 28,686 legitimate news-article URLs for training and validation; 1,277 for each hold-out of 1.1 to 1.3 and for the second one of 1.4 | GDELT terms: unrestricted use with citation |
| Common Crawl, https://commoncrawl.org/ (URL index of the crawls CC-MAIN-2026-51, -47, -43, -39, -34 and -30; the domain-level web graph `cc-main-2026-may-jun-jul`) | The names that the crawl of July 2026 fetched under the 143 endings, the evidence of the rule of 1.7 (the web graph was read for a rule that was not taken). Legitimate sign-in-style URLs and pages of small sites for training; legitimate pages for the hold-outs, for the sites under sold endings and under the endings that phishing uses most, for the August table that limits the thresholds and for the test set of names in other alphabets. Only index lines were read, no page | Common Crawl Terms of Use |
| Tranco list `JZYLY`, https://tranco-list.eu/. Le Pochat, V. et al. (2019), NDSS, https://doi.org/10.14722/ndss.2019.23386 | The 100,000 most widely used registered domains | Free of charge with citation; contains data under CC BY-NC 4.0 and CC BY-SA 4.0, so it is downloaded by the build and not shipped |
| Phishing.Database (commits `12a20bf8` and `93ad4b2b`), two of its files of active phishing links and one of active domains | The older file of links: phishing for training, for the hold-out of 1.1 and mostly for the second one of 1.4, and the platforms of the hosting list. The newer file: phishing for the hold-outs of 1.2 and 1.3 and for the December set, on domains the older file does not list, and the check of the hosting list. The list of domains: read by the comparison script of 1.6 only, no training row | MIT |
| MetaMask `eth-phishing-detect` (commits `50556366` and `6bfc7ff5`) | 15,000 phishing domains for training (state of 30 November); 2,000 domains added in December for evaluation | DBAD 1.2: free use, copying and change, no outright resale |
| CERT Polska, warning list, https://cert.pl/en/warning-list/ (as read on 22 December 2026) | Phishing for the sets that decide on 1.5, on 1.6 and on 1.7. Never training data | Published for use as a block list; no licence is named for the data, so this copy is not to be published again |
| Apple `password-manager-resources` (commit `d2174060`) | Change-password URLs of well-known sites, for training and the sign-in test set | MIT |
| Public Suffix List snapshot bundled with tldextract | Splitting host names into domain and suffix; platforms where anyone can publish | MPL 2.0 |

Exact download URLs, dates, sizes and SHA-256 hashes: `data/SOURCES.md` (written by `phishguard
data`). Why each source is there: [docs/DATA_CARD.md](docs/DATA_CARD.md).

## Verification status

Reported only as PASS, FAIL or NOT VERIFIED. The full tables for every exit criterion of every
phase are in [docs/PROGRESS.md](docs/PROGRESS.md).

| Check | Status |
|---|---|
| `phishguard check` on `github.com/login`, `accounts.google.com/signin`, `www.paypal.com/signin` -> `legitimate`, Low risk, each with a popularity reason | PASS |
| `paypal.com.secure-login.xyz/signin`, `paypa1.com/login`, `random-verify-acc.github.io/paypal/login`, `192.168.1.10/paypal/login.php` -> `phishing`, High risk; `www.wikipedia.org/` -> `legitimate` | PASS |
| `xn--80aswg.xn--p1ai/` (a plain Cyrillic name) is not High and no reason calls it a look-alike; the same for `сайт.рф/` | PASS (Low, 9.9%) |
| `xn--pypal-4ve.com/signin` -> High, and no reason calls it "one typing error away" | PASS (99.9%; the bare address 98.7%) |
| `secure-update-acc.blogspot.cz/login` -> High, with the user-content-platform reason naming `blogspot.cz` | PASS |
| `qevradul.blogspot.cz/` (a bare blog address with a meaningless name) is not Low, and no reason quotes the blog's name | PASS (Medium, 63.9%) |
| `graph.org/Kundenservice-12-03` -> the reasons name the user-content platform | PASS (High, 96.9%) |
| A look-alike of a name on no brand list, written with one Cyrillic letter, is High with a look-alike reason | PASS with a sign-in path (`wikipedіa.org/login`, 99.1%) and for 13 of 14 bare names (`wikipedіa.org` is Medium, 71.6%; 1.4: Low). An ordinary page behind the name changes nothing since 1.6 |
| ... and so is one made by a single typing error, with a sign-in path | **FAIL** (`wikipedai.org/login` is Low, 34.6%, and has no look-alike reason; of all 40 invented typing errors 10 are High) |
| 1. Set G, ordinary sites under the 143 endings: at High at least 10 points below 1.6 | PASS (21.21% against 33.33%) |
| 2. ... at Medium or High not above 1.6 | PASS (50.55% against 80.67%) |
| 3. Set G, ordinary root pages: at High not above 1.6 | PASS (2.65% against 3.37%) |
| 4. Set G, phishing: at High and at Medium or High at most 1.0 point below 1.6 | PASS (53.59% against 53.63%; 79.55% against 79.56%) |
| 5. Set G, phishing under the 143 endings: at High at most 1.0 point below 1.6 | PASS (75.82% against 75.87%) |
| 6. Test split of 1.0: recall at most 0.5 points below 1.6 | PASS (70.60% against 70.81%) |
| 7. Older phishing of other lists (23,186): at High at most 0.5 points below 1.6 | PASS (73.75% against 73.81%) |
| 8. Validation recall at most 1.0 point below 1.6 | PASS (69.48% against 69.85%) |
| 9. Look-alikes, lure names and the fixed sets: no count worse than 1.6 | PASS (only the real sites with a name in another alphabet changed, for the better) |
| 10. Speed | PASS (the line on speed below) |
| 11. Everything pinned, the suite passes, a fresh copy gives the same model, 1.2 to 1.6 can be put back | PASS (the lines on tests, rebuild and archive below) |
| 12. The result says when the rule applied, and then no reason blames the ending | PASS (796 of 796 addresses of set G that the rule changed) |
| Set G was built and frozen before 1.7 existed, scored by 1.6 from its archive once, and by 1.7 once | PASS (`reports/v17_holdout_uses.json` holds one use) |
| Limit of 1.3: validation recall at least 74.35% | **FAIL** (69.48%; 1.6: 69.85%) |
| Limit of 1.3: at least 116 of the 128 look-alikes of unlisted names caught | **FAIL** (96, as in 1.6) |
| Limit of 1.3: at least 29 of 30 fake blogs with a page or a tell-tale name caught | **FAIL** (27, as in 1.6) |
| Nothing that feeds the model changed after its evaluation | PASS (a test recomputes the recipe) |
| All tests pass, including the regression tests on the targeted sets | PASS (2,051 tests, none skipped) |
| `scripts\run_all.ps1` rebuilds everything on a fresh copy with the same model hash and scorecard | PASS (one uninterrupted run of a fresh copy, 19 minutes, exit 0: the model, nineteen tables, the reference list, the scorecard, the record of G and every report but those of run times identical by SHA-256; its own suite: 2,012 passed and 39 skipped, because a copy has no archive, no older models, not the block table of a bundled snapshot and not the table that was tried and dropped) |
| Releases 1.2 to 1.6 can be run again from the archive | PASS (`scripts\rollback_check.py`: 12,000, 7,708, 10,723, 18,554 and 13,331 frozen verdicts reproduced, all of them; 1.7 is archived with its source) |
| Training in under ten minutes | PASS (348 s next to other work; 222 s in the copy) |
| Speed: under 50 ms per URL, over 1,000 URLs per second in batch | PASS (7.6 ms and 2,398 per second on a performance core, 13.8 ms and 1,198 on an efficiency core of the same desktop processor, pinned to one core each with the machine quiet. The lookup of the rule costs about a fifth of the batch rate on the performance core (1.6: 2,932); the efficiency core keeps a small margin) |
| No API keys, no LLM, no network access at prediction time | PASS (tests) |
| Web app runs locally and shows a result card with reasons | PASS (tests; the page is that of 1.3.2 with one new line, a note: a raised level since 1.5, a name judged alone since 1.6, a name not judged by its ending since 1.7. With model 1.7 it was looked at in Chrome 159 without a window, on a port of its own, in 36 states: light and dark, 375 to 3440 pixels wide, the four examples, an input that cannot be analysed, an address of 1,995 characters, less motion, forced colours, print, and a name that the July crawl fetched. No error of the browser; every request went to 127.0.0.1. The note of 1.7 was looked at in two pictures, 1920 pixels dark and a phone light; not seen by a person) |
| Web page of 1.3.2: a wide window is used (at least 90% of its width at 1920 and 2000 pixels) | PASS (browser: 92.0% at 1100 and 1280 pixels, 92.6% at 1920, 92.8% at 2000, where 1.3.1 used 35.2%; 60.8% at 3440, where the page has stopped growing; nothing overlaps, no line is longer than in 1.3.1) |
| Web page of 1.3.2: nothing changes in a window narrower than 1088 pixels | PASS (browser: 748 boxes on 16 pages at 375, 800, 1000 and 1080 pixels compared with 1.3.1, none moved by more than a tenth of a pixel; the three pictures at 800 pixels came out identical byte for byte) |
| Web page of 1.3.1: text at least 4.5 to 1 against what it stands on and marks at least 3 to 1, in both themes; every animation plays once, and none with less motion | PASS (tests measure the colours: least 5.15 and 3.07; in the browser 24 animations 0.2 s after a check and none 3.5 s later, none at all with less motion) |
| Web page of 1.3.1: after a check the verdict has the focus, nothing scrolls, and two steps back with the keyboard reach the field | PASS (in the browser, at both widths) |

### Manual checklist (NOT VERIFIED here)

- [ ] Ask someone non-technical whether the reasons are clear. The sentences were checked for truth
      and for contradictions, not for how they read to a newcomer. The new ones of 1.3 can stand
      next to each other in a way that needs a second look: "reads as 'walmart', the name of a
      widely used site" and, two lines down, "the text 'wa1mart' resembles legitimate addresses".
- [ ] Check a sample of the crawled pages that count as legitimate. Their labels are presumed (a
      public crawler fetched them and no phishing list used here knows them).
- [ ] Open the web page in your own browsers (Edge, Chrome, Firefox, Safari) and on a real phone: the
      card, the meter and the reasons should be readable, the motion calm, and the address must not
      be clickable. The page was checked in one browser only (Chrome 158 without a window, driven
      by `scratch/tools/v131_shots.mjs`). The user looked at 1.3.1 on a real screen (dark theme,
      a window of 2000 pixels) and asked for the wide layout; 1.3.2 has not been looked at by a
      person yet. Where a browser cannot animate the width of an SVG shape, the meter and the bars
      should simply be there; where it knows no container queries, four examples that do not fit
      in one row stand three and one instead of two and two.
- [ ] Try it with a screen reader: after a check it should start at the verdict. The level is given
      in words and in the title of the page, the thresholds of the meter in a sentence.
- [ ] Switch the system to high contrast and to less motion: both were only emulated in Chrome.
- [ ] Run `scripts\benchmark.py` on a laptop: the targets are under 50 ms per URL and over 1,000 URLs
      per second; they were measured on a desktop CPU only.
- [ ] Run `scripts\run_all.ps1 -Full` in one go (its six side scripts belong to 1.0 and 1.1 and were
      not rerun for 1.3 to 1.6).
- [ ] Rebuild on a second machine. On the build machine the model file comes out identical; whether
      another CPU gives the same bytes, and that the hold-out record then notes a rebuild instead
      of a second model, is covered by unit tests only.
- [ ] Python 3.11 (the build used 3.12.10 only).
