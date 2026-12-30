"""Plain-English reasons for each prediction.

The final model is a logistic regression, so the log-odds of phishing are a plain sum: one term per
input (coefficient x value) plus a constant. This module reads those terms back: per input, per
block (numeric features, top-level domain, character n-grams) and per URL as sentences.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import numpy as np
import pandas as pd

from phishguard import config, features, hosting, idn, reputation
from phishguard.features import FEATURE_NAMES, FEATURE_SPECS, POPULARITY_FEATURES, SPEC_BY_NAME
from phishguard.model import TrainedModel


@dataclass(frozen=True)
class LinearView:
    """The fitted logistic regression with every coefficient mapped back to what it stands for."""

    coefficients: np.ndarray  # one per model input, in the column order of the pipeline
    intercept: float
    numeric: slice  # the numeric features this model was fitted with
    numeric_names: tuple[str, ...]  # their names, in column order (a v1.0 model has 45, v1.1 has 50)
    tld: slice  # one column per top-level-domain category
    ngrams: slice  # one column per character n-gram
    tld_names: tuple[str, ...]  # category of each tld column ("com", "xyz", "infrequent_sklearn", ...)
    ngram_names: np.ndarray  # n-gram text of each n-gram column
    ngram_range: tuple[int, int]  # shortest and longest n-gram of the vectoriser


_VIEWS: dict[int, LinearView] = {}


def linear_view(trained: TrainedModel) -> LinearView:
    """Build (once per loaded model) the mapping from coefficients to features."""
    key = id(trained.pipeline)
    if key not in _VIEWS:
        columns = trained.pipeline.named_steps["columns"]
        classifier = trained.pipeline.named_steps["model"]
        encoder = columns.named_transformers_["tld"]
        vectoriser = columns.named_transformers_["ngrams"]
        prefix = len("tld_")
        _VIEWS.clear()  # one model at a time is enough; avoids keeping old vocabularies alive
        _VIEWS[key] = LinearView(
            coefficients=classifier.coef_.ravel(),
            intercept=float(classifier.intercept_[0]),
            numeric=columns.output_indices_["num"],
            numeric_names=tuple(next(names for name, _, names in columns.transformers_ if name == "num")),
            tld=columns.output_indices_["tld"],
            ngrams=columns.output_indices_["ngrams"],
            tld_names=tuple(name[prefix:] for name in encoder.get_feature_names_out(["tld"])),
            ngram_names=vectoriser.get_feature_names_out(),
            ngram_range=tuple(vectoriser.ngram_range),
        )
    return _VIEWS[key]


def transformed(trained: TrainedModel, frame: pd.DataFrame):
    """Model inputs of every row (sparse matrix): scaled numeric block, one-hot tld, TF-IDF n-grams."""
    return trained.pipeline.named_steps["columns"].transform(frame).tocsr()


def block_importance(trained: TrainedModel, frame: pd.DataFrame) -> list[dict]:
    """Global importance on ``frame``: mean absolute contribution to the log-odds.

    Each numeric feature is listed on its own; the top-level-domain columns and the n-gram columns
    are each summed into one net contribution per URL first, so the three kinds are comparable.
    Sorted with the most important first.
    """
    view = linear_view(trained)
    matrix = transformed(trained, frame)
    numeric = np.abs(matrix[:, view.numeric].toarray() * view.coefficients[view.numeric]).mean(axis=0)
    rows = [
        {"name": name, "group": SPEC_BY_NAME[name].group, "description": SPEC_BY_NAME[name].description,
         "mean_abs_contribution": float(value)}
        for name, value in zip(view.numeric_names, numeric, strict=True)
    ]
    for name, block, description in (
        ("top-level domain", view.tld, "The ending of the domain name (.com, .xyz, ...), one weight per ending"),
        ("character n-grams", view.ngrams, "All 3-5 character fragments of the normalised URL together"),
    ):
        net = matrix[:, block] @ view.coefficients[block]
        rows.append({"name": name, "group": "block", "description": description,
                     "mean_abs_contribution": float(np.abs(net).mean())})
    return sorted(rows, key=lambda row: -row["mean_abs_contribution"])


def top_coefficients(trained: TrainedModel, block: str, count: int = 15) -> dict[str, list[dict]]:
    """Largest positive (raise risk) and negative (lower risk) coefficients of the tld or n-gram block."""
    view = linear_view(trained)
    names = view.tld_names if block == "tld" else view.ngram_names
    values = view.coefficients[view.tld if block == "tld" else view.ngrams]
    order = np.argsort(values)

    def rows(indices) -> list[dict]:
        return [{"name": str(names[index]), "coefficient": float(values[index])} for index in indices]

    return {"raise": rows(order[::-1][:count]), "lower": rows(order[:count])}


# --------------------------------------------------------------------------------------------------
# Per-URL contributions
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Contributions:
    """Every term of the model's decision value (log-odds before calibration) for one URL."""

    text: str  # lower-cased normalised URL: the text the n-grams were read from
    logit: float  # intercept + numeric + tld_weight + ngram_total
    intercept: float
    numeric: dict[str, float]  # one term per numeric feature
    signs: dict[str, int]  # +1 when the feature is above its training average, -1 when below
    tld: str
    tld_weight: float
    ngram_total: float
    characters: np.ndarray  # the n-gram terms spread over the characters of ``text``
    unplaced: float  # n-gram weight that could not be located in the text (0 in practice)
    typed: str = ""  # the URL as it was given, when the table has it (``text`` is how the model reads it)


def _character_scores(text: str, weights: dict[str, float], ngram_range: tuple[int, int]) -> tuple[np.ndarray, float]:
    """Spread each n-gram's weight evenly over the characters it covers.

    scikit-learn's ``char_wb`` analyser pads the text with one space on each side; an n-gram that
    occurs several times shares its weight between the occurrences. Padding receives nothing, so
    the scores add up to the summed n-gram weights. ``weights`` maps each n-gram of this URL that
    the model knows to its term.
    """
    padded = f" {text} "
    size = len(padded)
    last = size - 1
    occurrences: dict[str, list[int]] = {}
    for length in range(ngram_range[0], ngram_range[1] + 1):
        for start in range(size - length + 1):
            gram = padded[start : start + length]
            if gram in weights:
                occurrences.setdefault(gram, []).append(start)

    steps = [0.0] * (size + 1)  # difference array: +value where an occurrence starts, -value where it ends
    placed = 0.0
    for gram, starts in occurrences.items():
        share = weights[gram] / len(starts)
        length = len(gram)
        for start in starts:
            first, stop = max(start, 1), min(start + length, last)
            if stop > first:
                value = share / (stop - first)
                steps[first] += value
                steps[stop] -= value
                placed += share
    return np.cumsum(steps)[1:last], sum(weights.values()) - placed


def contributions(trained: TrainedModel, frame: pd.DataFrame) -> list[Contributions]:
    """Split the decision value of every row into its terms. Exact: the terms add up to the logit."""
    view = linear_view(trained)
    matrix = transformed(trained, frame)
    numeric_values = matrix[:, view.numeric].toarray()
    numeric_terms = numeric_values * view.coefficients[view.numeric]
    numeric_signs = np.sign(numeric_values).astype(int)
    texts = frame["url_norm"].str.lower().tolist()
    typed = frame["url"].tolist() if "url" in frame.columns else [""] * len(frame)
    tlds = frame["tld"].tolist()
    tld_start, tld_stop, ngram_start = view.tld.start, view.tld.stop, view.ngrams.start
    results = []
    for row in range(matrix.shape[0]):
        columns = matrix.indices[matrix.indptr[row] : matrix.indptr[row + 1]]
        terms = matrix.data[matrix.indptr[row] : matrix.indptr[row + 1]] * view.coefficients[columns]
        in_tld = (columns >= tld_start) & (columns < tld_stop)
        in_ngrams = columns >= ngram_start
        gram_terms = terms[in_ngrams]
        weights = dict(zip(view.ngram_names[columns[in_ngrams] - ngram_start].tolist(), gram_terms.tolist(), strict=True))
        characters, unplaced = _character_scores(texts[row], weights, view.ngram_range)
        tld_weight, ngram_total = float(terms[in_tld].sum()), float(gram_terms.sum())
        results.append(
            Contributions(
                text=texts[row],
                logit=view.intercept + float(numeric_terms[row].sum()) + tld_weight + ngram_total,
                intercept=view.intercept,
                numeric=dict(zip(view.numeric_names, numeric_terms[row].tolist(), strict=True)),
                signs=dict(zip(view.numeric_names, numeric_signs[row].tolist(), strict=True)),
                tld=tlds[row],
                tld_weight=tld_weight,
                ngram_total=ngram_total,
                characters=characters,
                unplaced=unplaced,
                typed=typed[row],
            )
        )
    return results


def strongest_segment(scores: np.ndarray) -> tuple[int, int, float] | None:
    """Contiguous run of characters with the largest positive sum: ``(start, stop, sum)`` or ``None``."""
    best: tuple[int, int, float] | None = None
    running, start = 0.0, 0
    for index, score in enumerate(scores.tolist()):
        if running <= 0.0:
            running, start = score, index
        else:
            running += score
        if running > 0.0 and (best is None or running > best[2]):
            best = (start, index + 1, running)
    return best


# --------------------------------------------------------------------------------------------------
# Reasons in plain English
# --------------------------------------------------------------------------------------------------

# Red flags a reader must not miss: when one of them fires and raises the risk it is always listed.
# "punycode" is one only for a name that mixes alphabets or imitates Latin letters (v1.2: a name in
# another alphabet is a fact); "non_ascii" was one until v1.1, when it also covered letters in the host.
PRIORITY_TOPICS: frozenset[str] = frozenset(
    {"ip_host", "at_sign", "brand", "brand_path", "punycode", "shortener", "embedded_http", "double_slash", "email"}
)
_SEGMENT_DISPLAY_LENGTH = 40

# Features that describe the same aspect of a URL are reported as one reason.
_TOPICS: dict[str, tuple[str, ...]] = {}
for _spec in FEATURE_SPECS:
    _TOPICS[_spec.topic] = (*_TOPICS.get(_spec.topic, ()), _spec.name)


def _number(value: float) -> str:
    return str(int(round(value))) if abs(value - round(value)) < 1e-9 else f"{value:.2f}"


@dataclass(frozen=True)
class Wording:
    """One reason as a sentence, together with how a reader takes it."""

    text: str
    expects: int | None  # +1: the bare fact reads as a warning sign, -1: as reassuring, None: the sentence names its direction itself
    explicit: bool  # True when the sentence says in words which way the model reads the fact


# What is added to a fact that the model reads against the reader's expectation. Reason and arrow can
# then never contradict each other, whatever a retrained model learns.
_COUNTS_AS_PHISHING = ", which counts as a sign of phishing here"
_COUNTS_IN_FAVOUR = ", which counts in its favour here"


def _agree(fact: str, expects: int, direction: int | None, note: str = "") -> Wording:
    """Word a fact for the direction of its effect (+1 raises the risk, -1 lowers it).

    When the reader's expectation and the model agree, the fact stands alone (with its judgement
    ``note`` if it is a warning). When they disagree, the sentence says which way the model reads
    it. ``direction=None`` asks for the bare fact as the reader expects it.
    """
    if direction is None:
        direction = expects
    if expects == direction:
        return Wording(fact + (note if direction > 0 else ""), expects, False)
    return Wording(fact + (_COUNTS_AS_PHISHING if direction > 0 else _COUNTS_IN_FAVOUR), expects, True)


def _feature_wording(name: str, value: float, sign: int, direction: int | None) -> Wording:
    spec = SPEC_BY_NAME[name]
    if value == 0 and spec.zero:
        template, expects, note = spec.zero, -spec.leans, ""
    elif sign > 0:
        template, expects, note = spec.high, spec.leans, spec.note
    else:
        template, expects, note = spec.low, -spec.leans, ""
    return _agree(template.format(value=_number(value), percent=f"{100 * value:.0f}"), expects, direction, note)


def feature_sentence(name: str, value: float, sign: int, direction: int | None = None) -> str:
    """Wording of one feature for its actual value (zero / above average / below average) and for
    the direction of its effect on the risk (+1 raises, -1 lowers)."""
    return _feature_wording(name, value, sign, direction).text


def snap_to_words(text: str, start: int, stop: int, limit: int = 12) -> tuple[int, int]:
    """Widen ``[start, stop)`` so that it does not begin or end in the middle of a word.

    Each side grows over letters and digits up to the next separator, unless that would add more
    than ``limit`` characters, in which case that side is left where it was.
    """
    left = start
    while left > 0 and text[left - 1].isalnum():
        left -= 1
    right = stop
    while right < len(text) and text[right].isalnum():
        right += 1
    return (left if start - left <= limit else start, right if right - stop <= limit else stop)


def _quoted(text: str, start: int, stop: int) -> str:
    segment = text[start:stop]
    return segment if len(segment) <= _SEGMENT_DISPLAY_LENGTH else segment[: _SEGMENT_DISPLAY_LENGTH - 3] + "..."


def _sent_as(host: str) -> tuple[str, str] | None:
    """``(written, sent)`` for a host whose wire spelling differs from the way it is written, else None."""
    if "xn--" not in host:
        return None
    written = idn.to_shown(host)
    return (written, host) if written != host else None


def quote_sentence(text: str, start: int, stop: int, kind: str) -> str:
    """The reason that quotes a piece of the address which the n-grams read as ``kind`` ("phishing"
    or "legitimate"). The n-grams read the address as it is sent; when the quoted piece lies in a
    host that is written in another alphabet, the sentence adds how that host is written."""
    sentence = f"The text '{_quoted(text, start, stop)}' resembles {kind} addresses in the training data"
    host = features.parse_url(text).host
    at = text.find(host) if host else -1
    spelling = _sent_as(host) if at != -1 and start < at + len(host) and stop > at else None
    if spelling:
        sentence += f" ({spelling[0]} is sent as {spelling[1]}; the model compares the text as sent)"
    if at != -1 and host.startswith(features.TENANT_MASK + ".") and start <= at < stop:
        sentence += _MARK_NOTE  # v1.3: on a platform the n-grams do not read the name that the tenant chose
    return sentence


_MARK_NOTE = f" (the {features.TENANT_MASK} stands for the name that the author of the page chose on the platform; the model does not read it)"


def ending_sentence(tld: str, direction: int) -> str:
    """The reason for the ending of the address (its public suffix); an ending in another alphabet
    is shown as it is written."""
    side = "phishing" if direction > 0 else "legitimate sites"
    spelling = _sent_as(tld)
    name = f"'.{spelling[0]}' (sent as '.{tld}')" if spelling else f"'.{tld}'"
    return f"The address ends in {name}, an ending that leans towards {side} in the training data"


_ALPHABETS: dict[str, str] = {
    "accented_latin": "with accented letters",
    "cyrillic": "in Cyrillic letters",
    "greek": "in Greek letters",
    "east_asian": "in Chinese, Japanese or Korean characters",
    "arabic": "in Arabic letters",
    "hebrew": "in Hebrew letters",
    "indic": "in an Indic script",
    "southeast_asian": "in a South-East Asian script",
    "caucasian": "in Georgian or Armenian letters",
    "other": "in letters outside the basic Latin alphabet",
}
_LOOK_ALIKE_NOTE = ", which is how look-alike addresses are made"


def _unnamed_wording(direction: int | None) -> Wording:
    """A name in another alphabet that the text does not show: the label of a tenant, in a table
    without the address as it was given (v1.3). The alphabet cannot be named, the fact can."""
    fact = f"The host name is written {_ALPHABETS['other']}"
    if direction is None:
        return Wording(fact, None, False)
    return Wording(fact + (_COUNTS_AS_PHISHING if direction > 0 else _COUNTS_IN_FAVOUR), None, True)


def _sent_and_shown(host: str) -> str:
    """How a host with letters of another alphabet is sent and how it is shown, for a sentence."""
    sent = idn.to_wire(host)
    return f"('{sent}' shows as '{idn.to_shown(sent)}')"


def _name_wording(text: str, direction: int | None) -> Wording:
    host = features.strip_www(features.parse_url(text).host)
    kind = idn.host_kind(host)
    if kind == "plain":
        return _agree("The host name uses only plain Latin letters, digits and hyphens", -1, direction)
    written = idn.to_shown(idn.to_wire(host))
    if kind == "lookalike":
        mixed = any(idn.label_script(label) == "mixed" for label in written.split("."))
        fact = ("A name in the host mixes letters of two alphabets" if mixed
                else "A name in the host is written in letters of another alphabet that look like Latin letters")
        return _agree(f"{fact} {_sent_and_shown(host)}", 1, direction, _LOOK_ALIKE_NOTE)
    fact = f"The host name is written {_ALPHABETS.get(kind, _ALPHABETS['other'])} ('{written}')"
    if direction is None:
        return Wording(fact, None, False)
    # a fact that a reader takes neither way: the sentence always says how the model counts it
    return Wording(fact + (_COUNTS_AS_PHISHING if direction > 0 else _COUNTS_IN_FAVOUR), None, True)


def name_sentence(text: str, direction: int | None = None) -> str:
    """Reason for a host with a label in another alphabet (v1.2). ``text`` is the normalised URL.

    A name in one alphabet is a fact: the sentence names the alphabet and the name as written, and
    says in words which way the model counts it. A name that mixes two alphabets in one label, or
    is written in Latin look-alike letters under a Latin ending, is called that; the judgement is
    added only when the model agrees that it raises the risk.
    """
    return _name_wording(text, direction).text


def _topic_wording(part: Contributions, values: dict[str, float], names: tuple[str, ...], weight: float) -> Wording:
    """Sentence for a topic: the feature that contributes most in the direction of the topic's total."""
    agreeing = [name for name in names if part.numeric[name] * weight > 0] or list(names)
    lead = max(agreeing, key=lambda name: abs(part.numeric[name]))
    return _feature_wording(lead, values[lead], part.signs[lead], 1 if weight > 0 else -1)


#: Shown when the bare host stands for the whole address and that changes the risk level (v1.6).
NAME_NOTE = "Judged by the name of the site alone. The name looks like a lure, and a harmless-looking page behind it does not make it safer."
#: v1.7 (D-146): the rule that judged the address with .com in place of its ending.
AGE_NOTE = ("Its ending is not held against it: Common Crawl's crawl of July 2026 already fetched this name, and a name that was on the web "
            "that long ago is seldom new phishing.")
#: Shown when a look-alike spelling raises the risk level above what the probability gives (v1.5).
FLOOR_NOTE = "Raised to Medium risk: a name in this address is a look-alike spelling of a well-known name. The rest of the address alone would have been Low risk."

_TIER_LABELS: dict[str, str] = {"1k": "top 1,000", "10k": "top 10,000", "100k": "top 100,000"}
_BRAND_FLAGS: tuple[str, ...] = ("brand_in_subdomain", "brand_in_domain", "brand_typo")


def _popularity_wording(text: str, values: dict[str, float], popular, direction: int | None) -> Wording:
    fired = next((name for name in POPULARITY_FEATURES if values.get(name, 0) > 0), None)
    parsed = features.parse_url(text)
    domain = idn.to_shown(features.site_domain(features.strip_www(parsed.host)))  # named as it is written
    if fired is not None:
        return _agree(f"{domain} is a widely used site ({_TIER_LABELS[fired.rsplit('_', 1)[1]]})", -1, direction)
    if popular is None:
        return _agree("The site is not among the widely used ones", 1, direction)
    # No credit. Say why, and never call a widely used site unknown.
    vouched = reputation.vouch(parsed, popular, brand_mismatch=any(values.get(name, 0) > 0 for name in _BRAND_FLAGS))
    domain = idn.to_shown(vouched.domain) if vouched.domain else domain
    if reputation.tier_of(vouched.rank) is None:
        fact = f"{domain} is not among the {len(popular):,} most widely used sites"
    elif vouched.tier is not None and vouched.kind == "sub":
        fact = f"{domain} is widely used, but only its main and sign-in addresses are given credit for that"
    else:
        fact = f"The popularity of {domain} is not counted for this address"
    return _agree(fact, 1, direction)


def popularity_sentence(text: str, values: dict[str, float], popular=None, direction: int | None = None) -> str:
    """Reason for the popularity of the registered domain.

    Names the domain and its tier when the credit was given. Otherwise says what the list really
    says: not among the widely used sites, widely used but not on its main or sign-in address, or
    widely used but not counted for this address. ``direction`` is the effect on the risk.
    """
    return _popularity_wording(text, values, popular, direction).text


def _hosting_wording(text: str, fired: float, popular, direction: int | None, typed: str = "") -> Wording:
    if fired <= 0:
        return _agree("Not hosted on a platform where anyone can publish pages", -1, direction)
    host = features.parse_url(text).host
    platform = hosting.user_content_platform(host) or host
    named = platform
    if typed:  # a platform with several domains is read under its main one: say which address was given
        given = hosting.user_content_platform(idn.to_wire(features.parse_url(features.refang(typed.strip())).host))
        if given and given != platform:
            named = f"{given}, read here as the same address on {platform}"
    if platform in config.USER_CONTENT_TENANT_DOMAINS:
        # v1.3: a domain found by the candidate rule (decision D-086). Its own pages are the company's;
        # what it hands out to customers is where anyone can publish.
        sentence = f"Hosted on an address that {platform} hands out to its customers, where anyone can publish pages"
    else:
        sentence = f"Hosted on a platform where anyone can publish pages ({named})"
    domain = features.host_registered_domain(features.strip_www(host))
    if popular is not None and popular.rank(domain) is not None:
        sentence += "; its popularity is not counted"
    return _agree(sentence, 1, direction)


def hosting_sentence(text: str, fired: float, popular, direction: int | None = None, typed: str = "") -> str:
    """Reason for user-content hosting: names the platform and says when its popularity was set aside.

    ``text`` is the normalised URL as the model reads it, ``typed`` the URL as it was given. They
    differ for a platform that serves the same pages under several domains (a Blogspot country
    address is read under ``blogspot.com``); the sentence then names both.
    """
    return _hosting_wording(text, fired, popular, direction, typed).text


def _how_written(word: str, name: str) -> str:
    """How a word was made to read as ``name``: the trick that the sentence names."""
    foreign = sum(1 for char in word if not char.isascii())
    if foreign:
        return "a letter of another alphabet" if foreign == 1 else "letters of another alphabet"
    digits = sum(map(str.isdigit, word))
    if digits and name not in word.replace("rn", "m").replace("vv", "w"):
        return "a digit in place of a letter" if digits == 1 else "digits in place of letters"
    return "two letters in place of one"


def _spelling_wording(found: features.Spelling, address: str, direction: int | None) -> Wording:
    """The reason for a look-alike spelling of a well-known name (the fact behind ``brand_typo``),
    worded for the way it was made. A label that only mixes alphabets is not worded here: the
    sentence about the name says it (:func:`_name_wording`). With a letter of another alphabet the
    sentence also says how the host of ``address`` is sent and shown (v1.6): whoever typed the one
    spelling would not find the other in it."""
    if found.kind == "typo":
        fact = f"The name '{found.word}' in the host is one typing error away from the well-known brand '{found.name}'"
    else:
        read = found.name
        if found.name not in config.BRANDS:
            what = f"'{found.name}', the name of a widely used site"
        else:
            # The brand list files every official name under one brand, and several brands share
            # some ("office", "youtube"). The sentence names what the address reads as; the brand
            # that the list happens to file it under ("sharepoint" for "office") would be untrue.
            own = features._reads_as(found.word, frozenset({found.name, *config.BRANDS[found.name]}))
            if own and own != found.name:
                read, what = own, f"'{own}', a name that belongs to a well-known brand"
            else:
                what = f"the well-known brand '{found.name}'"
        fact = f"The name '{found.word}' in the host is written with {_how_written(found.word, read)} and reads as {what}"
        if not found.word.isascii():
            fact = f"{fact} {_sent_and_shown(features.parse_url(address).host)}"
    return _agree(fact, 1, direction)


def spelling_sentence(text: str, popular=None, direction: int | None = None) -> str:
    """Reason for a look-alike spelling of a well-known name in the host of the URL ``text`` (v1.3).

    A typing error in plain letters is called one. A name written with a letter of another
    alphabet, with digits in place of letters or with ``rn`` or ``vv`` is said to read as what it
    imitates: a brand, or a widely used site that is on no brand list (``popular``). A label that
    mixes alphabets and reads as nothing gets the sentence about the name. ``direction`` is the
    effect on the risk.
    """
    found = features.host_spelling(text, popular)
    if found is None:
        return _agree(SPEC_BY_NAME["brand_typo"].low, -1, direction).text
    address = features.read_address(text).lower()
    return (_name_wording(address, direction) if found.kind == "mixed" else _spelling_wording(found, address, direction)).text


def _address(part: Contributions) -> str:
    """The address as every feature except the n-grams reads it: ``part.text`` with the name of a
    tenant in place of the mark (v1.3). A table without the address as it was given has only the
    text with the mark; the reasons then say what can be said without the name."""
    if features.TENANT_MASK not in part.text or not part.typed:
        return part.text
    return features.read_address(part.typed).lower()


_WORDS_SPELLED_OUT = 3


def sign_in_words(text: str) -> tuple[str, ...]:
    """The sign-in or account words (``config.SUSPICIOUS_WORDS``) of a normalised URL, in the order
    they first occur. Reads the host and what follows it, exactly what the two word features count."""
    parsed = features.parse_url(text)
    parts = (features.strip_www(parsed.host), parsed.path + ("?" + parsed.query if parsed.query else ""))
    first: dict[str, tuple[int, int]] = {}
    for index, part in enumerate(parts):
        for word in config.SUSPICIOUS_WORDS:
            at = part.find(word)
            if at != -1 and word not in first:
                first[word] = (index, at)
    return tuple(sorted(first, key=first.__getitem__))


def _sign_in_wording(
    values: dict[str, float], direction: int | None, knows_reputation: bool = True, found: tuple[str, ...] = ()
) -> Wording:
    count = int(round(values.get("n_suspicious_words_host", 0) + values.get("n_suspicious_words_path", 0)))
    if count <= 0:
        return _agree("Contains no sign-in or account words such as login, verify or billing", -1, direction)
    if len(found) == 1:
        fact = f"Contains the sign-in or account word '{found[0]}'"
    elif found:
        named = ", ".join(f"'{word}'" for word in found[:_WORDS_SPELLED_OUT]) + (", ..." if len(found) > _WORDS_SPELLED_OUT else "")
        fact = f"Contains {len(found)} sign-in or account words ({named})"
    else:
        fact = f"Contains {count} sign-in or account word" + ("" if count == 1 else "s")
    if not knows_reputation:
        return _agree(fact, 1, direction)
    if values.get("sign_in_words_unvouched", 0) > 0:
        expects, context = 1, ", on an address that is not known to belong to a widely used site"
    else:
        expects, context = -1, ", on a widely used domain, where that is expected"
    # the context explains the expected effect; against the expectation only the fact is left to say
    return _agree(fact + context if direction in (None, expects) else fact, expects, direction)


def sign_in_sentence(
    values: dict[str, float], direction: int | None = None, knows_reputation: bool = True, found: tuple[str, ...] = ()
) -> str:
    """The one reason for sign-in and account words (login, verify, billing, ...), wherever they stand.

    The model has three inputs for them (in the host, in the path, and "on a site nothing vouches
    for"); their net effect is one fact. ``found`` are the words to name (:func:`sign_in_words`);
    ``knows_reputation`` is False for a model from before v1.1.
    """
    return _sign_in_wording(values, direction, knows_reputation, found).text


#: One fact, one reason. When the feature on the left is present, the topics on the right only
#: restate it (the digits of an IP address, the '@' of an e-mail address): their contributions are
#: added to the reason that is kept, and they are not listed. Until v1.1 a punycode host took in its
#: hyphens, digits and randomness, which were those of the encoding. Since v1.2 hyphens and digits
#: are counted on the name as written and are facts of their own; the randomness of the host stays
#: with the reason about the name, because its sentences ("few vowels", "reads like ordinary words")
#: speak of Latin letters. Non-ASCII text is about the part after the host since v1.2 and no longer
#: takes in the randomness of the host.
_RESTATED: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("host_is_ip", "ip_host", ("characters", "host_size", "host_randomness", "dots", "subdomains", "popularity")),
    ("has_punycode", "punycode", ("host_randomness",)),
    ("is_hosting_platform", "hosting_platform", ("popularity",)),
    ("is_shortener", "shortener", ("popularity", "hosting_platform")),
    ("email_in_url", "email", ("at_sign",)),
)


def _restated(feature: str, topics: tuple[str, ...], part: Contributions, values: dict[str, float]) -> tuple[str, ...]:
    """The topics that only restate ``feature`` for this URL."""
    if feature == "email_in_url" and values.get("has_userinfo", 0) > 0:
        return ()  # text before an '@' in the host part is a fact of its own
    if feature == "host_is_ip" and ":" in features.parse_url(part.text).host:
        return (*topics, "punctuation")  # the colons and brackets of an IPv6 address
    return topics


def _candidates(part: Contributions, values: dict[str, float], popular=None) -> list[dict]:
    """Every possible reason for one URL: feature topics, the top-level domain and two text segments.

    Each candidate has a ``topic`` (the fact it is about), a ``weight`` (its contribution to the
    log-odds), a ``priority`` flag and ``wording``, a function that builds the sentence; only the
    reasons that are kept get worded. ``popular`` is the model's list of widely used domains (for
    the wording only).
    """
    numeric = part.numeric
    members: dict[str, tuple[str, ...]] = {}
    weights: dict[str, float] = {}
    for topic, names in _TOPICS.items():
        names = tuple(name for name in names if name in numeric)  # a model fitted before a feature existed
        if names:
            members[topic] = names
            weights[topic] = sum([numeric[name] for name in names])
    if "ip_host" in weights and part.tld == "(ip)":
        weights["ip_host"] += part.tld_weight  # the "(ip)" category of the top-level domain says the same thing
    for feature, keeper, topics in _RESTATED:
        if keeper in weights and values.get(feature, 0) > 0:
            for topic in _restated(feature, topics, part, values):
                if topic in weights:
                    weights[keeper] += weights.pop(topic)
    # v1.3: the n-grams do not read the name of a tenant; every other reason does
    address = _address(part)
    # v1.3: a look-alike spelling of a well-known name is worded for the way it was made. A label
    # that mixes alphabets and reads as nothing is one fact, which the sentence about the name
    # states: the look-alike features that fire for it are counted there, not as a second reason.
    spelled = features.host_spelling(part.typed or address, popular) if values.get("brand_typo", 0) > 0 else None
    if spelled is not None and "punycode" in weights and "brand" in weights:
        if spelled.kind == "mixed":
            weights["punycode"] += weights.pop("brand")
        elif not spelled.word.isascii():
            # v1.6: a letter of another alphabet that makes a name read as a well-known one is one fact too
            weights["brand"] += weights.pop("punycode")

    candidates: list[dict] = []
    for topic, weight in weights.items():
        names = members[topic]
        direction = 1 if weight > 0 else -1
        priority = weight > 0 and topic in PRIORITY_TOPICS and any(values[name] > 0 for name in names)
        if topic == "popularity":
            wording: Callable[[], Wording] = lambda direction=direction: _popularity_wording(address, values, popular, direction)  # noqa: E731
        elif topic == "hosting_platform":
            wording = lambda direction=direction: _hosting_wording(  # noqa: E731
                address, values["is_hosting_platform"], popular, direction, part.typed
            )
        elif topic == "punycode":
            if features.TENANT_MASK in features.parse_url(address).host and values.get("has_punycode", 0) > 0:
                # the name is the label of a tenant and the address as given is not known
                priority = False
                wording = lambda direction=direction: _unnamed_wording(direction)  # noqa: E731
            else:
                # a red flag only for a name that mixes alphabets or imitates Latin letters
                priority = (priority or (spelled is not None and spelled.kind == "mixed" and weight > 0)) and (
                    idn.host_kind(features.parse_url(address).host) == "lookalike"
                )
                wording = lambda direction=direction: _name_wording(address, direction)  # noqa: E731
        elif topic == "sign_in_words":
            wording = lambda direction=direction: _sign_in_wording(  # noqa: E731
                values, direction, "sign_in_words_unvouched" in numeric, sign_in_words(address)
            )
        elif topic == "brand" and spelled is not None and spelled.kind != "mixed":
            wording = lambda direction=direction: _spelling_wording(spelled, address, direction)  # noqa: E731
        else:
            wording = lambda names=names, weight=weight: _topic_wording(part, values, names, weight)  # noqa: E731
        candidates.append({"topic": topic, "wording": wording, "weight": weight, "priority": priority})
    if part.tld not in ("(ip)", "(none)") and part.tld_weight:
        text = ending_sentence(part.tld, 1 if part.tld_weight > 0 else -1)
        candidates.append(
            {"topic": "tld", "wording": lambda text=text: Wording(text, None, True), "weight": part.tld_weight, "priority": False}
        )
    for sign, kind in ((1.0, "phishing"), (-1.0, "legitimate")):
        segment = strongest_segment(sign * part.characters)
        if not segment or segment[1] - segment[0] < 3:
            continue
        start, stop = snap_to_words(part.text, segment[0], segment[1])
        weight = float(part.characters[start:stop].sum())
        if weight * sign <= 0:  # widening to whole words must not turn the evidence around
            start, stop, weight = segment[0], segment[1], sign * segment[2]
        text = quote_sentence(part.text, start, stop, kind)
        candidates.append({"topic": "ngrams", "wording": lambda text=text: Wording(text, None, True), "weight": weight, "priority": False})
    return candidates


def _select(candidates: list[dict], max_reasons: int) -> list[dict]:
    """Strongest reasons first; fired red flags replace the weakest ordinary reasons if they were cut."""
    ranked = sorted(candidates, key=lambda item: -abs(item["weight"]))
    strong = [item for item in ranked if abs(item["weight"]) >= config.MIN_REASON_WEIGHT] or ranked[:1]
    chosen, rest = strong[:max_reasons], strong[max_reasons:]
    for flag in [item for item in rest if item["priority"]]:
        ordinary = [item for item in chosen if not item["priority"]]
        if not ordinary:
            break
        chosen[chosen.index(ordinary[-1])] = flag
    chosen.sort(key=lambda item: -abs(item["weight"]))
    return [
        {
            "text": item["wording"]().text,
            "direction": "increases" if item["weight"] > 0 else "decreases",
            "weight": round(item["weight"], 3),
        }
        for item in chosen
    ]


def _candidate_rows(trained: TrainedModel, frame: pd.DataFrame) -> list[list[dict]]:
    value_rows = frame[list(FEATURE_NAMES)].to_numpy(dtype=float).tolist()
    return [
        _candidates(part, dict(zip(FEATURE_NAMES, values, strict=True)), trained.popular)
        for part, values in zip(contributions(trained, frame), value_rows, strict=True)
    ]


#: The facts about a host. Every other topic counts or describes the whole address.
_HOST_TOPICS: frozenset[str] = frozenset({
    "host_size", "ip_host", "subdomains", "punycode", "hosting_platform", "shortener", "brand", "sign_in_words", "host_randomness", "popularity", "tld", "ngrams",
})


def reasons(trained: TrainedModel, frame: pd.DataFrame, max_reasons: int = config.MAX_REASONS, by_name: np.ndarray | None = None,
            by_age: np.ndarray | None = None) -> list[list[dict]]:
    """Top reasons for every row of a feature table, strongest first.

    Each reason is ``{"text", "direction", "weight"}``: a sentence, whether it ``increases`` or
    ``decreases`` the risk, and its contribution to the log-odds of phishing. Every reason states one
    fact: features describing the same aspect of the URL are merged, and a fact that makes other
    features fire (an IP address and its digits) is reported once, with all of their contributions.
    No sentence reads against its arrow: where the model takes a fact the other way than a reader
    would, the sentence says so.

    ``by_name`` marks the rows where the bare host stands for a longer address (v1.6,
    :meth:`phishguard.model.TrainedModel.judge`): only reasons about the host are given for them, because
    "nothing follows the host name" would be untrue of the address that was typed.
    """
    rows = _candidate_rows(trained, frame)
    if by_name is not None:
        rows = [[item for item in candidates if item["topic"] in _HOST_TOPICS] if alone else candidates for candidates, alone in zip(rows, by_name, strict=True)]
    if by_age is not None:  # v1.7: the ending was not held against the name, so no reason blames it or quotes text read with it
        rows = [[item for item in candidates if item["topic"] not in ("tld", "ngrams")] if aged else candidates for candidates, aged in zip(rows, by_age, strict=True)]
    return [_select(candidates, max_reasons) for candidates in rows]


def all_reasons(trained: TrainedModel, frame: pd.DataFrame) -> list[list[dict]]:
    """Every reason the model has for each row, strongest first: for checks and reports.

    Like :func:`reasons` without the cut to the top few and with the exact weight, plus ``topic``
    (the fact the reason is about; ``tld`` and ``ngrams`` for the two other blocks of the model) and
    ``expects`` (+1 when a reader takes the bare sentence as a warning sign, -1 as reassuring, None
    when the sentence names its direction itself).
    """
    rows = []
    for candidates in _candidate_rows(trained, frame):
        items = []
        for item in sorted(candidates, key=lambda item: -abs(item["weight"])):
            wording = item["wording"]()
            items.append(
                {
                    "topic": item["topic"],
                    "text": wording.text,
                    "direction": "increases" if item["weight"] > 0 else "decreases",
                    "weight": item["weight"],
                    "expects": wording.expects,
                }
            )
        rows.append(items)
    return rows
