"""Reports of v1.2: the training report says where the two thresholds come from."""

from __future__ import annotations

from phishguard import reporting


def _metadata(**extra) -> dict:
    return {
        "threshold": 0.8123, "threshold_low": 0.4567, "target_fpr": 0.01, "medium_fpr": 0.05,
        "validation": {"medium_band": {"recall": 0.85, "fpr": 0.031}}, **extra,
    }


def _guard(high_binds: bool, medium_binds: bool) -> dict:
    return {
        "rows": 7568,
        "high": {"max_rate": 0.02, "rate": 0.0199, "threshold_alone": 0.8123 if high_binds else 0.61,
                 "threshold_without": 0.7166 if high_binds else 0.8123, "binds": high_binds},
        "medium": {"max_rate": 0.10, "rate": 0.0712, "threshold_alone": 0.4567 if medium_binds else 0.2,
                   "threshold_without": 0.3911 if medium_binds else 0.4567, "binds": medium_binds},
    }


def test_without_a_long_tail_guard_the_thresholds_are_explained_as_in_v11():
    text = "\n".join(reporting.threshold_lines(_metadata()))
    assert "**0.8123**" in text and "validation FPR <= 1%" in text
    assert "**0.4567**" in text and "validation FPR <= 5%" in text
    assert "long-tail" not in text


def test_a_long_tail_guard_that_decides_is_named_with_what_validation_alone_would_give():
    text = "\n".join(reporting.threshold_lines(_metadata(long_tail_guard=_guard(True, True))))
    assert "at most 2% of the 7,568 legitimate URLs of the long-tail validation set" in text
    assert "The long-tail limit decides: the limits on the validation split alone would give 0.7166" in text
    assert "1.99% of the legitimate long-tail URLs are High" in text
    assert "at most 10% of them" in text
    assert "The long-tail limit decides: the validation split alone would give 0.3911" in text
    assert "7.12% of the legitimate long-tail URLs are Medium or High" in text


def test_a_long_tail_guard_that_does_not_decide_is_reported_as_met():
    text = "\n".join(reporting.threshold_lines(_metadata(long_tail_guard=_guard(False, False))))
    assert text.count("The validation split decides") == 2
    assert "the long-tail limit alone would give 0.6100" in text and "the long-tail limit alone would give 0.2000" in text
    assert "The long-tail limit decides" not in text
