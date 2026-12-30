"""Reports of v1.3: a long-tail limit that is not a whole percentage, read on two sets together.

The training report and the training log printed the limit as a whole percentage. That was right
while it was 2%; at 1.5% (decision D-094) it said "2%", which is the one thing the report must not
get wrong.
"""

from __future__ import annotations

import pytest

from phishguard import reporting


def _metadata(limit: float, rows: int, files: dict | str) -> dict:
    return {
        "threshold": 0.8258, "threshold_low": 0.4539, "target_fpr": 0.01, "medium_fpr": 0.05,
        "validation": {"medium_band": {"recall": 0.82, "fpr": 0.038}},
        "datasets": {"long_tail_validation": {"rows": 24000, "sha256": files}},
        "long_tail_guard": {
            "rows": rows,
            "high": {"max_rate": limit, "rate": 0.014997, "threshold_alone": 0.8258, "threshold_without": 0.7194, "binds": True},
            "medium": {"max_rate": 0.10, "rate": 0.09996, "threshold_alone": 0.4539, "threshold_without": 0.4088, "binds": True},
        },
    }


@pytest.mark.parametrize(
    ("share", "text"),
    [(0.015, "1.5%"), (0.02, "2%"), (0.025, "2.5%"), (0.01, "1%"), (0.10, "10%"), (0.03, "3%"), (0.007675, "0.7675%")],
)
def test_a_share_is_printed_as_it_is_and_never_rounded_to_a_whole_percentage(share, text):
    assert reporting.share_text(share) == text


def test_the_training_report_names_a_limit_of_one_and_a_half_percent_and_both_sets():
    both = {"holdout.csv": "aa", "holdout_v12.csv": "bb"}
    text = "\n".join(reporting.threshold_lines(_metadata(0.015, 15_136, both)))
    assert "at most 1.5% of the 15,136 legitimate URLs of both long-tail validation sets together flagged" in text
    assert "at most 2%" not in text
    assert "at most 10% of them at Medium or High" in text
    assert "The long-tail limit decides: the limits on the validation split alone would give 0.7194" in text


def test_a_model_with_one_long_tail_set_is_described_as_before():
    text = "\n".join(reporting.threshold_lines(_metadata(0.02, 7_568, "aa")))
    assert "at most 2% of the 7,568 legitimate URLs of the long-tail validation set flagged" in text
