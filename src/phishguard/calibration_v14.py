"""Pure helpers for the v1.4 calibration and threshold analysis."""

from __future__ import annotations

import math

CALIBRATION_MARGIN = 0.0010
Z_95 = 1.959963984540054


def wilson_interval(successes: int, trials: int, z: float = Z_95) -> tuple[float, float]:
    """Return a two-sided Wilson score interval for a binomial share."""
    if trials <= 0 or successes < 0 or successes > trials:
        raise ValueError("successes must be between zero and trials, with positive trials")
    n = float(trials)
    p = float(successes) / n
    z2 = z * z
    denominator = 1.0 + z2 / n
    centre = (p + z2 / (2.0 * n)) / denominator
    half = z * math.sqrt(p * (1.0 - p) / n + z2 / (4.0 * n * n)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def calibration_decision(table: dict[str, dict], margin: float = CALIBRATION_MARGIN) -> dict:
    """Apply the precommitted calibration rule to grouped-CV rows."""
    sigmoid = table["sigmoid"]
    isotonic = table["isotonic"]
    improvement = float(sigmoid["log_loss"] - isotonic["log_loss"])
    pr_auc_change = float(isotonic["pr_auc"] - sigmoid["pr_auc"])
    isotonic_allowed = improvement >= margin and pr_auc_change >= 0.0
    return {
        "default": "sigmoid",
        "candidate": "isotonic",
        "margin": margin,
        "log_loss_improvement_isotonic": improvement,
        "pr_auc_change_isotonic": pr_auc_change,
        "isotonic_allowed": isotonic_allowed,
        "decision": "isotonic" if isotonic_allowed else "sigmoid",
    }
