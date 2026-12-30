"""Static report figures (PNG). One shared style; colours follow the model, not its rank.

Palette and chart conventions: a validated colour-blind-safe categorical set in a fixed order, thin
2 px lines, recessive solid grid, a legend for every multi-series chart, text in ink colours only.
The numbers behind every figure are also in the tables of ``reports/*.md``.
"""

from __future__ import annotations

import os
from pathlib import Path

from phishguard import config

# Keep matplotlib's font cache inside the project, never in the user profile or a shared folder (set
# before the import, and not overridable from outside: this PC is shared with other projects).
_CACHE_DIR = config.PROJECT_ROOT / ".cache" / "mpl"
_CACHE_DIR.mkdir(parents=True, exist_ok=True)
os.environ["MPLCONFIGDIR"] = str(_CACHE_DIR)

import matplotlib  # noqa: E402

matplotlib.use("Agg")  # file output only; no display is needed

import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from sklearn.metrics import precision_recall_curve, roc_curve  # noqa: E402

INK = "#191919"
INK_SECONDARY = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
SURFACE = "#ffffff"
REFERENCE = "#9a9a9a"

# One colour per model, the same in every figure (validated order: blue, orange, aqua, yellow, magenta).
MODEL_COLOURS: dict[str, str] = {
    "B1": "#257de0",
    "B2": "#f47230",
    "B3": "#00b894",
    "B4": "#f2a600",
    "final": "#ee7fac",
}
SINGLE_SERIES = "#257de0"
DIVERGING_UP, DIVERGING_DOWN = "#dc4a4b", "#257de0"  # raises risk (warm) / lowers risk (cool)
SEQUENTIAL = ["#cce3fd", "#84b9f3", "#338ced", "#1757ac"]


def _style() -> None:
    available = {font.name for font in font_manager.fontManager.ttflist}
    plt.rcParams.update(
        {
            "font.family": "Segoe UI" if "Segoe UI" in available else "DejaVu Sans",
            "font.size": 10,
            "figure.facecolor": SURFACE,
            "axes.facecolor": SURFACE,
            "axes.edgecolor": AXIS,
            "axes.labelcolor": INK_SECONDARY,
            "axes.titlecolor": INK,
            "axes.titlesize": 12,
            "axes.titleweight": "bold",
            "axes.titlelocation": "left",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "axes.axisbelow": True,
            "grid.color": GRID,
            "grid.linewidth": 0.8,
            "grid.linestyle": "-",
            "xtick.color": INK_SECONDARY,
            "ytick.color": INK_SECONDARY,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "legend.frameon": False,
            "legend.fontsize": 9,
            "lines.linewidth": 1.6,
            "lines.solid_capstyle": "round",
            "lines.solid_joinstyle": "round",
            "savefig.dpi": 160,
            "savefig.bbox": "tight",
            "savefig.facecolor": SURFACE,
        }
    )


def _save(figure, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path)
    plt.close(figure)


def _marker(axis, x: float, y: float, colour: str) -> None:
    """Operating-point dot with a ring in the surface colour so it stays readable on a line."""
    axis.plot([x], [y], marker="o", markersize=7.5, color=colour, markeredgecolor=SURFACE, markeredgewidth=1.6, zorder=5)


def plot_roc(curves: dict[str, dict], path: Path, title: str, max_fpr: float) -> None:
    """ROC curves with the false-positive rate on a log axis (the region below 1% is what matters).

    ``curves`` maps a model key to ``{"label", "y_true", "scores", "threshold"}``.
    """
    _style()
    figure, axis = plt.subplots(figsize=(7.4, 4.6))
    for key, curve in curves.items():
        fpr, tpr, _ = roc_curve(curve["y_true"], curve["scores"])
        keep = fpr > 0
        colour = MODEL_COLOURS[key]
        axis.plot(fpr[keep], tpr[keep], color=colour, label=curve["label"], drawstyle="steps-post")
        if np.isfinite(curve["threshold"]):
            predicted = curve["scores"] >= curve["threshold"]
            x = predicted[curve["y_true"] == 0].mean()
            y = predicted[curve["y_true"] == 1].mean()
            if x > 0:
                _marker(axis, x, y, colour)
    chance = np.logspace(-4, 0, 50)
    axis.plot(chance, chance, color=REFERENCE, linewidth=1.0, label="B0 / no skill")
    axis.axvline(max_fpr, color=AXIS, linewidth=1.0)
    axis.text(max_fpr * 1.1, 0.32, f"{max_fpr:.0%} limit", color=INK_SECONDARY, fontsize=9, va="center")
    axis.set_xscale("log")
    axis.set_xlim(1e-4, 1.0)
    axis.set_ylim(0.0, 1.005)
    axis.set_xlabel("False-positive rate (log scale)")
    axis.set_ylabel("Recall (true-positive rate)")
    axis.set_title(title)
    axis.legend(loc="upper left")
    _save(figure, path)


def plot_pr(curves: dict[str, dict], path: Path, title: str) -> None:
    """Precision-recall curves; the dot marks each model's operating point."""
    _style()
    figure, axis = plt.subplots(figsize=(7.4, 4.6))
    prevalence = 0.0
    for key, curve in curves.items():
        precision, recall, _ = precision_recall_curve(curve["y_true"], curve["scores"])
        colour = MODEL_COLOURS[key]
        axis.plot(recall, precision, color=colour, label=curve["label"], drawstyle="steps-post")
        prevalence = float(np.mean(curve["y_true"]))
        if np.isfinite(curve["threshold"]):
            predicted = curve["scores"] >= curve["threshold"]
            hits = predicted & (curve["y_true"] == 1)
            if predicted.any():
                _marker(axis, hits.sum() / max((curve["y_true"] == 1).sum(), 1), hits.sum() / predicted.sum(), colour)
    axis.axhline(prevalence, color=REFERENCE, linewidth=1.0, label=f"B0 / no skill ({prevalence:.2f})")
    axis.set_xlim(0.0, 1.0)
    axis.set_ylim(0.0, 1.005)
    axis.set_xlabel("Recall")
    axis.set_ylabel("Precision")
    axis.set_title(title)
    axis.legend(loc="lower left")
    _save(figure, path)


def plot_reliability(curves: dict[str, tuple], path: Path, title: str, n_bins: int = 10) -> None:
    """Reliability curves: predicted probability against the observed share of phishing, per bin.

    ``curves`` maps a legend label to ``(y_true, probabilities)``. Bins hold equal numbers of URLs.
    """
    from sklearn.calibration import calibration_curve

    _style()
    figure, axis = plt.subplots(figsize=(5.6, 5.2))
    axis.plot([0, 1], [0, 1], color=REFERENCE, linewidth=1.0, label="Perfectly calibrated")
    colours = list(MODEL_COLOURS.values())
    for index, (label, (y_true, probabilities)) in enumerate(curves.items()):
        observed, predicted = calibration_curve(y_true, probabilities, n_bins=n_bins, strategy="quantile")
        axis.plot(predicted, observed, color=colours[index], label=label, marker="o", markersize=6.5,
                  markeredgecolor=SURFACE, markeredgewidth=1.4)
    axis.set_xlim(0.0, 1.0)
    axis.set_ylim(0.0, 1.0)
    axis.set_aspect("equal")
    axis.set_xlabel("Predicted probability of phishing")
    axis.set_ylabel("Observed share of phishing")
    axis.set_title(title)
    axis.legend(loc="upper left")
    _save(figure, path)


def plot_confusion(operating: dict, path: Path, title: str) -> None:
    """Confusion matrix as a 2 x 2 grid: counts, and the share of each actual class."""
    from matplotlib.colors import LinearSegmentedColormap

    _style()
    counts = np.array([[operating["tn"], operating["fp"]], [operating["fn"], operating["tp"]]], dtype=float)
    shares = counts / np.maximum(counts.sum(axis=1, keepdims=True), 1.0)
    figure, axis = plt.subplots(figsize=(5.2, 4.3))
    axis.grid(False)
    axis.imshow(shares, cmap=LinearSegmentedColormap.from_list("blue", SEQUENTIAL), vmin=0.0, vmax=1.0)
    for row in range(2):
        for column in range(2):
            axis.text(
                column, row, f"{int(counts[row, column]):,}\n{shares[row, column]:.1%}",
                ha="center", va="center", fontsize=12, color=SURFACE if shares[row, column] > 0.55 else INK,
            )
    axis.set_xticks([0, 1], ["legitimate", "phishing"])
    axis.set_yticks([0, 1], ["legitimate", "phishing"])
    axis.set_xticks([0.5], minor=True)
    axis.set_yticks([0.5], minor=True)
    axis.grid(which="minor", color=SURFACE, linewidth=3)
    axis.tick_params(which="both", length=0)
    for side in ("left", "bottom"):
        axis.spines[side].set_visible(False)
    axis.set_xlabel("Predicted")
    axis.set_ylabel("Actual")
    axis.set_title(title)
    _save(figure, path)


def plot_importance(rows: list[dict], path: Path, title: str, top: int = 20) -> None:
    """Horizontal bars: mean absolute contribution of the most important inputs to the log-odds."""
    _style()
    shown = rows[:top][::-1]
    figure, axis = plt.subplots(figsize=(7.4, 0.3 * len(shown) + 1.3))
    values = [row["mean_abs_contribution"] for row in shown]
    axis.barh([row["name"] for row in shown], values, height=0.55, color=SINGLE_SERIES)
    for index, value in enumerate(values):
        axis.text(value + max(values) * 0.012, index, f"{value:.2f}", va="center", ha="left", fontsize=8.5, color=INK_SECONDARY)
    axis.set_xlim(0.0, max(values) * 1.1)
    axis.grid(axis="y", visible=False)
    axis.tick_params(axis="y", length=0)
    axis.set_xlabel("Mean absolute contribution to the log-odds of phishing")
    axis.set_title(title)
    _save(figure, path)
