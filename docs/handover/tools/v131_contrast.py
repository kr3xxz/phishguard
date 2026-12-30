"""Contrast of the colours of the web page of v1.3.1 (WCAG 2 ratio). Prints a table.

Usage: python v131_contrast.py [path to style.css]
       without a path: the candidates below; with one: the tokens that the stylesheet declares
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

LIGHT = {
    "page": "#f4f5fa",
    "surface": "#ffffff",
    "inset": "#f3f4f9",
    "ink": "#151726",
    "ink-2": "#565b70",
    "line": "#e1e4ee",
    "edge": "#80859d",
    "accent": "#6a4ce2",
    "accent-strong": "#5a3ccf",
    "on-accent": "#ffffff",
    "accent-wash": "#efecfd",
    "low": "#00947a",
    "medium": "#c58700",
    "high": "#d93a3b",
    "on-status": "#ffffff",
    "low-wash": "#d2efe8",
    "medium-wash": "#f6e6bf",
    "high-wash": "#f9d9d9",
}

DARK = {
    "page": "#0c0e16",
    "surface": "#161925",
    "inset": "#1f2333",
    "ink": "#eceef7",
    "ink-2": "#a4a9bd",
    "line": "#2b3045",
    "edge": "#6c7290",
    "accent": "#9887ef",
    "accent-strong": "#ab9df3",
    "on-accent": "#0e0b1f",
    "accent-wash": "#272143",
    "low": "#00a386",
    "medium": "#cf9000",
    "high": "#e5484d",
    "on-status": "#0c0e16",
    "low-wash": "#12362f",
    "medium-wash": "#3d3110",
    "high-wash": "#44201f",
}

# (foreground, background, least ratio, what it is)
PAIRS = [
    ("ink", "surface", 4.5, "text on a card"),
    ("ink", "page", 4.5, "text on the page"),
    ("ink", "inset", 4.5, "text in an inset box"),
    ("ink-2", "surface", 4.5, "secondary text on a card"),
    ("ink-2", "page", 4.5, "secondary text on the page"),
    ("ink-2", "inset", 4.5, "secondary text in an inset box"),
    ("on-accent", "accent", 4.5, "label of the main button"),
    ("on-accent", "accent-strong", 4.5, "label of the main button, hover"),
    ("accent", "page", 4.5, "accent words of the headline"),
    ("accent", "surface", 3.0, "focus ring on a card"),
    ("accent", "accent-wash", 3.0, "accent icon on its wash"),
    ("edge", "surface", 3.0, "border of the field"),
    ("edge", "page", 3.0, "border of a control on the page"),
    ("ink", "accent-wash", 4.5, "text on the accent wash"),
    ("low", "surface", 3.0, "Low mark on a card"),
    ("medium", "surface", 3.0, "Medium mark on a card"),
    ("high", "surface", 3.0, "High mark on a card"),
    ("on-status", "low", 3.0, "icon on the Low tile"),
    ("on-status", "medium", 3.0, "icon on the Medium tile"),
    ("on-status", "high", 3.0, "icon on the High tile"),
    ("low", "low-wash", 2.0, "Low fill on its track"),
    ("medium", "medium-wash", 2.0, "Medium fill on its track"),
    ("high", "high-wash", 2.0, "High fill on its track"),
    ("ink", "low-wash", 4.5, "text on the Low wash"),
    ("ink", "medium-wash", 4.5, "text on the Medium wash"),
    ("ink", "high-wash", 4.5, "text on the High wash"),
    ("low-wash", "surface", 1.0, "Low track on a card (information only)"),
    ("medium-wash", "surface", 1.0, "Medium track on a card (information only)"),
    ("high-wash", "surface", 1.0, "High track on a card (information only)"),
]


def luminance(colour: str) -> float:
    channels = [int(colour[index : index + 2], 16) / 255 for index in (1, 3, 5)]
    linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(first: str, second: str) -> float:
    lighter, darker = sorted((luminance(first), luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def tokens_of(css: str) -> tuple[dict[str, str], dict[str, str]]:
    """The colour tokens of the light theme, and those of the dark theme laid over them."""

    def read(start: int) -> dict[str, str]:
        opening = css.index(":root {", start)
        return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\s*;", css[opening : css.index("}", opening)]))

    light = read(0)
    return light, {**light, **read(css.index("prefers-color-scheme: dark"))}


def main() -> None:
    themes = (LIGHT, DARK)
    if len(sys.argv) > 1:
        themes = tokens_of(Path(sys.argv[1]).read_text(encoding="utf-8"))
    for name, theme in zip(("light", "dark"), themes, strict=True):
        print(f"--- {name}")
        for foreground, background, least, what in PAIRS:
            ratio = contrast(theme[foreground], theme[background])
            verdict = "ok  " if ratio >= least else "LOW "
            print(f"{verdict}{ratio:5.2f} (>= {least:3.1f})  {foreground:13s} on {background:13s} {what}")


if __name__ == "__main__":
    main()
