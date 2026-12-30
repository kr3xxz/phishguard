"""Compare where the boxes of the page stood before and after a change (files written by v131_shots.mjs boxes).

Usage: python v132_compare_boxes.py <boxes-before.json> <boxes-after.json>

Prints every box that moved or changed its size by more than a tenth of a pixel, and the number of
boxes compared. Ends with code 1 if one differs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> None:
    before, after = (json.loads(Path(path).read_text(encoding="utf-8")) for path in sys.argv[1:3])
    compared = moved = 0
    if set(before) != set(after):
        sys.exit(f"not the same pages: {sorted(set(before) ^ set(after))}")
    for page in before:
        for selector in sorted(set(before[page]) | set(after[page])):
            old, new = before[page].get(selector, []), after[page].get(selector, [])
            if len(old) != len(new):
                print(f"{page}: {selector}: {len(old)} box(es) before, {len(new)} after")
                moved += 1
                continue
            for index, (first, second) in enumerate(zip(old, new, strict=True)):
                compared += 1
                if any(abs(a - b) > 0.1 for a, b in zip(first, second, strict=True)):
                    print(f"{page}: {selector}[{index}]: {first} -> {second}")
                    moved += 1
    print(f"{compared} boxes on {len(before)} pages compared; {moved} differ")
    sys.exit(1 if moved else 0)


if __name__ == "__main__":
    main()
