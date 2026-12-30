"""Append rows to the table of DECISIONS.md from a text file with one decision per paragraph.

Usage:  .venv\\Scripts\\python.exe -I scratch\\tools\\v13_append_decisions.py <file>

The file holds blocks separated by a line of three dashes. Each block has four parts separated by a
line with a single bar: number, phase, decision, reason. Line breaks inside a part become spaces, so
the source can be wrapped. A decision whose number is already in the table is refused.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = next(folder for folder in Path(__file__).resolve().parents if (folder / "pyproject.toml").is_file())


def main() -> None:
    source = Path(sys.argv[1]).read_text(encoding="utf-8")
    target = ROOT / "DECISIONS.md"
    text = target.read_text(encoding="utf-8")
    rows = []
    for block in re.split(r"^---\s*$", source, flags=re.M):
        if not block.strip():
            continue
        parts = [" ".join(part.split()) for part in re.split(r"^\|\s*$", block, flags=re.M)]
        if len(parts) != 4:
            raise SystemExit(f"a block needs four parts, found {len(parts)}: {block[:80]!r}")
        number, phase, decision, reason = parts
        if f"| {number} |" in text:
            raise SystemExit(f"{number} is already in DECISIONS.md")
        if "|" in decision + reason:
            raise SystemExit(f"{number}: a bar inside the text would break the table")
        rows.append(f"| {number} | {phase} | {decision} | {reason} | PROPOSED |")
    if not text.endswith("\n"):
        text += "\n"
    target.write_text(text + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    print(f"appended {len(rows)} decisions: {', '.join(row.split('|')[1].strip() for row in rows)}")


if __name__ == "__main__":
    main()
