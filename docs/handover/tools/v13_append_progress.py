"""Append a prepared text file to docs/PROGRESS.md, in front of its end marker."""

from __future__ import annotations

import sys
from pathlib import Path

MARKER = "<!-- END OF LOG -->"
log = Path("docs/PROGRESS.md")
text = log.read_text(encoding="utf-8")
addition = Path(sys.argv[1]).read_text(encoding="utf-8").strip("\n")
assert text.count(MARKER) == 1 and text.rstrip().endswith(MARKER)
head = text[: text.index(MARKER)].rstrip("\n")
log.write_text(f"{head}\n\n{addition}\n\n{MARKER}\n", encoding="utf-8", newline="\n")
print(f"appended {len(addition.splitlines())} lines; the log has {len(log.read_text(encoding='utf-8').splitlines())} lines")
