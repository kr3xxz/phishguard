"""Build and freeze the v1.4 hold-out without running the training pipeline.

This command deliberately does not belong to ``phishguard data``. The normal data command rebuilds
the v1.3 tables and must remain byte-for-byte compatible with the released model. Run this one only
after inspecting the v1.4 brief and before changing any model input.

Usage from the project folder

    .venv\\Scripts\\python.exe -I scripts\\build_holdout_v14.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phishguard.holdout_v14 import prepare_holdout_v14  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(0 if prepare_holdout_v14() else 1)

