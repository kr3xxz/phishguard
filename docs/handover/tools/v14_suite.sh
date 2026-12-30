#!/bin/bash
# The whole suite in five parts side by side; the one test that measures speed runs alone afterwards.
cd "/d/DOWNLOAD/New folder/phishguard"
export TEMP="$(cygpath -w scratch/tmp)" TMP="$(cygpath -w scratch/tmp)" MPLCONFIGDIR="$(cygpath -w .cache/mpl)"
SLOW="test_real_model_meets_the_latency_and_throughput_targets"
mkdir -p scratch/pytest-tmp; rm -f scratch/tmp/v14_suite_part_*.log
i=0; for f in tests/test_*.py; do part=$((i % 5)); eval "p$part=\"\$p$part $f\""; i=$((i + 1)); done
for part in 0 1 2 3 4; do eval "files=\$p$part"; .venv/Scripts/python.exe -I -m pytest -q -p no:cacheprovider --basetemp "scratch/pytest-tmp/part$part" -k "not $SLOW" $files > "scratch/tmp/v14_suite_part_$part.log" 2>&1 & done; wait
.venv/Scripts/python.exe -I -m pytest -q -p no:cacheprovider --basetemp scratch/pytest-tmp/alone tests/test_security.py -k "$SLOW" > scratch/tmp/v14_suite_part_alone.log 2>&1
grep -hE "^(FAILED|ERROR)" scratch/tmp/v14_suite_part_*.log; grep -hE "passed|failed|error" scratch/tmp/v14_suite_part_*.log | grep -E "in [0-9.]+s"
