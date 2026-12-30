"""Tests for the command-line interface: ``phishguard check`` and ``phishguard batch``."""

from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from phishguard import cli
from phishguard import predict as predict_module

PHISHING_LIKE = "http://198.51.100.9/paypal/login.php?id=abc123&e=user1@example.org"
LEGITIMATE_LIKE = "https://www.gardenbooks12.com"
RESULT_KEYS = ["url", "label", "probability", "risk_level", "reasons", "model_version", "error", "note"]


@pytest.fixture
def tiny_cli(tiny_model_dir, monkeypatch):
    """Point the CLI at the tiny test model for the duration of one test."""
    monkeypatch.setenv("PHISHGUARD_MODEL_DIR", str(tiny_model_dir))
    predict_module.clear_model_cache()
    yield tiny_model_dir
    predict_module.clear_model_cache()


# --------------------------------------------------------------------------------------------------
# check
# --------------------------------------------------------------------------------------------------


def test_check_prints_verdict_probability_reasons_and_the_disclaimer(tiny_cli, capsys):
    code = cli.main(["check", PHISHING_LIKE])
    out = capsys.readouterr().out
    assert code == cli.EXIT_OK == 0
    assert "PHISHING" in out and "High" in out
    assert "Probability" in out and "%" in out
    assert "[+]" in out  # at least one reason that raises the risk
    assert "the link was not visited" in out


def test_check_calls_a_plain_home_page_legitimate(tiny_cli, capsys):
    code = cli.main(["check", LEGITIMATE_LIKE])
    out = capsys.readouterr().out
    assert code == 0
    assert "LEGITIMATE" in out and "PHISHING" not in out
    assert "[-]" in out  # at least one reason that lowers the risk


def test_check_json_prints_the_result_as_one_json_object(tiny_cli, capsys):
    code = cli.main(["check", PHISHING_LIKE, "--json"])
    result = json.loads(capsys.readouterr().out)
    assert code == 0
    assert list(result) == RESULT_KEYS
    assert result["url"] == PHISHING_LIKE and result["label"] == "phishing" and result["error"] is None
    assert 0.0 <= result["probability"] <= 1.0 and result["reasons"]


@pytest.mark.parametrize("bad", ["javascript:alert(1)", "", "not a url", "http://"])
def test_check_exits_1_for_input_that_cannot_be_analysed(tiny_cli, capsys, bad):
    code = cli.main(["check", bad])
    captured = capsys.readouterr()
    assert code == cli.EXIT_INVALID_INPUT == 1
    assert "Error:" in captured.err
    assert "PHISHING" not in captured.out and "LEGITIMATE" not in captured.out


def test_check_json_reports_invalid_input_in_the_error_field(tiny_cli, capsys):
    code = cli.main(["check", "javascript:alert(1)", "--json"])
    result = json.loads(capsys.readouterr().out)
    assert code == 1
    assert result["label"] is None and "http" in result["error"]


def test_check_exits_2_when_there_is_no_model(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PHISHGUARD_MODEL_DIR", str(tmp_path))
    predict_module.clear_model_cache()
    code = cli.main(["check", PHISHING_LIKE])
    assert code == cli.EXIT_MODEL_ERROR == 2
    assert "phishguard train" in capsys.readouterr().err


def test_check_exits_2_when_the_model_file_was_tampered_with(tiny_model_dir, tmp_path, monkeypatch, capsys):
    copy = tmp_path / "model"
    shutil.copytree(tiny_model_dir, copy)
    model_file = next(copy.glob("*.joblib"))
    model_file.write_bytes(model_file.read_bytes() + b"\x00")
    monkeypatch.setenv("PHISHGUARD_MODEL_DIR", str(copy))
    predict_module.clear_model_cache()
    code = cli.main(["check", PHISHING_LIKE])
    assert code == 2
    assert "SHA-256" in capsys.readouterr().err
    predict_module.clear_model_cache()


# --------------------------------------------------------------------------------------------------
# batch
# --------------------------------------------------------------------------------------------------


def _write_input(path: Path, urls: list[str], header: str = "url") -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([header, "comment"])
        for index, url in enumerate(urls):
            writer.writerow([url, f"row {index}"])


def _read_output(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_batch_writes_one_row_per_input_row_and_marks_bad_rows(tiny_cli, tmp_path, capsys):
    urls = [PHISHING_LIKE, "", LEGITIMATE_LIKE, "javascript:alert(1)", 'https://example.org/a,b?q="x"', "https://pаypal.com/"]
    source, target = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(source, urls)

    code = cli.main(["batch", str(source), str(target)])

    rows = _read_output(target)
    assert code == 0
    assert list(rows[0]) == ["url", "label", "probability", "risk_level", "reasons", "error"]
    assert [row["url"] for row in rows] == urls
    assert rows[0]["label"] == "phishing" and rows[0]["risk_level"] == "High" and rows[0]["error"] == ""
    assert 0.0 <= float(rows[0]["probability"]) <= 1.0 and rows[0]["reasons"]
    assert rows[2]["label"] == "legitimate"
    for bad in (1, 3):
        assert rows[bad]["label"] == "" and rows[bad]["probability"] == "" and rows[bad]["error"]
    assert rows[4]["error"] == "" and rows[5]["error"] == ""
    assert "processed 6" in capsys.readouterr().err


def test_batch_streams_the_input_in_chunks(tiny_cli, tmp_path, capsys):
    urls = [f"https://www.gardenbooks{index}.com/page" for index in range(25)]
    source, target = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(source, urls)
    code = cli.main(["batch", str(source), str(target), "--chunk-size", "10"])
    progress = [line for line in capsys.readouterr().err.splitlines() if "processed" in line]
    assert code == 0
    assert len(_read_output(target)) == 25
    assert len(progress) == 3 and "processed 10" in progress[0] and "processed 25" in progress[-1]


def test_batch_exits_1_without_a_url_column(tiny_cli, tmp_path, capsys):
    source = tmp_path / "in.csv"
    _write_input(source, [PHISHING_LIKE], header="address")
    code = cli.main(["batch", str(source), str(tmp_path / "out.csv")])
    assert code == 1
    assert "'url'" in capsys.readouterr().err
    assert not (tmp_path / "out.csv").exists()


def test_batch_exits_1_when_the_input_file_is_missing(tiny_cli, tmp_path, capsys):
    code = cli.main(["batch", str(tmp_path / "nothing.csv"), str(tmp_path / "out.csv")])
    assert code == 1
    assert "Error:" in capsys.readouterr().err


def test_batch_exits_2_when_there_is_no_model(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PHISHGUARD_MODEL_DIR", str(tmp_path / "empty"))
    predict_module.clear_model_cache()
    source = tmp_path / "in.csv"
    _write_input(source, [PHISHING_LIKE])
    assert cli.main(["batch", str(source), str(tmp_path / "out.csv")]) == 2


# --------------------------------------------------------------------------------------------------
# real processes: exit codes and console encoding
# --------------------------------------------------------------------------------------------------


def _run(arguments: list[str], model_dir: Path, **extra_env: str) -> subprocess.CompletedProcess:
    environment = {**os.environ, "PHISHGUARD_MODEL_DIR": str(model_dir), **extra_env}
    return subprocess.run(
        [sys.executable, "-m", "phishguard.cli", *arguments], capture_output=True, timeout=120, env=environment
    )


def test_process_exit_codes_are_0_1_and_2(tiny_model_dir, tmp_path):
    assert _run(["check", PHISHING_LIKE], tiny_model_dir).returncode == 0
    assert _run(["check", "javascript:alert(1)"], tiny_model_dir).returncode == 1
    assert _run(["check", PHISHING_LIKE], tmp_path).returncode == 2


def test_a_console_that_cannot_print_the_characters_does_not_crash_the_cli(tiny_model_dir):
    process = _run(["check", "https://pаypal.com/\U0001F600"], tiny_model_dir, PYTHONIOENCODING="cp1252")
    assert process.returncode == 0, process.stderr.decode("cp1252", errors="replace")
    assert b"\\u0430" in process.stdout  # the Cyrillic letter is shown escaped instead of crashing


@pytest.mark.parametrize(
    "what, expected",
    [
        ("all", ["baselines", "model:test", "limit", "release"]),
        ("baselines", ["baselines"]),
        ("model", ["model:test"]),
        ("validation", ["model:validation"]),
        ("limit", ["limit"]),
        ("release", ["release"]),
    ],
)
def test_evaluate_runs_the_parts_that_were_asked_for(what, expected, monkeypatch):
    # "release" is the scorecard with the target table; "all" ends with it. It is always that of the live
    # release (v1.7): those before it score sets that were seen, or are validation or training data now, and
    # would put the model on their records. "limit" (v1.3) is the table behind the long-tail limit.
    from phishguard import evaluate, scorecard, scorecard_v12, scorecard_v13, scorecard_v14, scorecard_v15, scorecard_v16, scorecard_v17

    calls: list[str] = []
    monkeypatch.setattr(evaluate, "run_baselines", lambda: calls.append("baselines"))
    monkeypatch.setattr(evaluate, "evaluate_model", lambda split: calls.append(f"model:{split}"))
    monkeypatch.setattr(scorecard_v14, "run_release", lambda: calls.append("release of v1.4"))
    monkeypatch.setattr(scorecard_v15, "run_release", lambda: calls.append("release of v1.5"))
    monkeypatch.setattr(scorecard_v16, "run_release", lambda: calls.append("release of v1.6"))
    monkeypatch.setattr(scorecard_v16, "write_limit_options", lambda: calls.append("limit of v1.6"))
    monkeypatch.setattr(scorecard_v17, "run_release", lambda: calls.append("release"))
    monkeypatch.setattr(scorecard_v17, "write_limit_options", lambda: calls.append("limit"))
    monkeypatch.setattr(scorecard_v13, "run_release", lambda: calls.append("the scorecard of v1.3"))
    monkeypatch.setattr(scorecard_v12, "run_release", lambda: calls.append("the scorecard of v1.2"))
    monkeypatch.setattr(scorecard, "run_release", lambda: calls.append("the scorecard of v1.1"))
    assert cli.main(["evaluate", "--what", what]) == 0
    assert calls == expected


def test_the_installed_console_script_works(tiny_model_dir):
    script = Path(sys.executable).with_name("phishguard.exe" if os.name == "nt" else "phishguard")
    assert script.is_file()
    environment = {**os.environ, "PHISHGUARD_MODEL_DIR": str(tiny_model_dir)}
    process = subprocess.run([str(script), "check", LEGITIMATE_LIKE, "--json"], capture_output=True, timeout=120, env=environment)
    assert process.returncode == 0
    assert json.loads(process.stdout)["label"] == "legitimate"
