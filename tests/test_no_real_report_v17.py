"""No test writes into the real reports folder (v1.7).

A test of the order of `phishguard evaluate` replaced the steps of the release it knew. When 1.7 became the live release,
the real scorecard of 1.7 ran inside the suite and wrote reports/ again; the record of set G stayed as it was only because
the same model and recipe count as the same use. Now every step of the evaluation is stopped when it is called without a
folder of its own, as the build steps are (D-143).
"""

from __future__ import annotations

import pytest

from phishguard import cli, evaluate, scorecard_v16, scorecard_v17


@pytest.mark.parametrize(("module", "name"), [(scorecard_v17, "run_release"), (scorecard_v17, "write_limit_options"), (scorecard_v16, "run_release"),
                                             (evaluate, "run_baselines"), (evaluate, "evaluate_model")])
def test_every_step_of_the_evaluation_is_guarded(module, name):
    step = getattr(module, name)  # looked up now: the guard wraps the steps for each test
    assert hasattr(step, "__wrapped__") and "real reports folder" in getattr(step, "guarded_by", "")


def test_a_step_without_a_folder_of_its_own_is_stopped_before_it_reads_or_writes_anything():
    with pytest.raises(AssertionError, match="run_release.*real reports folder"):
        scorecard_v17.run_release()


def test_the_evaluate_command_with_a_step_that_nobody_replaced_is_stopped(monkeypatch):
    monkeypatch.setattr(evaluate, "run_baselines", lambda: None)
    monkeypatch.setattr(evaluate, "evaluate_model", lambda split: None)
    monkeypatch.setattr(scorecard_v17, "write_limit_options", lambda: [])
    with pytest.raises(AssertionError, match="run_release"):
        cli.main(["evaluate"])


def test_with_every_step_replaced_the_evaluate_command_runs_through(evaluation_steps_replaced):
    assert cli.main(["evaluate"]) == 0
