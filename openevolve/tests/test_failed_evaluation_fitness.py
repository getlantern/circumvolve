"""
A timed-out or failed evaluation never scored the program, so its fitness
is zero: the boolean timeout flag must not count as a 1.0 metric.
"""

import asyncio
import os
import tempfile
import unittest

from openevolve.config import EvaluatorConfig
from openevolve.evaluation_result import EvaluationResult
from openevolve.evaluator import Evaluator
from unittest import mock

from openevolve.utils.metrics_utils import EVALUATION_FAILED, get_fitness_score

EVAL = """
import time

def evaluate(program_path):
    with open(program_path) as f:
        code = f.read()
    if '# SLEEP' in code:
        time.sleep(5)
    if 'RAISE' in code:
        raise RuntimeError("boom")
    if "SCORED" in code:
        return {"combined_score": 0.5}
    if "BADTYPE" in code:
        return 42
    return {"score": 0.5}

def evaluate_stage1(program_path, program_id=None):
    with open(program_path) as f:
        code = f.read()
    if "# SLEEP" in code:
        time.sleep(5)
    if "# RAISE" in code:
        raise RuntimeError("boom")
    if "S1NONE" in code:
        return None
    if "S1FLAGGED" in code:
        return {"combined_score": 0.9, "timeout": True}
    return {"combined_score": 0.5, "stage1_passed": 1.0, "warm": True}

def evaluate_stage2(program_path, program_id=None):
    with open(program_path) as f:
        code = f.read()
    if "S2NONE" in code:
        return None
    if "S2FLAGGED" in code:
        return {"combined_score": 0.9, "timeout": True}
    if "S2SLEEP" in code:
        time.sleep(5)
    if "S2RAISE" in code:
        raise RuntimeError("boom")
    return {"combined_score": 0.6, "stage2_passed": 1.0}

def evaluate_stage3(program_path, program_id=None):
    with open(program_path) as f:
        code = f.read()
    if "S3NONE" in code:
        return None
    if "S3FLAGGED" in code:
        return {"combined_score": 0.9, "timeout": True}
    if "S3SLEEP" in code:
        time.sleep(5)
    if "S3RAISE" in code:
        raise RuntimeError("boom")
    return {"combined_score": 0.7, "stage3_passed": 1.0}
"""


class TestFailedEvaluationFitness(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False)
        f.write(EVAL)
        f.close()
        self.path = f.name

    def tearDown(self):
        os.unlink(self.path)

    def _metrics(self, code, cascade=False, llm=False):
        config = EvaluatorConfig()
        config.timeout = 1
        config.max_retries = 0
        config.cascade_evaluation = cascade
        config.cascade_thresholds = [0.0, 0.0]
        config.use_llm_feedback = llm
        ev = Evaluator(config=config, evaluation_file=self.path,
                       llm_ensemble=mock.MagicMock() if llm else None, prompt_sampler=None)
        # An LLM that likes everything.
        with mock.patch.object(Evaluator, "_llm_evaluate", mock.AsyncMock(return_value={"quality": 0.8})):
            return asyncio.run(ev.evaluate_program(code, "p"))

    def test_llm_feedback_cant_revive_a_failure(self):
        for code, cascade in [("# SLEEP", False), ("# RAISE", False), ("# BADTYPE", False),
                              ("# SLEEP", True), ("# RAISE", True)]:
            m = self._metrics(code, cascade=cascade, llm=True)
            self.assertEqual(m["combined_score"], 0.0, (code, cascade, m))
            self.assertNotIn("llm_average", m, (code, cascade))
            self.assertEqual(get_fitness_score(m, []), 0.0, (code, cascade))

    def test_llm_feedback_still_blends_into_success(self):
        m = self._metrics("# SCORED", llm=True)
        self.assertAlmostEqual(m["combined_score"], 0.5 * 0.7 + 0.8 * 0.3)
        m = self._metrics("# fine", cascade=True, llm=True)
        self.assertAlmostEqual(m["combined_score"], 0.7 * 0.7 + 0.8 * 0.3)
        # The merge keeps every stage's booleans booleans.
        self.assertIs(m["warm"], True)

    def test_failed_later_stage_stays_failed_through_the_merge(self):
        # A stage returning None is a failed evaluation; merging it with
        # the earlier stages keeps its boolean marker, so LLM feedback
        # can't blend into it and its fitness is zero.
        # The thresholds are 0.0, so only the failure marker stops a stage.
        for code in ("# S1NONE", "# S2NONE", "# S3NONE"):
            m = self._metrics(code, cascade=True, llm=True)
            self.assertIs(m[EVALUATION_FAILED], True, code)
            self.assertEqual(m["combined_score"], 0.0, code)
            self.assertNotIn("llm_average", m, code)
            self.assertEqual(get_fitness_score(m, []), 0.0, code)

    def test_failed_first_stage_scores_zero_raw(self):
        # A stage-one result marked failed ends the cascade with a raw
        # combined_score of zero, which the target check reads, not its own.
        m = self._metrics("# S1FLAGGED", cascade=True)
        self.assertEqual(m["combined_score"], 0.0, m)

    def test_every_failed_stage_scores_zero_raw(self):
        # Whichever stage fails or times out, the combined_score leaving the
        # evaluator is zero, not an earlier stage's score or its own.
        for code in ("# S1FLAGGED", "# S2FLAGGED", "# S3FLAGGED", "# S2SLEEP", "# S3SLEEP"):
            m = self._metrics(code, cascade=True)
            self.assertTrue(m.get("timeout"), (code, m))
            self.assertEqual(m["combined_score"], 0.0, (code, m))

    def test_a_raising_later_stage_fails(self):
        # A later stage that raises marks the result failed, so it scores
        # zero like a timeout, not the earlier stage's score.
        for code in ("# S2RAISE", "# S3RAISE"):
            m = self._metrics(code, cascade=True)
            self.assertIs(m.get(EVALUATION_FAILED), True, (code, m))
            self.assertEqual(m["combined_score"], 0.0, (code, m))

    def test_failures_dont_touch_the_evaluators_dict(self):
        # A later stage's failure marks and zeroes a copy, never the dict
        # stage one returned, which an evaluator may hand out again.
        shared = {"combined_score": 0.5, "stage1_passed": 1.0}
        ev = Evaluator(config=EvaluatorConfig(), evaluation_file=self.path)
        res = ev._process_evaluation_result(shared)
        res.metrics[EVALUATION_FAILED] = True
        res.metrics["combined_score"] = 0.0
        self.assertEqual(shared, {"combined_score": 0.5, "stage1_passed": 1.0})
        cached = EvaluationResult(metrics={"combined_score": 0.5}, artifacts={"log": "ok"})
        res = ev._process_evaluation_result(cached)
        res.metrics[EVALUATION_FAILED] = True
        res.artifacts["failure_stage"] = "stage2"
        self.assertEqual((cached.metrics, cached.artifacts), ({"combined_score": 0.5}, {"log": "ok"}))

    def test_convergence_skips_failures(self):
        from openevolve.process_parallel import convergence_score

        failed = {"validation_accuracy": 0.35, EVALUATION_FAILED: True, "combined_score": 0.0}
        self.assertIsNone(convergence_score(failed, "validation_accuracy"))
        self.assertIsNone(convergence_score({"stage1_passed": 1.0, EVALUATION_FAILED: True}, "combined_score"))
        self.assertIsNone(convergence_score({"loss": -0.8, "timeout": True}, "loss"))
        self.assertEqual(convergence_score({"validation_accuracy": 0.3}, "validation_accuracy"), 0.3)
        self.assertEqual(convergence_score({"a": 0.2, "b": 0.4}, "combined_score"), 0.30000000000000004)

    def test_failure_flags_beat_combined_score(self):
        self.assertEqual(get_fitness_score({"combined_score": 0.24, "timeout": True}, []), 0.0)
        self.assertEqual(get_fitness_score({"combined_score": 0.24, EVALUATION_FAILED: True}, []), 0.0)
        self.assertEqual(get_fitness_score({"combined_score": 0.24, "timeout": False}, []), 0.24)
        self.assertEqual(get_fitness_score({"combined_score": 0.24, "error": 3.0}, []), 0.24)

    def test_failures_are_marked(self):
        for code, cascade in [("# RAISE", False), ("# BADTYPE", False), ("# RAISE", True)]:
            self.assertIs(self._metrics(code, cascade=cascade)[EVALUATION_FAILED], True, (code, cascade))
        self.assertNotIn(EVALUATION_FAILED, self._metrics("# fine"))

    def test_timeout_scores_zero(self):
        m = self._metrics("# SLEEP")
        self.assertTrue(m.get("timeout"))
        self.assertEqual(m["combined_score"], 0.0)
        self.assertEqual(get_fitness_score(m, ["success_rate", "family"]), 0.0)

    def test_error_scores_zero(self):
        m = self._metrics("# RAISE")
        self.assertEqual(m["combined_score"], 0.0)
        self.assertEqual(get_fitness_score(m, []), 0.0)

    def test_unexpected_result_scores_zero(self):
        m = self._metrics("# BADTYPE")
        self.assertEqual(m["combined_score"], 0.0)

    def test_success_unchanged(self):
        m = self._metrics("# fine")
        self.assertEqual(get_fitness_score(m, []), 0.5)

    def test_fitness_of_error_markers_without_combined_score(self):
        self.assertEqual(get_fitness_score({"error": 0.0, "timeout": True}, []), 0.0)
        self.assertEqual(get_fitness_score({"error": 0.0, "stage1_passed": 0.0, "timeout": True}, ["x"]), 0.0)
        self.assertEqual(get_fitness_score({"score": 0.8}, []), 0.8)

    def test_numeric_error_metric_is_a_metric(self):
        # attention_optimization's evaluator reports "error" on success.
        m = {"error": 0.1, "speedup": 1.5, "runtime": 0.3, "compile_time": 0.0,
             "size_ratio": 1.0, "optimization_score": 1.0}
        self.assertAlmostEqual(get_fitness_score(m, []), (0.1 + 1.5 + 0.3 + 0 + 1 + 1) / 6)
        self.assertAlmostEqual(get_fitness_score({"score": 0.8, "error": 0.0}, []), 0.4)
        self.assertAlmostEqual(get_fitness_score({"error": 0.5, "timeout": False}, []), 0.25)


if __name__ == "__main__":
    unittest.main()


class TestTargetSkipsFailures(unittest.TestCase):
    def test_target_check_skips_a_failed_evaluation(self):
        # process_parallel's target check: a failed or timed-out result with
        # a raw score at the target doesn't count as reaching it.
        import inspect

        from openevolve import process_parallel

        src = inspect.getsource(process_parallel)
        self.assertIn("and not evaluation_failed(child_program.metrics)", src)
        self.assertNotIn("or not evaluation_failed(child_program.metrics)", src)
