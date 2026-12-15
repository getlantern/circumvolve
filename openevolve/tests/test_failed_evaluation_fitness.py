"""
A timed-out or failed evaluation never scored the program, so its fitness
is zero: the boolean timeout flag must not count as a 1.0 metric.
"""

import asyncio
import os
import tempfile
import unittest

from openevolve.config import EvaluatorConfig
from openevolve.evaluator import Evaluator
from openevolve.utils.metrics_utils import get_fitness_score

EVAL = """
import time

def evaluate(program_path):
    with open(program_path) as f:
        code = f.read()
    if 'SLEEP' in code:
        time.sleep(5)
    if 'RAISE' in code:
        raise RuntimeError("boom")
    if 'BADTYPE' in code:
        return 42
    return {"score": 0.5}
"""


class TestFailedEvaluationFitness(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False)
        f.write(EVAL)
        f.close()
        self.path = f.name

    def tearDown(self):
        os.unlink(self.path)

    def _metrics(self, code):
        config = EvaluatorConfig()
        config.timeout = 1
        config.max_retries = 0
        config.cascade_evaluation = False
        ev = Evaluator(config=config, evaluation_file=self.path, llm_ensemble=None, prompt_sampler=None)
        return asyncio.run(ev.evaluate_program(code, "p"))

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
