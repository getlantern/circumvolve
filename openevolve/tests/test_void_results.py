"""
A void result (the evaluation function's own mark: it couldn't score the
program) and a timed-out one scored nothing: they stay out of the program
database, where either could take an empty cell and be chosen as a parent,
and out of the evaluation function's cache, which only accept_result writes,
after a result is accepted.
"""

import asyncio
import os
import tempfile
import unittest
from concurrent.futures import Future

from openevolve.config import Config, EvaluatorConfig
from openevolve.database import Program, ProgramDatabase
from openevolve.evaluator import Evaluator
from openevolve.process_parallel import ProcessParallelController, SerializableResult
from openevolve.utils.metrics_utils import (
    EVALUATION_FAILED,
    EVALUATION_VOID,
    evaluation_failed,
    get_fitness_score,
    kept_out_of_database,
)

EVAL = """
import json, os

ACCEPTED = os.environ["ACCEPTED_LOG"]

def evaluate(program_path):
    with open(program_path) as f:
        code = f.read()
    if "VOID" in code:
        return {"combined_score": 0.0, "evaluation_void": True}
    return {"combined_score": 0.5}

def accept_result(metrics, artifacts):
    if "RAISE" in json.dumps(artifacts):
        raise RuntimeError("cache disk full")
    with open(ACCEPTED, "a") as f:
        f.write(json.dumps({"metrics": metrics, "artifacts": artifacts}) + "\\n")
"""


def _done(result):
    f = Future()
    f.set_result(result)
    return f


def _result(i, metrics):
    child = Program(id=f"c{i}", code=f"code {i}", language="json", parent_id="parent", metrics=metrics)
    return SerializableResult(
        child_program_dict=child.to_dict(),
        parent_id="parent",
        artifacts={"content_hash": f"h{i}"},
        iteration=i,
    )


class TestVoidMarks(unittest.TestCase):
    def test_void_is_a_failure_kept_out(self):
        void = {"combined_score": 0.7, EVALUATION_VOID: True}
        self.assertTrue(evaluation_failed(void))
        self.assertTrue(kept_out_of_database(void))
        self.assertEqual(get_fitness_score(void, []), 0.0)

    def test_timeout_is_kept_out(self):
        self.assertTrue(kept_out_of_database({"combined_score": 0.0, "timeout": True}))

    def test_an_ordinary_failure_or_score_stays_in(self):
        # A raising evaluation scores zero but stays: it is the program's.
        self.assertFalse(kept_out_of_database({"combined_score": 0.0, EVALUATION_FAILED: True}))
        self.assertFalse(kept_out_of_database({"combined_score": 0.5}))
        # Only the boolean marks count.
        self.assertFalse(kept_out_of_database({"combined_score": 0.5, EVALUATION_VOID: 1.0, "timeout": 0.0}))


class TestControllerKeepsVoidsOut(unittest.TestCase):
    def _run(self, metrics_list, checkpoint_interval=100, checkpoints=None):
        config = Config()
        config.checkpoint_interval = checkpoint_interval
        config.database.in_memory = True
        config.database.num_islands = 1
        config.evaluator.parallel_evaluations = 1
        config.early_stopping_patience = None
        db = ProgramDatabase(config.database)
        db.add(Program(id="parent", code="parent", language="json", metrics={"combined_score": 0.1}))
        accepted = []
        ctl = ProcessParallelController(
            config, "unused.py", db, accept_result=lambda m, a: accepted.append((dict(m), dict(a or {})))
        )
        ctl.executor = object()
        results = iter(_result(i, m) for i, m in enumerate(metrics_list, start=1))
        ctl._submit_iteration = lambda iteration, island_id=None: _done(next(results))
        asyncio.run(ctl.run_evolution(1, len(metrics_list),
                                      checkpoint_callback=(checkpoints.append if checkpoints is not None else None)))
        return db, accepted

    def test_void_and_timed_out_results_never_reach_the_database_or_the_cache(self):
        db, accepted = self._run([
            {"combined_score": 0.0, EVALUATION_VOID: True},
            {"combined_score": 0.0, "timeout": True},
            {"combined_score": 0.6, "success_rate": 0.6},
            {"combined_score": 0.0, EVALUATION_FAILED: True},
        ])
        self.assertNotIn("c1", db.programs)
        self.assertNotIn("c2", db.programs)
        self.assertIn("c3", db.programs)
        self.assertIn("c4", db.programs)
        # Accepted after the add, with the result as received, in order.
        self.assertEqual([a["content_hash"] for _, a in accepted], ["h3", "h4"])
        self.assertEqual(accepted[0][0]["combined_score"], 0.6)
        for pid in ("c1", "c2"):
            self.assertFalse(any(pid in island for island in db.islands))
            self.assertNotIn(pid, db.get_artifacts(pid) or {})

    def test_a_void_iteration_still_checkpoints_earlier_work(self):
        checkpoints = []
        self._run([
            {"combined_score": 0.5},
            {"combined_score": 0.0, EVALUATION_VOID: True},
            {"combined_score": 0.6},
            {"combined_score": 0.0, "timeout": True},
        ], checkpoint_interval=2, checkpoints=checkpoints)
        self.assertEqual(checkpoints, [2, 4])

    def test_a_void_never_becomes_the_best(self):
        db, _ = self._run([{"combined_score": 0.99, EVALUATION_VOID: True}])
        self.assertEqual(db.best_program_id, "parent")


class TestEvaluatorAcceptResult(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.log = os.path.join(d, "accepted.jsonl")
        os.environ["ACCEPTED_LOG"] = self.log
        self.path = os.path.join(d, "eval.py")
        with open(self.path, "w") as f:
            f.write(EVAL)
        self.evaluator = Evaluator(EvaluatorConfig(timeout=5, max_retries=0), self.path, suffix=".json")

    def tearDown(self):
        os.environ.pop("ACCEPTED_LOG", None)

    def _accepted(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [line for line in f if line.strip()]

    def test_accept_reaches_the_evaluation_function(self):
        self.evaluator.accept_result({"combined_score": 0.5}, {"content_hash": "h"})
        self.assertEqual(len(self._accepted()), 1)

    def test_a_void_or_timed_out_result_is_never_accepted(self):
        self.evaluator.accept_result({"combined_score": 0.0, EVALUATION_VOID: True}, {"content_hash": "h"})
        self.evaluator.accept_result({"combined_score": 0.0, "timeout": True}, {"content_hash": "h"})
        self.assertEqual(self._accepted(), [])

    def test_a_failing_hook_is_logged_not_raised(self):
        with self.assertLogs("openevolve.evaluator", level="WARNING"):
            self.evaluator.accept_result({"combined_score": 0.5}, {"x": "RAISE"})

    def test_evaluation_itself_never_accepts(self):
        m = asyncio.run(self.evaluator.evaluate_program("rules", "p1"))
        v = asyncio.run(self.evaluator.evaluate_program("VOID", "p2"))
        self.assertEqual(m["combined_score"], 0.5)
        self.assertTrue(v[EVALUATION_VOID])
        self.assertEqual(v["combined_score"], 0.0)
        self.assertEqual(self._accepted(), [])

    def test_an_evaluation_function_without_the_hook_is_fine(self):
        path = os.path.join(os.path.dirname(self.path), "plain.py")
        with open(path, "w") as f:
            f.write("def evaluate(p):\n    return {'combined_score': 1.0}\n")
        ev = Evaluator(EvaluatorConfig(timeout=5, max_retries=0), path, suffix=".json")
        ev.accept_result({"combined_score": 1.0}, {})


if __name__ == "__main__":
    unittest.main()


class SeedEvaluator:
    """Stands in for the Evaluator at startup: a program whose code holds
    VOID comes back void, others scored, each with artifacts naming it."""

    def __init__(self):
        self.accepted, self.pending, self.calls = [], {}, []

    async def evaluate_program(self, code, program_id):
        self.calls.append(code)
        self.pending[program_id] = {"content_hash": program_id}
        if "VOID" in code:
            return {"combined_score": 0.0, EVALUATION_VOID: True}
        return {"combined_score": 0.4}

    def get_pending_artifacts(self, program_id):
        return self.pending.pop(program_id, None)

    def accept_result(self, metrics, artifacts):
        if not kept_out_of_database(metrics):
            self.accepted.append(dict(artifacts or {}))


class TestStartupSeedsKeepVoidsOut(unittest.TestCase):
    def _run(self, seeds, llm, generate=None):
        from unittest.mock import AsyncMock, Mock, patch

        from openevolve.controller import OpenEvolve

        d = tempfile.mkdtemp()
        paths = []
        for i, code in enumerate(seeds):
            p = os.path.join(d, f"seed{i}.json")
            with open(p, "w") as f:
                f.write(code)
            paths.append(p)
        with open(os.path.join(d, "eval.py"), "w") as f:
            f.write("def evaluate(p):\n    return {'combined_score': 0.0}\n")
        config = Config()
        config.database.in_memory = True
        config.database.num_islands = 3
        config.database.seed_programs_paths = paths
        os.environ.setdefault("OPENAI_API_KEY", "test")
        ev = SeedEvaluator()
        with patch("openevolve.controller.Evaluator", return_value=ev):
            oe = OpenEvolve(initial_program_path=paths[0], evaluation_file=os.path.join(d, "eval.py"),
                            config=config, output_dir=d)
        oe.llm_ensemble.generate_with_context = llm
        if generate is not None:
            oe._generate_island_seeds = generate
        with patch("openevolve.controller.ProcessParallelController") as pc:
            ctl = Mock()
            ctl.run_evolution = AsyncMock(return_value=None)
            ctl.shutdown_event.is_set.return_value = False
            pc.return_value = ctl
            asyncio.run(oe.run(iterations=0))
        return oe.database, ev

    def test_a_void_seed_is_never_copied_into_another_island(self):
        # Two seeds for three islands: the third island's variation is made
        # from the last seed, which is void; with the LLM failing, the
        # fallback would copy its metrics.
        async def broken(*a, **k):
            raise RuntimeError("no LLM")

        db, ev = self._run(["{\"rules\": []}", "{\"rules\": [] } VOID"], broken)
        self.assertTrue(db.programs)
        for p in db.programs.values():
            self.assertFalse(kept_out_of_database(p.metrics), p.metadata)
            self.assertNotIn("VOID", p.code)

    def test_startup_fails_plainly_when_every_seed_is_void(self):
        async def void_variation(*a, **k):
            return "```json\nVOID\n```"

        with self.assertRaisesRegex(RuntimeError, "every startup evaluation was void"):
            self._run(["{} VOID", "{\"rules\": []} VOID"], void_variation)

    def test_each_seed_is_evaluated_once(self):
        # The launcher passes the first seed as the initial program too.
        async def broken(*a, **k):
            raise RuntimeError("no LLM")

        seeds = ["{\"rules\": []}", "{\"rules\": [2]}"]
        db, ev = self._run(seeds, broken)
        self.assertEqual(sorted(ev.calls), sorted(seeds))
        first = [p for p in db.programs.values() if p.metadata.get("seed_path", "").endswith("seed0.json")]
        self.assertEqual(len(first), 1)
        self.assertIn(first[0].id, {a.get("content_hash") for a in ev.accepted})

    def test_no_fallback_copies_a_void_seed(self):
        # When variation fails outright, or yields nothing, the controller
        # copies the last seed: never a void one.
        async def raises(*a, **k):
            raise RuntimeError("no variation")

        async def nothing(base, n, start):
            return [base]

        for generate in (raises, nothing):
            db, ev = self._run(["{\"rules\": []}", "{\"rules\": [] } VOID"], None, generate)
            self.assertTrue(db.programs)
            for p in db.programs.values():
                self.assertFalse(kept_out_of_database(p.metrics), (generate, p.metadata))

    def test_a_void_variation_stays_out_and_a_scored_one_is_accepted(self):
        async def variation(*a, **k):
            return "```json\nVARIANT VOID\n```"

        db, ev = self._run(["{\"rules\": []}", "{\"rules\": [1]}"], variation)
        self.assertFalse(any(kept_out_of_database(p.metrics) for p in db.programs.values()))
        # Every program added went through accept_result with its artifacts.
        hashes = {a.get("content_hash") for a in ev.accepted}
        added = {pid for pid in db.programs}
        self.assertTrue(added <= hashes | {None} and hashes - {None} <= added, (hashes, added))
