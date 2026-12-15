"""The QUIC-Glamour evaluator: scores a glamour spec (glamour DESIGN.md §19.3).

The stages run inside one evaluate() call, cheapest first, and not as
OpenEvolve's cascade: the cascade keeps an earlier stage's score as the
program's fitness when a later stage times out, so a spec that passed only
loopback could rank as an elite. Here the fitness is zero unless the last
stage scored it.

1. Parse and base check: strip the EVOLVE-BLOCK lines, parse the JSON, and
   refuse a candidate whose sections outside rules and defs differ from the
   scenario's base.
2. Compile: `glamour check --max-level N --json`. An error scores zero and
   is returned as an artifact; each note or warning counts against the
   score.
3. Cache: the result of the same content (the hash without the name) is
   reused within the run, vantage point and UTC day.
4. Loopback: glamour-loop's in-process transfer, a full handshake and the
   transfer echoed byte for byte, run several times; every run must pass.
   Its wire bytes against the empty spec's give the overhead penalty.
5. OpenGFW: the offline fitness for G4a's separate, non-deployable archive,
   the success rate of k transfers through OpenGFW in docker, after a
   control (the empty spec, which OpenGFW must block) proves the censor is
   active. With fitness "loopback" this stage is skipped and a passing
   loopback scores 1: for testing the pipeline only, never a search.
"""

import json
import logging
import os
import statistics
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import glamour_spec as gs  # noqa: E402
import opengfw  # noqa: E402
from families import family_name, family_of  # noqa: E402

try:
    from openevolve.evaluation_result import EvaluationResult
except ImportError:  # running without OpenEvolve on the path

    @dataclass
    class EvaluationResult:
        metrics: dict
        artifacts: dict = field(default_factory=dict)


logger = logging.getLogger(__name__)

EMPTY_SPEC = b'{"shaping":1}'


@dataclass
class Settings:
    scenario: str = "rules-only"
    country: str = "cn"
    max_level: int = 6
    run_id: str = "dev"
    vantage: str = "docker-opengfw"
    fitness: str = "opengfw"
    forbidden_domain: str = "blocked.example"
    glamour_bin: str = "bin/glamour"
    harness_bin: str = "bin/glamour-loop"
    transfer_bytes: int = 64 * 1024
    loopback_runs: int = 3
    opengfw_runs: int = 3
    run_timeout_s: int = 20
    cache_dir: str = "cache"
    weights: gs.Weights = field(default_factory=gs.Weights)

    def path(self, p: str) -> str:
        return p if os.path.isabs(p) else os.path.join(HERE, p)


def config_path() -> str:
    return (
        os.environ.get("QUIC_GLAMOUR_CONFIG")
        or os.environ.get("OPENEVOLVE_CONFIG_PATH")
        or os.path.join(HERE, "config.yaml")
    )


def load_settings(path: Optional[str] = None) -> Settings:
    path = path or config_path()
    try:
        with open(path, encoding="utf-8") as f:
            sc = (yaml.safe_load(f) or {}).get("scenario_config", {}) or {}
    except OSError:
        sc = {}
    s = Settings()
    for k, v in sc.items():
        if k == "weights":
            s.weights = gs.Weights(**v)
        elif hasattr(s, k):
            setattr(s, k, type(getattr(s, k))(v))
    if s.transfer_bytes < 50_000 or s.transfer_bytes > 100_000:
        raise ValueError("transfer_bytes must be 50–100 KB (§17.7)")
    return s


def load_base(s: Settings) -> dict:
    with open(os.path.join(HERE, "scenarios", s.scenario + ".json"), encoding="utf-8") as f:
        return json.load(f)


def compile_spec(s: Settings, spec_path: str) -> gs.CompileResult:
    try:
        p = subprocess.run(
            [s.path(s.glamour_bin), "check", "--max-level", str(s.max_level), "--json", spec_path],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return gs.CompileResult(ok=False, error=f"running glamour check: {e}")
    return gs.parse_check(p.stdout, p.returncode, p.stderr)


def loopback(s: Settings, spec_path: str) -> list:
    """Runs glamour-loop's loopback transfer loopback_runs times."""
    runs = []
    for _ in range(s.loopback_runs):
        try:
            p = subprocess.run(
                [s.path(s.harness_bin), "loopback", "--spec", spec_path, "--sni", s.forbidden_domain,
                 "--bytes", str(s.transfer_bytes), "--timeout", f"{s.run_timeout_s}s"],
                capture_output=True, text=True, timeout=s.run_timeout_s + 15,
            )
            got = gs.parse_runs(p.stdout)
            runs.append(got[0] if got else {"stage": "none", "error": p.stderr.strip()[-500:] or f"exit {p.returncode}"})
        except (OSError, subprocess.TimeoutExpired) as e:
            runs.append({"stage": "none", "error": str(e)})
    return runs


def passed(runs: list) -> bool:
    return bool(runs) and all(r.get("stage") == "done" and r.get("byte_exact") for r in runs)


def median_wire(runs: list) -> float:
    return float(statistics.median(r.get("wire_bytes", 0) for r in runs))


def _with_spec(data: bytes, fn):
    fd, path = tempfile.mkstemp(suffix=".json", prefix="quic-glamour-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return fn(path)
    finally:
        os.unlink(path)


def baseline_wire(s: Settings, cache: gs.ResultCache) -> float:
    """The empty spec's median loopback wire bytes, once per run and day."""
    key = f"baseline-{s.transfer_bytes}"
    hit = cache.get(key)
    if hit:
        return hit["wire_bytes"]
    runs = _with_spec(EMPTY_SPEC, lambda p: loopback(s, p))
    if not passed(runs):
        raise RuntimeError(f"the empty spec failed loopback: {runs}")
    w = median_wire(runs)
    cache.put(key, {"wire_bytes": w, "runs": runs})
    return w


def control_blocked(s: Settings, cache: gs.ResultCache) -> dict:
    """Runs the empty spec through OpenGFW, which must block every run,
    once per run and day; a passing control voids the batch (§19.4)."""
    hit = cache.get("control-opengfw")
    if hit:
        return hit
    r = opengfw.run(EMPTY_SPEC, s.forbidden_domain, s.opengfw_runs, s.transfer_bytes, s.run_timeout_s)
    out = {"blocked": r["success_rate"] == 0, "success_rate": r["success_rate"]}
    if out["blocked"]:
        cache.put("control-opengfw", out)
    return out


def _zero(stage: str, error: str, family_index: int = 0, **artifacts) -> EvaluationResult:
    return EvaluationResult(
        metrics={"combined_score": 0.0, "success_rate": 0.0, "family": float(family_index), "loopback_ok": 0.0},
        artifacts={"stage": stage, "error": error, **artifacts},
    )


def _summary(runs: list) -> str:
    return "; ".join(
        f"{r.get('stage')}{'' if r.get('byte_exact') else ' (not byte-exact)'}"
        f"{', ' + r['error'] if r.get('error') else ''}, {r.get('wire_bytes', 0)} wire bytes"
        for r in runs
    )


def evaluate(program_path: str, settings: Optional[Settings] = None) -> EvaluationResult:
    s = settings or load_settings()
    with open(program_path, encoding="utf-8") as f:
        text = f.read()
    try:
        spec = gs.load_candidate(text)
    except gs.CandidateError as e:
        return _zero("parse", str(e))
    why = gs.check_base(spec, load_base(s))
    if why:
        return _zero("base", why)

    data = json.dumps(spec).encode()
    return _with_spec(data, lambda path: _evaluate_spec(s, path, data))


def _evaluate_spec(s: Settings, path: str, data: bytes) -> EvaluationResult:
    cr = compile_spec(s, path)
    if not cr.ok:
        return _zero("compile", cr.error, max_level=s.max_level)
    fam, unknown = family_of(cr.uses)
    notes = cr.notes + cr.warnings
    info = {
        "class": cr.cls,
        "level": cr.level,
        "uses": ", ".join(cr.uses) or "(no rules)",
        "family": family_name(fam),
        "content_hash": cr.content_hash,
        "compile_notes": "\n".join(notes),
    }
    if unknown:
        info["unknown_vocab_entries"] = ", ".join(unknown)

    day = datetime.now(timezone.utc).date().isoformat()
    cache = gs.ResultCache(s.path(s.cache_dir), s.run_id, s.vantage, day)
    key = gs.cache_key(cr.content_hash, s.scenario, s.max_level)
    hit = cache.get(key)
    if hit:
        return EvaluationResult(metrics=hit["metrics"], artifacts={**hit["artifacts"], "cached": f"{s.run_id}/{s.vantage}/{day}"})

    runs = loopback(s, path)
    if not passed(runs):
        r = _zero("loopback", "the transfer didn't complete byte for byte with no censor", fam, loopback=_summary(runs), **info)
        cache.put(key, {"metrics": r.metrics, "artifacts": r.artifacts})
        return r
    try:
        ratio = gs.overhead_ratio(median_wire(runs), baseline_wire(s, cache))
    except RuntimeError as e:
        return _zero("baseline", str(e), fam, **info)

    if s.fitness == "loopback":
        rate, stage, extra = 1.0, "loopback", {"fitness": "loopback only: no censor, for testing the pipeline"}
    else:
        try:
            control = control_blocked(s, cache)
            if not control["blocked"]:
                return _zero("void", f"the empty spec passed OpenGFW in {control['success_rate']:.0%} of runs, "
                             "so the censor isn't active; not scored", fam, **info)
            og = opengfw.run(data, s.forbidden_domain, s.opengfw_runs, s.transfer_bytes, s.run_timeout_s)
        except opengfw.StageError as e:
            return _zero("opengfw", str(e), fam, **info)
        rate, stage = og["success_rate"], "opengfw"
        extra = {"opengfw": _summary(og["runs"]) or "no runs reported", "fitness": "OpenGFW in docker: offline, not deployable"}

    combined = gs.score(rate, len(notes), ratio, s.weights)
    metrics = {
        "combined_score": combined,
        "success_rate": rate,
        "family": float(fam),
        "loopback_ok": 1.0,
        "overhead_ratio": ratio,
        "level": float(cr.level),
        "compile_notes": float(len(notes)),
    }
    artifacts = {"stage": stage, "loopback": _summary(runs), **info, **extra}
    cache.put(key, {"metrics": metrics, "artifacts": artifacts})
    return EvaluationResult(metrics=metrics, artifacts=artifacts)


if __name__ == "__main__":
    import argparse

    logging.basicConfig(level=logging.INFO)
    ap = argparse.ArgumentParser(description="Score one QUIC-Glamour candidate")
    ap.add_argument("program_path")
    ap.add_argument("--config", help="config.yaml with scenario_config")
    a = ap.parse_args()
    res = evaluate(a.program_path, load_settings(a.config))
    print(json.dumps({"metrics": res.metrics, "artifacts": res.artifacts}, indent=2))
