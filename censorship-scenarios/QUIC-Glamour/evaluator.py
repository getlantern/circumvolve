"""The QUIC-Glamour evaluator: scores a glamour spec (glamour DESIGN.md §19.3).

The stages run inside one evaluate() call, cheapest first, and not as
OpenEvolve's cascade: the cascade keeps an earlier stage's score as the
program's fitness when a later stage times out, so a spec that passed only
loopback could rank as an elite. Here the fitness is zero unless the last
stage scored it.

1. Parse and base check: strip the EVOLVE-BLOCK lines, parse the JSON
   (a repeated key is an error), and refuse a candidate whose sections
   outside rules and defs differ from the scenario's base. Every later
   stage runs the candidate's own bytes, markers stripped.
2. Compile: `glamour check --max-level N --json`. An error scores zero and
   is returned as an artifact; each note or warning counts against the
   score.
3. Cache: the result of the same content (the hash without the name),
   scored the same way, is reused within the run, vantage point and UTC
   day.
4. Loopback: glamour-loop's in-process transfer, a full handshake and the
   transfer echoed byte for byte, run several times; every run must pass.
   Its wire bytes against the empty spec's give the overhead penalty.
5. OpenGFW: the offline fitness for G4a's separate, non-deployable archive,
   the success rate of k transfers through OpenGFW in docker. Two controls
   run first through the same middlebox (§19.4): the empty spec, which the
   censor must cut in every run, and a known-good framing spec, which must
   pass every run. Either going the wrong way voids the batch. With fitness
   "loopback" this stage is skipped and a passing loopback scores 1: for
   testing the pipeline only, never a search.

Every result, failures included, carries an explicit combined_score.
"""

import hashlib
import json
import logging
import os
import statistics
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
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
NEGATIVE, POSITIVE, CANDIDATE = "negative control", "positive control", "candidate"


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
    positive_control: str = "seeds/framing-salamander-compat/00-builtin-salamander-compat.json"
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
        raise InfraError(f"running glamour check: {e}") from e
    if p.returncode not in (0, 1) or len([l for l in p.stdout.splitlines() if l.strip()]) != 1:
        raise InfraError(f"glamour check exited {p.returncode} without one result: {p.stderr.strip()[-500:]}")
    return gs.parse_check(p.stdout, p.returncode, p.stderr)


class InfraError(Exception):
    """The evaluation couldn't run, through no fault of the candidate: a
    binary that won't launch, a harness that hangs past its own timeout or
    dies without a result, docker failing. Such a result is void: zero,
    never cached, so a retry runs it again."""


def loopback(s: Settings, spec_path: str) -> list:
    """Runs glamour-loop's loopback transfer loopback_runs times. A run that
    reports its result, failed or not, is the candidate's; one that doesn't
    raises InfraError."""
    runs = []
    for _ in range(s.loopback_runs):
        try:
            p = subprocess.run(
                [s.path(s.harness_bin), "loopback", "--spec", spec_path, "--sni", s.forbidden_domain,
                 "--bytes", str(s.transfer_bytes), "--timeout", f"{s.run_timeout_s}s"],
                capture_output=True, text=True, timeout=s.run_timeout_s + 15,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise InfraError(f"glamour-loop: {e}") from e
        got = gs.parse_runs(p.stdout)
        if len(got) != 1 or p.returncode not in (0, 1):
            raise InfraError(f"glamour-loop exited {p.returncode} with {len(got)} results: {p.stderr.strip()[-500:]}")
        runs.append(got[0])
    return runs


_file_hashes: dict = {}


def file_hash(path: str) -> str:
    """The SHA-256 of a file, remembered while its size and mtime hold."""
    st = os.stat(path)
    k = (path, st.st_size, st.st_mtime_ns)
    if k not in _file_hashes:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        _file_hashes[k] = h.hexdigest()
    return _file_hashes[k]


def loopback_scope(s: Settings) -> dict:
    """What a loopback result depends on: the harness and its settings."""
    return {
        "glamour_loop": file_hash(s.path(s.harness_bin)),
        "sni": s.forbidden_domain, "transfer_bytes": s.transfer_bytes,
        "loopback_runs": s.loopback_runs, "run_timeout_s": s.run_timeout_s,
    }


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
    key = "baseline-" + gs.cache_key(hashlib.sha256(EMPTY_SPEC).hexdigest(), loopback_scope(s))
    hit = cache.get(key)
    if hit:
        return hit["wire_bytes"]
    runs = _with_spec(EMPTY_SPEC, lambda p: loopback(s, p))
    if not passed(runs):
        raise InfraError(f"the empty spec failed loopback: {_summary(runs)}")
    w = median_wire(runs)
    cache.put(key, {"wire_bytes": w, "runs": runs})
    return w


def censored(run: dict) -> bool:
    """A run the censor cut: the client sent its Initials and the handshake
    timed out with nothing back. A run that failed any other way (no
    datagram sent, an ICMP error, a container fault) says the path is
    broken, not that the censor acted."""
    err = run.get("error") or ""
    return (
        run.get("stage") == "handshake"
        and run.get("wire_bytes_out", 0) > 0
        and run.get("wire_bytes_in", 0) == 0
        and ("timeout" in err or "deadline exceeded" in err)
    )


def control_void(label: str, result: dict, k: int) -> Optional[str]:
    """Why a control voids its batch (§19.4), or None when it went the right
    way: the empty spec must be cut by the censor in every run, and the
    known-good spec must pass every run, which also proves the path to the
    server works."""
    runs = result["runs"]
    if label == NEGATIVE and (len(runs) != k or not all(censored(r) for r in runs)):
        return f"the empty spec wasn't cut by the censor in every run ({_summary(runs) or 'no runs'}); not scored"
    if label == POSITIVE and result["success_rate"] < 1:
        return f"the known-good spec failed on this path ({_summary(runs) or 'no runs'}); not scored"
    return None


def opengfw_batch(s: Settings, data: bytes) -> dict:
    """The controls and the candidate through one middlebox, controls first;
    a control going the wrong way stops the batch."""
    positive = positive_control(s)
    voids = []

    def proceed(label, result):
        why = control_void(label, result, s.opengfw_runs)
        if why:
            voids.append(why)
        return why is None

    out = opengfw.run_batch(
        [(NEGATIVE, EMPTY_SPEC), (POSITIVE, positive), (CANDIDATE, data)],
        s.forbidden_domain, s.opengfw_runs, s.transfer_bytes, s.run_timeout_s, proceed=proceed,
    )
    if not voids and CANDIDATE not in out:
        voids.append("the batch stopped before the candidate ran; not scored")
    return {"void": voids[0] if voids else None, "results": out}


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
    try:
        return _evaluate(program_path, settings)
    except (InfraError, opengfw.StageError) as e:
        return _zero("void", f"the evaluation couldn't run, so it isn't scored or cached: {e}")
    except Exception as e:
        logger.exception("evaluating %s", program_path)
        return _zero("error", f"the evaluator failed: {e!r}")


def _evaluate(program_path: str, settings: Optional[Settings]) -> EvaluationResult:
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

    data = gs.strip_markers(text).encode()
    return _with_spec(data, lambda path: _evaluate_spec(s, path, data))


def positive_control(s: Settings) -> bytes:
    with open(s.path(s.positive_control), encoding="utf-8") as f:
        return gs.strip_markers(f.read()).encode()


def scoring_scope(s: Settings) -> dict:
    """Everything that changes what a score means, for the cache key: the
    settings, and the identities of what produced it, by content (the
    glamour CLI, glamour-loop, the positive control's bytes and, for
    OpenGFW, the docker images)."""
    scope = {
        "scenario": s.scenario, "max_level": s.max_level, "fitness": s.fitness,
        "opengfw_runs": s.opengfw_runs, "weights": asdict(s.weights),
        "glamour": file_hash(s.path(s.glamour_bin)),
        "loopback": loopback_scope(s),
    }
    if s.fitness != "loopback":
        scope["positive_control"] = hashlib.sha256(positive_control(s)).hexdigest()
        try:
            scope["images"] = opengfw.image_ids()
        except opengfw.StageError as e:
            raise InfraError(str(e)) from e
    return scope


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
    key = gs.cache_key(cr.content_hash, scoring_scope(s))
    hit = cache.get(key)
    if hit:
        return EvaluationResult(metrics=hit["metrics"], artifacts={**hit["artifacts"], "cached": f"{s.run_id}/{s.vantage}/{day}"})

    runs = loopback(s, path)
    if not passed(runs):
        r = _zero("loopback", "the transfer didn't complete byte for byte with no censor", fam, loopback=_summary(runs), **info)
        cache.put(key, {"metrics": r.metrics, "artifacts": r.artifacts})
        return r
    ratio = gs.overhead_ratio(median_wire(runs), baseline_wire(s, cache))

    if s.fitness == "loopback":
        rate, stage, extra = 1.0, "loopback", {"fitness": "loopback only: no censor, for testing the pipeline"}
    else:
        batch = opengfw_batch(s, data)
        if batch["void"]:
            return _zero("void", batch["void"], fam, **info)
        og = batch["results"][CANDIDATE]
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
