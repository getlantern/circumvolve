"""The QUIC-Glamour evaluator: scores a glamour spec (glamour DESIGN.md §19.3).

The stages run inside one evaluate() call, cheapest first, and not as
OpenEvolve's cascade: the cascade keeps an earlier stage's score as the
program's fitness when a later stage times out, so a spec that passed only
loopback could rank as an elite. Here the fitness is zero unless the last
stage scored it.

Every evaluation runs from its run's snapshot (snapshot.py): the glamour
CLI, glamour-loop, the scenario base, the positive control, OpenGFW's
config and the docker image IDs, frozen when the run starts, with the run's
settings. make_config.py creates the run, with frozen copies of this code
and the seeds; OpenEvolve loads the copy, which finds its run from its own
place in it, or from QUIC_GLAMOUR_RUN. Nothing in the checkout or on the
docker host changes under a run.

1. Parse and base check: strip the EVOLVE-BLOCK lines, parse the JSON
   (a repeated key is an error), and refuse a candidate whose sections
   outside rules and defs differ from the scenario's base. Every later
   stage runs the candidate's own bytes, markers stripped.
2. Compile: `glamour check --max-level N --json`. An error scores zero and
   is returned as an artifact; each note or warning counts against the
   score.
3. Cache: the run's result for the same content (the hash without the
   name) and fitness mode is reused; a new run scores it again.
4. Loopback: glamour-loop's in-process transfer, a full handshake and the
   transfer echoed byte for byte, run several times; every run must pass.
   Its wire bytes against the empty spec's give the overhead penalty. It
   needs no docker.
5. OpenGFW: the offline fitness for G4a's separate, non-deployable archive,
   the success rate of k transfers through OpenGFW in docker. Two controls
   run first through the same middlebox (§19.4): the empty spec, which the
   censor must cut in every run, and a known-good framing spec, which must
   pass every run. Either going the wrong way voids the batch. With fitness
   "loopback" this stage is skipped and a passing loopback scores 1: for
   testing the pipeline only, never a search.

A failure of the evaluation itself (a tool that won't run, a harness stage
before the candidate's traffic, docker) is void: zero, never cached. Every
result, failures included, carries an explicit combined_score.
"""

import json
import logging
import os
import statistics
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Optional

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import glamour_spec as gs  # noqa: E402
import opengfw  # noqa: E402
import snapshot  # noqa: E402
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

# Whose failure each glamour-loop stage is (harness/main.go). The harness
# and host fail at args, compile (the spec already passed glamour check),
# listen and dial, before the spec's traffic; the spec's server side fails
# at serve, its connection at handshake and transfer. A stage not listed is
# the harness's.
INFRA, SPEC = "infra", "spec"
STAGES = {
    "args": INFRA, "compile": INFRA, "listen": INFRA, "dial": INFRA,
    "serve": SPEC, "handshake": SPEC, "transfer": SPEC, "done": SPEC,
}


def infra_stage(run: dict) -> bool:
    return STAGES.get(run.get("stage"), INFRA) == INFRA


@dataclass
class Settings:
    scenario: str = "rules-only"
    country: str = "cn"
    max_level: int = 6
    run_id: str = "dev"
    run_dir: str = ""
    vantage: str = "docker-opengfw"
    fitness: str = "opengfw"
    forbidden_domain: str = "blocked.example"
    glamour_bin: str = "bin/glamour"
    harness_bin: str = "bin/glamour-loop"
    transfer_bytes: int = 64 * 1024
    loopback_runs: int = 3
    opengfw_runs: int = 3
    run_timeout_s: int = 20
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


def settings_from_dict(sc: dict) -> Settings:
    s = Settings()
    for k, v in sc.items():
        if k == "weights":
            s.weights = gs.Weights(**v)
        elif hasattr(s, k):
            setattr(s, k, type(getattr(s, k))(v))
    if s.transfer_bytes < 50_000 or s.transfer_bytes > 100_000:
        raise ValueError("transfer_bytes must be 50–100 KB (§17.7)")
    return s


def load_settings(path: Optional[str] = None) -> Settings:
    path = path or config_path()
    try:
        with open(path, encoding="utf-8") as f:
            sc = (yaml.safe_load(f) or {}).get("scenario_config", {}) or {}
    except OSError:
        sc = {}
    return settings_from_dict(sc)


class InfraError(Exception):
    """The evaluation couldn't run, through no fault of the candidate: a
    binary that won't launch, a harness that hangs past its own timeout,
    dies without a result or fails before the candidate's traffic, docker
    failing. Such a result is void: zero, never cached, so a retry runs it
    again."""


def compile_spec(snap: snapshot.Snapshot, spec_path: str) -> gs.CompileResult:
    s = snap.settings
    try:
        p = subprocess.run(
            [snap.glamour, "check", "--max-level", str(s.max_level), "--json", spec_path],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise InfraError(f"running glamour check: {e}") from e
    if p.returncode not in (0, 1) or len([l for l in p.stdout.splitlines() if l.strip()]) != 1:
        raise InfraError(f"glamour check exited {p.returncode} without one result: {p.stderr.strip()[-500:]}")
    return gs.parse_check(p.stdout, p.returncode, p.stderr)


def loopback(snap: snapshot.Snapshot, spec_path: str) -> list:
    """Runs glamour-loop's loopback transfer loopback_runs times. A run that
    reports a stage the spec reaches, passed or not, is the candidate's;
    any other outcome raises InfraError."""
    s = snap.settings
    runs = []
    for _ in range(s.loopback_runs):
        try:
            p = subprocess.run(
                [snap.harness, "loopback", "--spec", spec_path, "--sni", s.forbidden_domain,
                 "--bytes", str(s.transfer_bytes), "--timeout", f"{s.run_timeout_s}s"],
                capture_output=True, text=True, timeout=s.run_timeout_s + 15,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise InfraError(f"glamour-loop: {e}") from e
        got = gs.parse_runs(p.stdout)
        if len(got) != 1 or p.returncode not in (0, 1):
            raise InfraError(f"glamour-loop exited {p.returncode} with {len(got)} results: {p.stderr.strip()[-500:]}")
        if infra_stage(got[0]):
            raise InfraError(f"glamour-loop failed at {got[0].get('stage')}, before the candidate's traffic: "
                             f"{got[0].get('error', '')}")
        runs.append(got[0])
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


def baseline_wire(snap: snapshot.Snapshot) -> float:
    """The empty spec's median loopback wire bytes: measured once per run,
    under its lock, and stored in its snapshot."""

    def measure():
        runs = _with_spec(EMPTY_SPEC, lambda p: loopback(snap, p))
        if not passed(runs):
            raise InfraError(f"the empty spec failed loopback: {_summary(runs)}")
        return {"wire_bytes": median_wire(runs), "runs": runs}

    return snap.baseline(measure)


RUN_ENV = "QUIC_GLAMOUR_RUN"


def launch_run() -> str:
    """The run this evaluator serves, fixed at launch: QUIC_GLAMOUR_RUN, or
    the run whose code/ directory this file is a frozen copy in. Never the
    checkout's config."""
    if os.environ.get(RUN_ENV):
        return os.path.abspath(os.environ[RUN_ENV])
    parent = os.path.dirname(HERE)
    if os.path.basename(HERE) == "code" and os.path.exists(os.path.join(parent, "snapshot", "manifest.json")):
        return parent
    raise snapshot.NoRun(f"no run: set {RUN_ENV}, or run the evaluator a run's code/ holds (make_config.py)")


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


def opengfw_batch(snap: snapshot.Snapshot, data: bytes) -> dict:
    """The controls and the candidate through one middlebox, controls first;
    a control going the wrong way, or any run failing at a harness stage,
    stops the batch."""
    s = snap.settings
    try:
        images = snap.images()
    except opengfw.StageError as e:
        raise InfraError(str(e)) from e
    voids, infra = [], []

    def proceed(label, result):
        bad = [r for r in result["runs"] if infra_stage(r)]
        if bad:
            infra.append(f"{label}: glamour-loop failed at {bad[0].get('stage')}: {bad[0].get('error', '')}")
            return False
        why = control_void(label, result, s.opengfw_runs)
        if why:
            voids.append(why)
        return why is None

    out = opengfw.run_batch(
        [(NEGATIVE, EMPTY_SPEC), (POSITIVE, snap.positive), (CANDIDATE, data)],
        images, snap.opengfw_config, s.forbidden_domain, s.opengfw_runs, s.transfer_bytes, s.run_timeout_s,
        proceed=proceed,
    )
    if infra:
        raise InfraError(infra[0])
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
    except (InfraError, opengfw.StageError, snapshot.NoRun) as e:
        return _zero("void", f"the evaluation couldn't run, so it isn't scored or cached: {e}")
    except Exception as e:
        logger.exception("evaluating %s", program_path)
        return _zero("error", f"the evaluator failed: {e!r}")


def _evaluate(program_path: str, settings: Optional[Settings]) -> EvaluationResult:
    snap = snapshot.ensure(settings) if settings is not None else snapshot.open_run(launch_run())
    with open(program_path, encoding="utf-8") as f:
        text = f.read()
    try:
        spec = gs.load_candidate(text)
    except gs.CandidateError as e:
        return _zero("parse", str(e))
    why = gs.check_base(spec, snap.base)
    if why:
        return _zero("base", why)

    data = gs.strip_markers(text).encode()
    return _with_spec(data, lambda path: _evaluate_spec(snap, path, data))


def _evaluate_spec(snap: snapshot.Snapshot, path: str, data: bytes) -> EvaluationResult:
    s = snap.settings
    cr = compile_spec(snap, path)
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

    cache = snap.cache()
    key = gs.cache_key(cr.content_hash, s.fitness)
    hit = cache.get(key)
    if hit:
        return EvaluationResult(metrics=hit["metrics"], artifacts={**hit["artifacts"], "cached": snap.run_dir})

    runs = loopback(snap, path)
    if not passed(runs):
        r = _zero("loopback", "the transfer didn't complete byte for byte with no censor", fam, loopback=_summary(runs), **info)
        cache.put(key, {"metrics": r.metrics, "artifacts": r.artifacts})
        return r
    ratio = gs.overhead_ratio(median_wire(runs), baseline_wire(snap))

    if s.fitness == "loopback":
        rate, stage, extra = 1.0, "loopback", {"fitness": "loopback only: no censor, for testing the pipeline"}
    else:
        batch = opengfw_batch(snap, data)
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
    ap.add_argument("--config", help="for development: a config.yaml whose run to create or use; "
                                     "otherwise the run comes from QUIC_GLAMOUR_RUN or this file's place in one")
    a = ap.parse_args()
    res = evaluate(a.program_path, load_settings(a.config) if a.config else None)
    print(json.dumps({"metrics": res.metrics, "artifacts": res.artifacts}, indent=2))
