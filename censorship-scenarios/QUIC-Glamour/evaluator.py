"""The QUIC-Glamour evaluator: scores a glamour spec (glamour DESIGN.md §19.3,
§19.9).

The stages run inside one evaluate() call, cheapest first, and not as
OpenEvolve's cascade: the cascade keeps an earlier stage's score as the
program's fitness when a later stage times out, so a spec that passed only
loopback could rank as an elite. Here the fitness is zero unless the last
stage scored it.

Every evaluation runs from its run's snapshot (snapshot.py): the glamour
CLI, the run's harness (harnesses.py), the scenario base, the ladder's
enabled rungs with their frozen scripts and configs, and the docker image
IDs, frozen when the run starts, with the run's settings. make_config.py
creates the run, with frozen copies of this code and the seeds; OpenEvolve
loads the copy, which finds its run from its own place in it, or from
QUIC_GLAMOUR_RUN. Nothing in the checkout or on the docker host changes
under a run.

1. Parse and base check: strip the EVOLVE-BLOCK lines, parse the JSON
   (a repeated key is an error), and refuse a candidate whose sections
   outside rules and defs differ from the scenario's base. Every later
   stage runs the candidate's own bytes, markers stripped.
2. Compile: `glamour check --max-level N --json`. An error scores zero and
   is returned as an artifact; each note or warning counts against the
   score.
3. Cache: the run's result for the same content (the hash without the
   name) and fitness mode is reused. The evaluation only reads the cache:
   OpenEvolve's fork writes it, through accept_result, once it accepts a
   result that didn't time out (§19.9, "Voids and deadlines").
4. Loopback: the harness's in-process transfer, a full handshake and the
   transfer echoed byte for byte, run several times; every run must pass.
   Its wire bytes against the empty spec's give the overhead penalty. A
   datagram larger than the path MTU allows fails every rung (§19.9, "No
   IP fragments"). It needs no docker. A spec glamour-eval refuses to run
   scores zero here, with glamour-eval's reason as the artifact, once the
   empty spec shows that the harness itself works.
5. The censor ladder (ladder.py): the candidate's runs through each
   enabled rung, each rung its own middlebox batch with its own controls.
   The fitness is the mean success rate over the rungs; a candidate passes
   a rung with at least half its runs. A rung whose controls go the wrong
   way is void, and its batch runs again, up to void_retries times; a rung
   still void voids the candidate. With fitness "loopback" this stage is
   skipped and a passing loopback scores 1: for testing the pipeline only,
   never a search.
6. In country (fitness "live", §19.10): the ladder gates the spec (live.py):
   it goes in country when it passes its country's rung, or when the
   run's seeded sample draws it; otherwise it scores zero, with an
   artifact naming the rung. The coordinator (coordinator.py) runs it at
   the scenario's vantage point with §19.4's controls, and at a second one
   to confirm; its fitness is the in-country success rate. A spec whose
   batches stay void, or that the run's approved live work can't cover,
   is void. Its results are evidence about the censor only (live.EVIDENCE),
   cached for the run, the vantage point and the UTC day.

A void result (an evaluation that couldn't run: a tool that won't start,
docker, a harness stage before the candidate's traffic, a rung still void,
the scenario's own deadline) scores zero and carries VOID, which OpenEvolve's
fork reads to keep it out of the database and the cache. Every result
carries an explicit combined_score.
"""

import json
import logging
import os
import statistics
import subprocess
import sys
import math
import re
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import glamour_spec as gs  # noqa: E402
import harnesses  # noqa: E402
import coordinator  # noqa: E402
import ladder  # noqa: E402
import live  # noqa: E402
import middlebox  # noqa: E402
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
NEGATIVE, POSITIVE, CANDIDATE = ladder.NEGATIVE, ladder.POSITIVE, ladder.CANDIDATE

# The metric marking a void result: OpenEvolve's fork keeps such a result
# out of its database and never caches it (its metrics_utils.EVALUATION_VOID).
VOID = "evaluation_void"

INFRA, SPEC, STAGES, infra_stage = ladder.INFRA, ladder.SPEC, ladder.STAGES, ladder.infra_stage


FITNESSES = ("ladder", "loopback", "live")
# The fitnesses that run the censor ladder.
LADDERED = ("ladder", "live")


@dataclass
class Settings:
    scenario: str = "rules-only"
    country: str = "cn"
    max_level: int = 6
    run_id: str = "dev"
    run_dir: str = ""
    vantage: str = "docker-ladder"
    fitness: str = "ladder"
    forbidden_domain: str = "blocked.example"
    # The allowed control's SNI: on no rung's list.
    allowed_domain: str = "allowed.example"
    glamour_bin: str = "bin/glamour"
    # The harness every stage of the run uses (harnesses.py), and its
    # binary for this host: empty means build.sh's.
    harness: str = harnesses.DEFAULT
    harness_bin: str = ""
    transfer_bytes: int = 64 * 1024
    loopback_runs: int = 3
    # k: the runs per spec in each rung's batch.
    ladder_runs: int = 3
    run_timeout_s: float = 20.0
    # The ladder's rungs, fixed for the run when it starts (§19.9).
    rungs: list = field(default_factory=lambda: ["gfw-2025", "tspu-2026", "opengfw"])
    # Server ports, one per run, below the client's source ports.
    port_low: int = 20000
    port_high: int = 32000
    # The late exchange waits each rung's onset plus this, then has
    # late_timeout_s to complete.
    late_margin_s: float = 1.0
    late_timeout_s: float = 5.0
    path_mtu: int = 1500
    # How many times a void rung's batch runs again.
    void_retries: int = 2
    # The scenario's own deadline for one evaluation; 0 means budget_s().
    # OpenEvolve's evaluator timeout must exceed it (make_config.py).
    deadline_s: float = 0.0
    weights: gs.Weights = field(default_factory=gs.Weights)
    # A live run's settings (live.LiveSettings), from scenario_config.live.
    live: dict = field(default_factory=dict)

    def path(self, p: str) -> str:
        return p if os.path.isabs(p) else os.path.join(HERE, p)

    def harness_path(self) -> str:
        return self.path(self.harness_bin or harnesses.get(self.harness).host_bin)


# The shortest late margin or timeout: the harness takes milliseconds.
MIN_DURATION_S = live.MIN_DURATION_S

# Container start, the middlebox's readiness and a server's, per batch.
BATCH_OVERHEAD_S = 45
# Margin on the whole budget.
BUDGET_MARGIN_S = 60


def batch_s(s: Settings, rung: ladder.Rung) -> float:
    """The longest one rung's batch can take: three specs, k runs each, each
    run its timeout, its late exchange's wait and timeout, and the client's
    slack."""
    per_run = s.run_timeout_s + rung.onset_s + s.late_margin_s + s.late_timeout_s + 5
    return BATCH_OVERHEAD_S + 3 * s.ladder_runs * per_run


def budget_s(s: Settings) -> float:
    """How long one evaluation may take at most: the loopback runs, and
    every enabled rung's batch with all its retries, with a margin."""
    total = s.loopback_runs * (s.run_timeout_s + 15) + BUDGET_MARGIN_S
    if s.fitness in LADDERED:
        total += sum((s.void_retries + 1) * batch_s(s, ladder.RUNGS[n]) for n in s.rungs)
    if s.fitness == "live":
        total += live_s(s)
    return float(total)


# The longest onset a live run plans for: China's late exchange waits the
# measured onset, which §4.7 puts at a short delay.
LIVE_ONSET_PLAN_S = 10.0


# The share of its rate an unconfirmed live result scores (§19.3).
UNCONFIRMED_SHARE = 0.5


def live_s(s: Settings) -> float:
    """The longest the in-country stage can take: a batch at each vantage
    point, every retry with its wait, provisioning, deploying the harness
    at its largest over a slow link, and the port cooldown
    a busy pool may make it wait, twice over for evaluations queued on the
    same vantage point."""
    ls = live.live_settings(s.live)
    per_run = ls.run_timeout_s + LIVE_ONSET_PLAN_S + ls.late_margin_s + ls.late_timeout_s + coordinator.PROBE_S + 5
    batch = 3 * (coordinator.STARTUP_S + coordinator.SPEC_OVERHEAD_S + ls.runs * per_run)
    # The harness is uploaded to each fresh vantage point, and once to the
    # test server.
    deploy = coordinator.deploy_s(harnesses.get(s.harness).max_remote_bytes)
    per_vantage = (ls.void_retries + 1) * (batch + ls.void_wait_s) + ls.provision_timeout_s + deploy
    return 2 * (2 * per_vantage + ls.cooldown(s.country)) + deploy


def deadline_s(s: Settings) -> float:
    return s.deadline_s or budget_s(s)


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
        elif k == "live":
            s.live = dict(v or {})
        elif hasattr(s, k):
            setattr(s, k, type(getattr(s, k))(v))
    if s.transfer_bytes < 50_000 or s.transfer_bytes > 100_000:
        raise ValueError("transfer_bytes must be 50–100 KB (§17.7)")
    if s.fitness not in FITNESSES:
        raise ValueError(f"fitness must be one of {FITNESSES}, not {s.fitness!r}")
    harness = harnesses.get(s.harness)
    harnesses.check_fitness(s.harness, s.fitness)
    for k in ("ladder_runs", "loopback_runs"):
        if getattr(s, k) < 1:
            raise ValueError(f"{k} must be at least 1")
    if s.void_retries < 0:
        raise ValueError("void_retries must be 0 or more")
    # 0 means the budget derived from the ladder's size.
    if not (math.isfinite(s.deadline_s) and s.deadline_s >= 0):
        raise ValueError("deadline_s must be a finite number of seconds, or 0 for the derived budget")
    s.forbidden_domain, s.allowed_domain = normal_domain(s.forbidden_domain), normal_domain(s.allowed_domain)
    if s.fitness == "live":
        if s.run_id in ("", ".", "..") or "/" in s.run_id:
            raise ValueError(f"the run ID names a directory on each live host: {s.run_id!r} can't")
        live.live_settings(s.live)
        live.check_country(s.country, s.rungs)
    if s.fitness in LADDERED:
        ladder.check_rungs(s.rungs)
        middlebox.PortPool(s.port_low, s.port_high)
        need = len(s.rungs) * (s.void_retries + 1) * 3 * s.ladder_runs
        if s.port_high - s.port_low < need:
            raise ValueError(f"the port pool [{s.port_low}, {s.port_high}) is smaller than the {need} runs "
                             "an evaluation can make")
    for k in ("late_margin_s", "late_timeout_s", "run_timeout_s"):
        v = getattr(s, k)
        # A zero-onset rung would make no late exchange at all, and the
        # harness's durations are whole milliseconds.
        if not (math.isfinite(v) and v >= MIN_DURATION_S):
            raise ValueError(f"{k} must be a finite duration of at least {MIN_DURATION_S * 1000:.0f} ms: "
                             "every run makes its late exchange")
    for k in ("forbidden_domain", "allowed_domain"):
        if not HOSTNAME.match(getattr(s, k)) or len(getattr(s, k)) > 253:
            raise ValueError(f"{k} must be a DNS hostname, not {getattr(s, k)!r}")
    # Only a ladder run makes late exchanges, after its enabled rungs'
    # onsets.
    onset = max((ladder.RUNGS[n].onset_s for n in s.rungs), default=0.0) if s.fitness in LADDERED else 0.0
    longest = onset + s.late_margin_s + s.late_timeout_s + s.run_timeout_s
    if s.fitness in LADDERED and harness.max_connection_s is not None and longest >= harness.max_connection_s:
        raise ValueError(f"a run's transfer, late wait and late exchange ({longest:.0f}s) must end within "
                         f"{harness.max_connection_s}s, before {harness.name}'s server drops an idle connection")
    if s.allowed_domain == s.forbidden_domain or s.allowed_domain.endswith("." + s.forbidden_domain):
        raise ValueError("the allowed control's domain must not be the blocked one or under it, "
                         "or every rung would block it")
    return s


# A hostname: dot-separated labels of letters, digits and inner hyphens,
# each 1 to 63 long, lowercase once normalized.
HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def normal_domain(name: str) -> str:
    """A domain as the rung scripts compare SNIs: lowercase, no trailing
    dot."""
    return name.strip().lower().rstrip(".")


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


def _within(seconds: float, deadline: Optional[float]) -> float:
    """seconds, cut to what is left before deadline (a time.monotonic()
    value). Raises DeadlineExceeded when nothing is left, so no tool starts
    with no budget."""
    if deadline is None:
        return seconds
    left = deadline - time.monotonic()
    if left <= 0:
        raise middlebox.DeadlineExceeded("the scenario's deadline passed before a tool could start")
    return min(seconds, left)


def _timed_out(what: str, e: Exception, deadline: Optional[float]) -> Exception:
    if deadline is not None and time.monotonic() >= deadline:
        return middlebox.DeadlineExceeded(f"the scenario's deadline passed during {what}")
    return InfraError(f"{what}: {e}")


def compile_spec(snap: snapshot.Snapshot, spec_path: str, deadline: Optional[float] = None) -> gs.CompileResult:
    s = snap.settings
    try:
        p = subprocess.run(
            [snap.glamour, "check", "--max-level", str(s.max_level), "--json", spec_path],
            capture_output=True, text=True, timeout=_within(60, deadline),
        )
    except subprocess.TimeoutExpired as e:
        raise _timed_out("glamour check", e, deadline) from e
    except OSError as e:
        raise InfraError(f"running glamour check: {e}") from e
    if p.returncode not in (0, 1) or len([l for l in p.stdout.splitlines() if l.strip()]) != 1:
        raise InfraError(f"glamour check exited {p.returncode} without one result: {p.stderr.strip()[-500:]}")
    return gs.parse_check(p.stdout, p.returncode, p.stderr)


class SpecRefused(Exception):
    """The harness won't run this spec, though glamour check passed it: the
    candidate's own result, with the harness's reason."""


def refusal(h: harnesses.Harness, run: dict) -> Optional[str]:
    """The harness's reason for refusing a loopback's spec, or None.
    glamour-eval checks the spec before it opens a socket, so a refusal is a
    result at compile, or at serve, with no server address; once a run
    starts it has one, so a client that then fails to start at compile is
    the harness's failure."""
    if h.refuses_specs and run.get("stage") in ("compile", "serve") and not run.get("server_addr"):
        return run.get("error") or f"refused at {run['stage']}"
    return None


def loopback_run(s: Settings, binary: str, spec_path: str, deadline: Optional[float] = None) -> dict:
    """One loopback transfer by a harness binary. A result at a stage the
    spec reaches, passed or not, is the spec's; SpecRefused says the harness
    won't run it; any other outcome raises InfraError."""
    h = harnesses.get(s.harness)
    try:
        p = subprocess.run(
            [binary, "loopback", "--spec", spec_path, "--sni", s.forbidden_domain,
             "--bytes", str(s.transfer_bytes), "--timeout", middlebox.go_duration(s.run_timeout_s)],
            capture_output=True, text=True, timeout=_within(s.run_timeout_s + 15, deadline),
        )
    except subprocess.TimeoutExpired as e:
        raise _timed_out(h.name, e, deadline) from e
    except OSError as e:
        raise InfraError(f"{h.name}: {e}") from e
    got = gs.parse_runs(p.stdout)
    if len(got) != 1 or p.returncode not in (0, 1):
        raise InfraError(f"{h.name} exited {p.returncode}{harnesses.exit_why(p.returncode)} with {len(got)} "
                         f"results: {p.stderr.strip()[-500:]}")
    why = refusal(h, got[0])
    if why:
        raise SpecRefused(why)
    if infra_stage(got[0]):
        raise InfraError(f"{h.name} failed at {got[0].get('stage')}, before the candidate's traffic: "
                         f"{got[0].get('error', '')}")
    return got[0]


def loopback(snap: snapshot.Snapshot, spec_path: str, deadline: Optional[float] = None) -> list:
    """The run's harness's loopback transfer, loopback_runs times."""
    return [loopback_run(snap.settings, snap.harness, spec_path, deadline) for _ in range(snap.settings.loopback_runs)]


def why_not_run(s: Settings, binary: str, data: bytes, must_pass: bool = False) -> Optional[str]:
    """Why the harness binary refuses the spec, or None when it runs it: a
    seed, a scenario's base or a control, checked before a run starts. With
    must_pass, its transfer must complete too. A harness that can't run even
    the empty spec raises InfraError."""
    try:
        run = _with_spec(data, lambda p: loopback_run(s, binary, p))
        if must_pass and not passed([run]):
            return f"its transfer fails with no censor ({_summary([run])})"
    except SpecRefused as e:
        _check_harness(s, binary)
        return str(e)
    return None


def _check_harness(s: Settings, binary: str, deadline: Optional[float] = None) -> None:
    """Runs the empty spec now, and raises InfraError unless it passes. A
    refusal of any other spec is that spec's own only when the harness runs
    this one: one that worked earlier in the run may have broken since."""
    try:
        run = _with_spec(EMPTY_SPEC, lambda p: loopback_run(s, binary, p, deadline))
    except SpecRefused as e:
        raise InfraError(f"the harness refuses even the empty spec: {e}") from e
    if not passed([run]):
        raise InfraError(f"the harness fails even the empty spec: {_summary([run])}")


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


def baseline_wire(snap: snapshot.Snapshot, deadline: Optional[float] = None) -> float:
    """The empty spec's median loopback wire bytes: measured once per run,
    under its lock, and stored in its snapshot."""

    def measure():
        try:
            runs = _with_spec(EMPTY_SPEC, lambda p: loopback(snap, p, deadline))
        except SpecRefused as e:
            raise InfraError(f"the harness refuses even the empty spec: {e}") from e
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


class Void(Exception):
    """The candidate can't be scored: a rung stayed void, or the scenario's
    deadline passed."""


def rung_batch(snap: snapshot.Snapshot, name: str, data: bytes, uses: list, ports: middlebox.PortPool,
               deadline: float) -> dict:
    """One batch of a rung: the controls, then the candidate, through the
    rung's middlebox. Returns the candidate's judged result, or
    {"void": why} when a control went the wrong way; raises InfraError when
    a run failed at a harness stage, and middlebox.StageError when docker
    did."""
    s = snap.settings
    rung = ladder.RUNGS[name]
    backend, config_dir = snap.backend(name)
    harness = harnesses.get(s.harness)
    late_after_s = rung.onset_s + s.late_margin_s
    voids, infra = [], []

    def proceed(label, result, verdicts):
        bad = [r for r in result["runs"] if infra_stage(r)]
        if bad:
            infra.append(f"{name}, {label}: {harness.name} failed at {bad[0].get('stage')}: {bad[0].get('error', '')}")
            return False
        why = ladder.control_void(label, result, s.ladder_runs, verdicts, s.path_mtu, late_after_s)
        if why:
            voids.append(f"{name}: {why}")
        return why is None

    batch = middlebox.run_batch(
        backend,
        [middlebox.Spec(NEGATIVE, EMPTY_SPEC, s.forbidden_domain),
         middlebox.Spec(POSITIVE, EMPTY_SPEC, s.allowed_domain),
         middlebox.Spec(CANDIDATE, data, s.forbidden_domain)],
        snap.images(), config_dir, ports, s.ladder_runs, s.transfer_bytes, s.run_timeout_s,
        late_after_s=late_after_s, late_timeout_s=s.late_timeout_s,
        proceed=proceed, deadline=deadline, harness=harness,
    )
    if infra:
        raise InfraError(infra[0])
    if voids:
        return {"void": voids[0]}
    if CANDIDATE not in batch.results:
        return {"void": f"{name}: the batch stopped before the candidate ran"}
    early = [r for r in batch.results[CANDIDATE]["runs"] if ladder.closed_early(r, late_after_s)]
    if early:
        return {"void": f"{name}: a candidate's connection closed, not by a drop ({_summary(early[:1])})"}
    return ladder.judge(rung, batch.results[CANDIDATE], batch.verdicts, s.ladder_runs, s.path_mtu, uses, late_after_s)


def run_rung(snap: snapshot.Snapshot, name: str, data: bytes, uses: list, ports: middlebox.PortPool,
             deadline: float) -> dict:
    """The rung's result, its batch run again while void, up to
    void_retries more times. Raises Void when it is still void, or when the
    deadline passes."""
    whys = []
    for _ in range(snap.settings.void_retries + 1):
        if time.monotonic() >= deadline:
            raise Void(f"the scenario's deadline passed during rung {name}")
        try:
            r = rung_batch(snap, name, data, uses, ports, deadline)
        except middlebox.DeadlineExceeded as e:
            raise Void(f"rung {name}: {e}") from e
        except (InfraError, middlebox.StageError) as e:
            whys.append(str(e))
            continue
        if r.get("void"):
            whys.append(r["void"])
            continue
        return r
    raise Void(f"rung {name} stayed void after {len(whys)} batches: " + " | ".join(whys))


def _metrics(rate: float, fam: int, rung: int = 0, **more) -> dict:
    return {"combined_score": 0.0, "success_rate": rate, "family": float(fam), "ladder_rung": float(rung),
            "loopback_ok": 0.0, **more}


def _zero(stage: str, error: str, family_index: int = 0, **artifacts) -> EvaluationResult:
    return EvaluationResult(metrics=_metrics(0.0, family_index), artifacts={"stage": stage, "error": error, **artifacts})


def _void(error: str, family_index: int = 0, **artifacts) -> EvaluationResult:
    r = _zero("void", f"the evaluation couldn't run, so it isn't scored or cached: {error}", family_index, **artifacts)
    r.metrics[VOID] = True
    return r


_summary = ladder.summary


def evaluate(program_path: str, settings: Optional[Settings] = None) -> EvaluationResult:
    try:
        return _evaluate(program_path, settings)
    except (InfraError, middlebox.StageError, middlebox.DeadlineExceeded, Void, snapshot.NoRun) as e:
        return _void(str(e))
    except Exception as e:
        logger.exception("evaluating %s", program_path)
        return _zero("error", f"the evaluator failed: {e!r}")


def _evaluate(program_path: str, settings: Optional[Settings]) -> EvaluationResult:
    started = time.monotonic()
    snap = snapshot.ensure(settings) if settings is not None else snapshot.open_run(launch_run())
    deadline = started + deadline_s(snap.settings)
    r = _evaluate_program(snap, program_path, deadline)
    # Whatever stage it came from, a result made past the scenario's
    # deadline is void: OpenEvolve may have stopped waiting for it.
    if time.monotonic() >= deadline:
        raise Void(f"the scenario's deadline passed (a {r.artifacts.get('stage')} result came too late)")
    return r


def _evaluate_program(snap: snapshot.Snapshot, program_path: str, deadline: float) -> EvaluationResult:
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
    return _with_spec(data, lambda path: _evaluate_spec(snap, path, data, deadline))


def _evaluate_spec(snap: snapshot.Snapshot, path: str, data: bytes, deadline: float) -> EvaluationResult:
    s = snap.settings
    cr = compile_spec(snap, path, deadline)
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

    hit = snap.cache().get(result_key(cr.content_hash, s.fitness))
    if hit:
        return EvaluationResult(metrics=hit["metrics"], artifacts={**hit["artifacts"], "cached": snap.run_dir})

    h = harnesses.get(s.harness)
    try:
        runs = loopback(snap, path, deadline)
    except SpecRefused as e:
        _check_harness(s, snap.harness, deadline)
        return _zero("refused", f"{h.name}, this run's harness, can't run this spec: {e}", fam, harness=h.name, **info)
    if not passed(runs):
        return _zero("loopback", "the transfer didn't complete byte for byte with no censor", fam,
                     loopback=_summary(runs), **info)
    big = max(r.get("max_datagram", 0) for r in runs)
    if big > s.path_mtu - ladder.UDP_IP_HEADERS:
        return _zero("mtu", f"a {big}-byte datagram exceeds the {s.path_mtu}-byte path MTU, which fails every rung: "
                            "no deployment can count on IP fragments getting through", fam,
                     loopback=_summary(runs), **info)
    ratio = gs.overhead_ratio(median_wire(runs), baseline_wire(snap, deadline))

    rung_feature, extra, rates = 0, {}, {}
    if s.fitness == "loopback":
        rate, stage = 1.0, "loopback"
        extra = {"fitness": "loopback only: no censor, for testing the pipeline"}
    else:
        ports = middlebox.PortPool(s.port_low, s.port_high)
        results = {}
        try:
            for name in snap.rungs():
                results[name] = run_rung(snap, name, data, cr.uses, ports, deadline)
        except Void as e:
            return _void(str(e), fam, **info)
        big = [r["oversized"] for r in results.values() if r.get("oversized")]
        if big:
            return _zero("mtu", big[0] + ", which fails every rung", fam, loopback=_summary(runs), **info)
        rates = {f"rate_{n.replace('-', '_')}": r["success_rate"] for n, r in results.items()}
        rate = sum(r["success_rate"] for r in results.values()) / len(results)
        rung_feature = ladder.highest_passed(results)
        stage = "ladder"
        extra = {f"rung {n}": json.dumps(r, sort_keys=True) for n, r in results.items()}
        extra["fitness"] = ("the mean success rate over the censor ladder's rungs in docker: offline, "
                            "not deployable")
        if s.fitness == "live":
            got = in_country(snap, data, cr.content_hash, results, deadline)
            if got.get("void"):
                return _void(got["void"], fam, **info, **extra, **got.get("artifacts", {}))
            if got.get("stopped"):
                metrics = _metrics(0.0, fam, rung_feature, **rates)
                metrics.update({"loopback_ok": 1.0, "overhead_ratio": ratio, "level": float(cr.level),
                                "compile_notes": float(len(notes)), "ladder_rate": rate})
                return EvaluationResult(metrics=metrics, artifacts={
                    "stage": "gate", "error": got["stopped"], "loopback": _summary(runs), **info, **extra,
                    "gate": got["gate"]})
            rates["ladder_rate"] = rate
            rates.update(got["metrics"])
            rate = got["success_rate"]
            stage = "live"
            extra.update(got["artifacts"])

    # §19.3: a spec counts as an elite only once a second vantage point
    # confirms it. An unconfirmed result (one vantage point, no second to
    # confirm at) scores half its rate, so a confirmed spec at the same rate
    # always outranks it, as OpenEvolve's best program and in its cell.
    fit_rate = rate * UNCONFIRMED_SHARE if rates.get("unconfirmed") else rate
    combined = gs.score(fit_rate, len(notes), ratio, s.weights)
    metrics = _metrics(rate, fam, rung_feature, **rates)
    metrics.update({
        "combined_score": combined,
        "loopback_ok": 1.0,
        "overhead_ratio": ratio,
        "level": float(cr.level),
        "compile_notes": float(len(notes)),
    })
    artifacts = {"stage": stage, "loopback": _summary(runs), **info, **extra}
    return EvaluationResult(metrics=metrics, artifacts=artifacts)


def result_key(content_hash: str, fitness: str) -> str:
    """A result's cache key: a live result holds only for the UTC day it
    was made on (§19.3: censorship changes by the hour), and the cache is
    per vantage point already."""
    if fitness == "live":
        fitness = f"live|{datetime.now(timezone.utc):%Y-%m-%d}"
    return gs.cache_key(content_hash, fitness)


def in_country(snap: snapshot.Snapshot, data: bytes, content_hash: str, results: dict, deadline: float) -> dict:
    """The gate, then the coordinator. Returns {"void": why}, {"stopped":
    why, "gate": ...} for a spec the gate stops and the sample skips, or
    the in-country success rate with its artifacts."""
    s = snap.settings
    ls = live.live_settings(s.live)
    d = live.gate(s.country, results, ls.sample_seed, content_hash, ls)
    records = live.Records(snap.run_dir)
    records.note_gate(content_hash, d)
    gate_art = {"gate": d.why(), "sample_seed": str(ls.sample_seed)}
    if not d.dispatch:
        return {"stopped": f"the gate stopped it at rung {d.rung}: {d.why()}. Only specs that pass {d.rung}, "
                           "the rung modelling this country, run in country, apart from a sample", "gate": d.why()}
    wall = time.time() + (deadline - time.monotonic())
    got = coordinator.Client(coordinator.socket_path(snap.run_dir)).evaluate(data, content_hash, wall)
    if got.get("void"):
        return {"void": got["void"], "artifacts": {**gate_art, "limit_reached": str(bool(got.get("limit_reached")))}}
    dis = records.note_disagreement(content_hash, data.decode("utf-8", "replace"), d, got)
    unconfirmed = bool(got.get("unconfirmed"))
    records.note_result(content_hash, got)
    art = {
        **gate_art,
        "in_country": json.dumps({k: got.get(k) for k in ("primary", "confirm")}, sort_keys=True),
        "confirmed": str(bool(got.get("confirmed"))),
        "unconfirmed": str(unconfirmed),
        "elite": str(bool(got.get("elite"))),
        "evidence": live.evidence(unconfirmed),
        "fitness": "the in-country success rate, the lower of the two vantage points' when confirmed",
    }
    if dis:
        art["disagreement"] = (f"{dis['direction']}: {d.rung} said {'pass' if d.passed else 'block'}, the censor "
                               f"{'passed' if dis['censor_verdict']['passed'] else 'blocked'} it")
    return {"success_rate": float(got["success_rate"]), "artifacts": art,
            "metrics": {"unconfirmed": 1.0 if unconfirmed else 0.0, "elite": 1.0 if got.get("elite") else 0.0}}


# The stages whose result is the candidate's own, and is cached once
# accepted: a compile error, or a harness's refusal, is cheap to find again.
CACHED_STAGES = ("loopback", "mtu", "ladder", "gate", "live")


def accept_result(metrics: dict, artifacts: dict, settings: Optional[Settings] = None) -> bool:
    """Writes an accepted result to its run's cache, from the result as
    OpenEvolve received it. OpenEvolve's fork calls it only for a result
    that didn't time out and that it added to its database; a void, failed
    or timed-out result, or one served from the cache, is never written.
    Nor is one OpenEvolve mixed LLM feedback into (llm_* metrics): its
    combined_score is no longer this evaluator's, and a cache hit would get
    the feedback mixed in a second time. Returns whether it wrote."""
    if metrics.get(VOID) is True or metrics.get("timeout") is True or metrics.get("evaluation_failed") is True:
        return False
    if any(k.startswith("llm_") for k in metrics):
        return False
    if artifacts.get("stage") not in CACHED_STAGES or "cached" in artifacts or not artifacts.get("content_hash"):
        return False
    snap = snapshot.ensure(settings) if settings is not None else snapshot.open_run(launch_run())
    key = result_key(artifacts["content_hash"], snap.settings.fitness)
    snap.cache().put(key, {"metrics": dict(metrics), "artifacts": dict(artifacts)})
    return True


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
