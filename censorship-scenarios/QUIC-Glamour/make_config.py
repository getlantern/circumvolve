#!/usr/bin/env python3
"""Writes the OpenEvolve config for one QUIC-Glamour search.

The system message is generated (glamour DESIGN.md §19.2): it embeds
`glamour vocab --level N`, the scenario's base, the scenario country's
censor model (censors/<country>.md, from §4.7's table) and, when asked,
the seeds' own results. The hand-written fuzzing hints of QUIC-SNI-Blocking
are gone: the vocabulary comes from the build, so it grows without prompt
edits. The config also lists the scenario's seeds, one per island, and a
fresh run ID and the run directory, where the run's snapshot (snapshot.py)
is frozen and its results cached.
"""

import argparse
import glob
import json
import math
import os
import random
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timezone

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import harnesses  # noqa: E402
from families import NUM_FAMILIES  # noqa: E402
from ladder import LADDER_BINS, RUNGS  # noqa: E402
from live import GATE_RUNG  # noqa: E402

FITNESS = {
    "ladder": (
        "Its fitness is the mean, over a ladder of censors in docker, of the share of {runs} transfers that pass "
        "each one, every transfer followed by a last exchange made after that censor's block would start. The "
        "rungs:\n{rungs}\nA candidate passes a rung when at least half its transfers there succeed, and the archive "
        "keeps the highest rung passed as a dimension of its own, so beating a harder rung alone is worth "
        "something. A datagram larger than a {mtu}-byte path allows fails every rung. The ladder stands in offline "
        "for real censors; nothing it scores is deployed."
    ),
    "loopback": "This run has no censor: a candidate that passes loopback scores 1. It tests the pipeline only.",
    "live": (
        "Its fitness is measured against the real censor, in country: the share of {live_runs} transfers from a "
        "vantage point inside the country that complete, each followed by a last exchange made after the "
        "censor's measured block onset. A candidate runs in country only if it passes `{gate}`, the docker rung "
        "modelling this country, apart from a small random sample; one it stops scores zero, and its artifact "
        "names the rung. The rungs it runs against first:\n{rungs}\nA candidate at a success rate of at least "
        "one half is confirmed at a second vantage point, and scores the lower of the two. A datagram larger "
        "than a {mtu}-byte path allows fails."
    ),
}

# OpenEvolve's evaluator timeout exceeds the scenario's own deadline by
# this much, so the scenario stops its containers and returns a void before
# OpenEvolve gives up waiting (§19.9, "Voids and deadlines").
OPENEVOLVE_SLACK_S = 60


def seed_paths(scenario: str) -> list:
    paths = sorted(glob.glob(os.path.join(HERE, "seeds", scenario, "*.json")))
    if not paths:
        raise SystemExit(f"no seeds for scenario {scenario!r}")
    return paths


def vocab(glamour_bin: str, level: int) -> str:
    """The schema without whitespace: indented, it is over twice the size."""
    out = subprocess.run([glamour_bin, "vocab", "--level", str(level)], capture_output=True, text=True, check=True)
    return json.dumps(json.loads(out.stdout), separators=(",", ":"))


def seeds_section(results: list) -> str:
    """The seeds' results as a short table, or nothing."""
    if not results:
        return ""
    lines = ["## The seeds' results", "", "| seed | score | success rate | family | stage | error |", "|---|---|---|---|---|---|"]
    for r in results:
        err = (r.get("error") or "").replace("|", "/").replace("\n", " ")[:120]
        lines.append(f"| {r['seed']} | {r['score']:.3f} | {r['success_rate']:.2f} | {r['family']} | {r['stage']} | {err} |")
    return "\n".join(lines) + "\n"


_SCORE = """
import importlib.util, json, os, sys
code = os.path.join(os.environ["QUIC_GLAMOUR_RUN"], "code")
sys.path.insert(0, code)
spec = importlib.util.spec_from_file_location("evaluator", os.path.join(code, "evaluator.py"))
ev = importlib.util.module_from_spec(spec)
sys.modules["evaluator"] = ev
spec.loader.exec_module(ev)
out = []
for p in sys.argv[1:]:
    r = ev.evaluate(p)
    # Accepted as OpenEvolve's fork accepts one (Evaluator.accept_result):
    # never a void or timed-out result, and a failure is logged, not fatal.
    kept_out = r.metrics.get("timeout") is True or r.metrics.get("evaluation_void") is True
    if hasattr(ev, "accept_result") and not kept_out:
        try:
            ev.accept_result(dict(r.metrics), dict(r.artifacts))
        except Exception as e:
            print(f"accept_result failed for {p}: {e!r}", file=sys.stderr)
    out.append({"seed": os.path.splitext(os.path.basename(p))[0],
                "score": r.metrics.get("combined_score", 0.0), "success_rate": r.metrics.get("success_rate", 0.0),
                "family": r.artifacts.get("family", ""), "stage": r.artifacts.get("stage", ""),
                "error": r.artifacts.get("error", "")})
print(json.dumps(out))
"""


def score_seeds(run: str, paths: list) -> list:
    """Scores the seeds with the run's own frozen evaluator, in a process of
    its own, as OpenEvolve will, never with the checkout's."""
    env = {k: v for k, v in os.environ.items() if k not in ("QUIC_GLAMOUR_CONFIG", "OPENEVOLVE_CONFIG_PATH")}
    env["QUIC_GLAMOUR_RUN"] = run
    # The run's code stays as frozen: no bytecode written beside it.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run([sys.executable, "-c", _SCORE, *paths], capture_output=True, text=True, env=env, cwd=run)
    if p.returncode != 0:
        raise SystemExit(f"scoring the seeds failed: {p.stderr.strip()[-2000:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def system_message(sc: dict, base: dict, censor: str, vocab_json: str, seeds_md: str) -> str:
    with open(os.path.join(HERE, "prompt_template.md"), encoding="utf-8") as f:
        t = f.read()
    rungs = ""
    if sc["fitness"] in ("ladder", "live"):
        rungs = "\n".join(f"- `{n}`: {RUNGS[n].models}" for n in sc.get("rungs", []))
    fitness = FITNESS[sc["fitness"]].format(runs=sc.get("ladder_runs", 3), rungs=rungs,
                                            mtu=f"{sc.get('path_mtu', 1500):,}",
                                            live_runs=(sc.get("live") or {}).get("runs", 3),
                                            gate=GATE_RUNG.get(sc.get("country", ""), ""))
    for k, v in {
        "{scenario}": sc["scenario"],
        "{base}": json.dumps(base, indent=2),
        "{max_level}": str(sc["max_level"]),
        "{transfer_kb}": str(round(sc.get("transfer_bytes", 65536) / 1024)),
        "{fitness}": fitness,
        "{stack}": harnesses.get(sc.get("harness", harnesses.DEFAULT)).stack,
        "{accepts}": harnesses.get(sc.get("harness", harnesses.DEFAULT)).accepts,
        "{censor}": censor.strip(),
        "{seeds}": seeds_md,
        "{vocab}": vocab_json,
    }.items():
        t = t.replace(k, v)
    return t


# The modules the evaluator OpenEvolve loads needs; a run holds copies.
CODE = ("evaluator.py", "glamour_spec.py", "ladder.py", "middlebox.py", "snapshot.py", "families.py",
        "live.py", "coordinator.py", "vantage.py", "harnesses.py")


def freeze_run_files(out: str, seeds: list) -> list:
    """Copies the evaluator's code into <out>/code and the seeds into
    <out>/seeds, and returns the copies' paths: OpenEvolve runs only these,
    so a later edit to the checkout never reaches the run."""
    os.makedirs(os.path.join(out, "code"))
    for name in CODE:
        shutil.copy2(os.path.join(HERE, name), os.path.join(out, "code", name))
    os.makedirs(os.path.join(out, "seeds"))
    copies = []
    for p in seeds:
        dst = os.path.join(out, "seeds", os.path.basename(p))
        shutil.copy2(p, dst)
        copies.append(dst)
    return copies


# The prompt templates OpenEvolve loads by default, from the OpenEvolve the
# run is launched with (run_search.py).
OPENEVOLVE_PROMPTS = os.path.join(HERE, "..", "..", "openevolve", "openevolve", "prompts", "defaults")


def freeze_prompts(out: str) -> str:
    """Copies OpenEvolve's prompt templates into <out>/prompts, whose copy
    of every template overrides the default (prompt.template_dir), so its
    workers never read the checkout's."""
    dst = os.path.join(out, "prompts")
    shutil.copytree(OPENEVOLVE_PROMPTS, dst)
    return dst


def usable_seeds(settings, paths: list) -> list:
    """The seeds the run's harness runs, each left out printed with the
    harness's reason. Refuses a scenario whose base, or whose every seed, it
    refuses: every candidate shares the base."""
    import evaluator
    import glamour_spec as gs

    h, binary = harnesses.get(settings.harness), settings.harness_path()
    if not h.refuses_specs:
        return paths

    def why_not(path):
        with open(path, encoding="utf-8") as f:
            return evaluator.why_not_run(settings, binary, gs.strip_markers(f.read()).encode())

    try:
        why = why_not(os.path.join(HERE, "scenarios", settings.scenario + ".json"))
        if why:
            raise SystemExit(f"scenario {settings.scenario} can't run on {h.name}: its base is refused: {why}")
        whys = [(p, why_not(p)) for p in paths]
    except evaluator.InfraError as e:
        raise SystemExit(f"checking the seeds with {h.name}: {e} (run build.sh first)")
    for p, why in whys:
        if why:
            print(f"left out seed {os.path.basename(p)}: {h.name} can't run it: {why}", file=sys.stderr)
    left = [p for p, why in whys if not why]
    if not left:
        raise SystemExit(f"scenario {settings.scenario} can't run on {h.name}: it refuses every seed")
    return left


def build(args) -> tuple:
    if args.fitness == "live" and getattr(args, "score_seeds", False):
        raise SystemExit("--score-seeds can't score a live run's seeds: they would run in country before "
                         "run_search starts the coordinator, and come back void. Score them in a ladder run "
                         "and pass --seed-results")
    out = getattr(args, "out", None)
    if out and os.path.exists(out) and os.listdir(out):
        raise SystemExit(f"{os.path.abspath(out)} isn't empty: a run is created once, in a new directory")
    with open(os.path.join(HERE, "config.yaml"), encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    sc = cfg["scenario_config"]
    sc.update(scenario=args.scenario, country=args.country, max_level=args.max_level, fitness=args.fitness,
              run_id=args.run_id or f"{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}")
    if getattr(args, "rungs", None):
        if args.fitness not in ("ladder", "live"):
            raise SystemExit("--rungs applies only to a ladder or live run")
        sc["rungs"] = [r.strip() for r in args.rungs.split(",") if r.strip()]
    if getattr(args, "harness", None):
        if args.harness != sc.get("harness"):
            # Whatever the config names is the other harness's binary.
            sc["harness_bin"] = ""
        sc["harness"] = args.harness
    if args.fitness not in FITNESS:
        raise SystemExit(f"fitness must be one of {sorted(FITNESS)}")
    import evaluator

    approval = None
    if args.fitness == "live":
        approval = live_approval(args)
        sc["live"] = dict(sc.get("live") or {})
        if not sc["live"].get("sample_seed"):
            # The sample's seed, recorded in the run's frozen settings.
            sc["live"]["sample_seed"] = random.SystemRandom().randrange(1, 2 ** 62)
    try:
        settings = evaluator.settings_from_dict(sc)
    except ValueError as e:
        raise SystemExit(str(e))
    if approval is not None:
        check_covers(settings, *approval[:2])
    # The scenario's deadline, frozen in the run's settings, and OpenEvolve's
    # timeout beyond it, both from the ladder's size.
    sc["deadline_s"] = evaluator.deadline_s(settings)
    cfg["evaluator"]["timeout"] = int(math.ceil(sc["deadline_s"] + OPENEVOLVE_SLACK_S))
    with open(os.path.join(HERE, "scenarios", args.scenario + ".json"), encoding="utf-8") as f:
        base = json.load(f)
    with open(os.path.join(HERE, "censors", args.country + ".md"), encoding="utf-8") as f:
        censor = f.read()
    paths = usable_seeds(settings, seed_paths(args.scenario))
    if len(paths) > cfg["database"]["num_islands"]:
        raise SystemExit(f"{len(paths)} seeds for {cfg['database']['num_islands']} islands")
    glamour_bin = sc["glamour_bin"] if os.path.isabs(sc["glamour_bin"]) else os.path.join(HERE, sc["glamour_bin"])
    if getattr(args, "out", None):
        # The run starts here, once: freeze its snapshot, its rungs and
        # image IDs included for a ladder run, copy in the code OpenEvolve
        # loads and the seeds, and take the vocabulary from the glamour CLI
        # the run compiles with.
        import snapshot

        sc["run_dir"] = out = os.path.abspath(args.out)
        try:
            snap = snapshot.create(evaluator.settings_from_dict(sc), freeze_images=args.fitness in ("ladder", "live"))
        except (snapshot.NoRun, evaluator.InfraError) as e:
            raise SystemExit(str(e))
        if approval is not None:
            import coordinator

            coordinator.approve(out, *approval, note="the run's first approval, at its creation")
        glamour_bin = snap.glamour
        paths = freeze_run_files(out, paths)
        cfg["prompt"]["template_dir"] = freeze_prompts(out)

    results = []
    if args.seed_results:
        with open(args.seed_results, encoding="utf-8") as f:
            results = json.load(f)
    elif args.score_seeds:
        if not out:
            raise SystemExit("--score-seeds needs a run: give --out")

        results = score_seeds(out, paths)

    cfg["prompt"]["system_message"] = system_message(sc, base, censor, vocab(glamour_bin, args.max_level), seeds_section(results))
    cfg["database"]["seed_programs_paths"] = paths
    cfg["database"]["feature_bins"]["family"] = NUM_FAMILIES
    cfg["database"]["feature_bounds"]["family"] = [0, NUM_FAMILIES]
    cfg["database"]["feature_bins"]["ladder_rung"] = LADDER_BINS
    cfg["database"]["feature_bounds"]["ladder_rung"] = [0, LADDER_BINS]
    return cfg, paths[0], results


def live_approval(args) -> tuple:
    """A live run starts only with an approved limit on its live work
    (§19.10): in-country runs, VPS-hours, and who approved them."""
    runs, hours, who = (getattr(args, "approve_runs", None), getattr(args, "approve_vps_hours", None),
                        getattr(args, "approver", None))
    if runs is None or hours is None or not who:
        raise SystemExit("a live run needs an approved limit: --approve-runs, --approve-vps-hours and --approver")
    import coordinator

    try:
        # The same check approve() makes, before the snapshot exists.
        coordinator.check_approval(runs, hours, who)
    except ValueError as e:
        raise SystemExit(f"the approval: {e}")
    if not getattr(args, "out", None):
        raise SystemExit("a live run needs --out: its approval and records live in the run's directory")
    return runs, hours, who


def check_covers(settings, runs: int, hours: float) -> None:
    """Refuses an approval the coordinator could dispatch nothing under:
    every spec would come back void, and the search would spend its model
    calls and ladder runs for nothing."""
    import coordinator
    import live

    ls = live.live_settings(settings.live)
    hosts, remote = (settings.path(p) for p in (ls.hosts_file, ls.remote_bin or
                                                harnesses.get(settings.harness).remote_bin))
    if not (os.path.exists(hosts) and os.path.exists(remote)):
        return  # the snapshot refuses the run, and says why
    try:
        least_runs, least_hours = coordinator.run_minimum(settings, hosts, remote)
    except ValueError as e:
        raise SystemExit(str(e))
    if runs < least_runs or hours < least_hours:
        raise SystemExit(f"the approval of {runs} runs and {hours:g} VPS-hours can't cover this run's first spec: with "
                         f"its settings, hosts and harness it needs at least {least_runs} runs and {least_hours:g} "
                         "VPS-hours")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Write the OpenEvolve config for one QUIC-Glamour search")
    ap.add_argument("--scenario", default="rules-only", help="a base in scenarios/")
    ap.add_argument("--country", default="cn", help="a censor model in censors/")
    ap.add_argument("--max-level", type=int, default=6, help="the target clients' glamour level")
    ap.add_argument("--fitness", default="ladder", help="ladder, live (in country, §19.10), or loopback to test the pipeline")
    ap.add_argument("--approve-runs", type=int, help="live: the approved limit of in-country runs")
    ap.add_argument("--approve-vps-hours", type=float, help="live: the approved limit of VPS-hours")
    ap.add_argument("--approver", help="live: who approved the limit")
    ap.add_argument("--harness", choices=sorted(harnesses.HARNESSES),
                    help="what carries the transfers, in every stage; default the config's. A live run must use "
                         + harnesses.LIVE)
    ap.add_argument("--rungs", help="the ladder's rungs, comma-separated; default the config's")
    ap.add_argument("--run-id", help="scopes the result cache; default a fresh one")
    ap.add_argument("--score-seeds", action="store_true", help="evaluate the seeds and put their results in the prompt")
    ap.add_argument("--seed-results", help="a JSON list of seed results from an earlier --score-seeds")
    ap.add_argument("--out", required=True, help="the new run's directory, absent or empty: its config, snapshot, code and seeds")
    args = ap.parse_args(argv)
    cfg, initial, results = build(args)
    path = os.path.join(args.out, "config.yaml")
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, sort_keys=False, width=1000)
    if results:
        with open(os.path.join(args.out, "seed_results.json"), "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    print(json.dumps({"config": path, "initial_program": initial, "run_id": cfg["scenario_config"]["run_id"]}))


if __name__ == "__main__":
    main()
