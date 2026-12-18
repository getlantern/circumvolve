#!/usr/bin/env python3
"""Runs one QUIC-Glamour search: creates a new run with make_config.py,
then runs OpenEvolve on the run's own copies of the seeds and evaluator.
Run build.sh first.

The rule for a run: it reads only its own directory (its config, snapshot,
code, seeds and prompt templates, all frozen when it was created), and the
checkout must not be rebuilt or edited while a run is going. Rebuild or
edit between runs, and start a new run to use the change."""

import argparse
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import make_config  # noqa: E402


def run_dir(output: str, scenario: str, country: str) -> str:
    """Creates a directory no other run shares, launched in the same second
    or not: its config, logs and OpenEvolve output go there."""
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    out = os.path.abspath(os.path.join(output, scenario, country, f"{stamp}-{uuid.uuid4().hex[:8]}"))
    os.makedirs(out)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scenario", default="rules-only")
    ap.add_argument("--country", default="cn")
    ap.add_argument("--max-level", type=int, default=6)
    ap.add_argument("--fitness", default="ladder")
    ap.add_argument("--approve-runs", type=int, help="live: the approved limit of in-country runs")
    ap.add_argument("--approve-vps-hours", type=float, help="live: the approved limit of VPS-hours")
    ap.add_argument("--approver", help="live: who approved the limit")
    ap.add_argument("--rungs", help="the ladder's rungs, comma-separated; default the config's")
    ap.add_argument("--iterations", type=int)
    ap.add_argument("--score-seeds", action="store_true")
    ap.add_argument("--output", default=os.path.join(HERE, "runs"))
    a = ap.parse_args()

    out = run_dir(a.output, a.scenario, a.country)
    argv = ["--scenario", a.scenario, "--country", a.country, "--max-level", str(a.max_level),
            "--fitness", a.fitness, "--out", out]
    if a.score_seeds:
        argv.append("--score-seeds")
    if a.rungs:
        argv += ["--rungs", a.rungs]
    if a.fitness == "live":
        for flag, v in (("--approve-runs", a.approve_runs), ("--approve-vps-hours", a.approve_vps_hours),
                        ("--approver", a.approver)):
            if v is not None:
                argv += [flag, str(v)]
    make_config.main(argv)
    cmd, env = launch(out, a.iterations)
    print(json.dumps({"run": out, "command": cmd}))
    if a.fitness != "live":
        return subprocess.call(cmd, env=env)
    return with_coordinator(out, lambda: subprocess.call(cmd, env=env))


def with_coordinator(out: str, search, popen=subprocess.Popen, call=subprocess.call, wait_s: float = 30.0) -> int:
    """Runs search with the live run's coordinator beside it (§19.10), and
    afterwards, however the search ends, stops it, which releases every
    instance, sweeps the run's tag for any left behind, and prints the
    run's report: gate counts, disagreements and live work."""
    import time

    import coordinator

    # The run's own frozen coordinator, never the checkout's.
    me = [sys.executable, os.path.join(out, "code", "coordinator.py")]
    proc = popen(me + ["serve", out])
    try:
        client = coordinator.Client(coordinator.socket_path(out))
        until = time.monotonic() + wait_s
        while True:
            try:
                client.call({"op": "ping"}, 5)
                break
            except OSError:
                if proc.poll() is not None or time.monotonic() >= until:
                    raise SystemExit("the live coordinator didn't start")
                time.sleep(0.5)
        return search()
    finally:
        try:
            coordinator.Client(coordinator.socket_path(out)).call({"op": "shutdown"}, 30)
            proc.wait(timeout=600)
        except Exception:
            proc.kill()
        call(me + ["sweep", out])
        call(me + ["report", out])


def launch(out: str, iterations=None) -> tuple:
    """OpenEvolve's command for the run in out, made by make_config.py: its
    config, its frozen seeds and its frozen evaluator, never the checkout's,
    with the run named in QUIC_GLAMOUR_RUN, by its absolute path."""
    out = os.path.abspath(out)
    with open(os.path.join(out, "config.yaml"), encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    initial = cfg["database"]["seed_programs_paths"][0]
    cmd = [sys.executable, os.path.join(HERE, "..", "..", "openevolve", "openevolve-run.py"),
           initial, os.path.join(out, "code", "evaluator.py"), "--config", os.path.join(out, "config.yaml"),
           "--output", out]
    if iterations:
        cmd += ["--iterations", str(iterations)]
    env = {k: v for k, v in os.environ.items() if k not in ("QUIC_GLAMOUR_CONFIG", "OPENEVOLVE_CONFIG_PATH")}
    env["QUIC_GLAMOUR_RUN"] = out
    return cmd, env


if __name__ == "__main__":
    sys.exit(main())
