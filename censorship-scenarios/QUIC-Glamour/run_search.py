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
    return with_coordinator(out, lambda: subprocess.Popen(cmd, env=env))


# How often a dead coordinator is restarted before the search is stopped.
MAX_RESTARTS = 3


def with_coordinator(out: str, start_search, popen=subprocess.Popen, call=subprocess.call, wait_s: float = 30.0,
                     poll_s: float = 2.0, max_restarts: int = MAX_RESTARTS, sleep=None) -> int:
    """Runs the search (start_search() returns its process) with the live
    run's coordinator beside it (§19.10). A coordinator that dies is
    started again, which sweeps what it left; after max_restarts the search
    is stopped rather than left taking voids. However it ends, a signal
    (SIGTERM, SIGHUP, SIGINT) included, the search is stopped, the
    coordinator told to stop, which releases every instance, the run's tag
    swept for any left, and the run's report printed."""
    import signal
    import time

    import coordinator

    sleep = sleep or time.sleep
    # The run's own frozen coordinator, never the checkout's.
    me = [sys.executable, os.path.join(out, "code", "coordinator.py")]
    client = coordinator.Client(coordinator.socket_path(out))

    child = {}

    def start():
        # Kept before polling, so cleanup finds a child that never answers.
        proc = child["proc"] = popen(me + ["serve", out])
        until = time.monotonic() + wait_s
        while True:
            try:
                client.call({"op": "ping"}, 5)
                return proc
            except OSError:
                if proc.poll() is not None or time.monotonic() >= until:
                    raise SystemExit("the live coordinator didn't start")
                sleep(0.5)

    def on_signal(signum, frame):
        raise SystemExit(128 + signum)

    old = {sig: signal.signal(sig, on_signal) for sig in (signal.SIGTERM, signal.SIGHUP)}
    search = None
    try:
        start()
        search = start_search()
        restarts = 0
        while search.poll() is None:
            proc = child["proc"]
            if proc.poll() is not None:
                restarts += 1
                if restarts > max_restarts:
                    print(f"the live coordinator died {restarts} times; stopping the search", file=sys.stderr)
                    search.terminate()
                    search.wait()
                    return 1
                print(f"the live coordinator died (exit {proc.poll()}); restarting it", file=sys.stderr)
                start()
            sleep(poll_s)
        return search.returncode
    finally:
        try:
            if search is not None and search.poll() is None:
                search.terminate()
                search.wait()
            proc = child.get("proc")
            if proc is not None:
                try:
                    client.call({"op": "shutdown"}, 30)
                    proc.wait(timeout=600)
                except Exception:
                    proc.kill()
                    proc.wait(timeout=60)
            call(me + ["sweep", out])
            call(me + ["report", out])
        finally:
            for sig, h in old.items():
                signal.signal(sig, h)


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
