#!/usr/bin/env python3
"""Runs one QUIC-Glamour search: writes its config with make_config.py,
then runs OpenEvolve on the scenario's first seed with the evaluator
reading that config. Run build.sh first."""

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
    out = os.path.join(output, scenario, country, f"{stamp}-{uuid.uuid4().hex[:8]}")
    os.makedirs(out)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scenario", default="rules-only")
    ap.add_argument("--country", default="cn")
    ap.add_argument("--max-level", type=int, default=6)
    ap.add_argument("--fitness", default="opengfw")
    ap.add_argument("--iterations", type=int)
    ap.add_argument("--score-seeds", action="store_true")
    ap.add_argument("--output", default=os.path.join(HERE, "runs"))
    a = ap.parse_args()

    out = run_dir(a.output, a.scenario, a.country)
    argv = ["--scenario", a.scenario, "--country", a.country, "--max-level", str(a.max_level),
            "--fitness", a.fitness, "--out", out]
    if a.score_seeds:
        argv.append("--score-seeds")
    make_config.main(argv)
    with open(os.path.join(out, "config.yaml"), encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    # make_config froze the run's snapshot; an OpenGFW run freezes its image
    # IDs now too, before any evaluation.
    import evaluator
    import snapshot

    snap = snapshot.ensure(evaluator.settings_from_dict(cfg["scenario_config"]), freeze_images=a.fitness == "opengfw")
    print(json.dumps({"snapshot": snap.manifest()}))
    initial = cfg["database"]["seed_programs_paths"][0]
    cmd = [sys.executable, os.path.join(HERE, "..", "..", "openevolve", "openevolve-run.py"),
           initial, os.path.join(HERE, "evaluator.py"), "--config", os.path.join(out, "config.yaml"),
           "--output", out]
    if a.iterations:
        cmd += ["--iterations", str(a.iterations)]
    env = dict(os.environ, QUIC_GLAMOUR_CONFIG=os.path.join(out, "config.yaml"))
    print(json.dumps({"run": out, "command": cmd}))
    return subprocess.call(cmd, env=env)


if __name__ == "__main__":
    sys.exit(main())
