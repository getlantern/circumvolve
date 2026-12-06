#!/usr/bin/env python3
"""Runs the QUIC Initial layout evolution locally.

    python run_evaluation.py --iterations 60          # evolve hysteria2x options (JSON)
    python run_evaluation.py --go --iterations 60     # evolve Go strategies

Results go to local_evaluation/<model>/<time>/; the best layout is
best/best_program.json (or .go) there.
"""
import argparse
import os
import shutil
import subprocess
import sys
from datetime import datetime

import yaml


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--iterations", type=int, default=60)
    parser.add_argument("--go", action="store_true", help="evolve Go code in place of hysteria2x options")
    parser.add_argument("--config", help="default: config.yaml, or config_go.yaml with --go")
    parser.add_argument("--output", default="local_evaluation")
    args = parser.parse_args()

    base = os.path.dirname(os.path.abspath(__file__))
    if shutil.which("go") is None:
        print("the Go toolchain is required: https://go.dev/dl/", file=sys.stderr)
        return 1
    seed = "strategy.go" if args.go else "client.json"
    args.config = args.config or ("config_go.yaml" if args.go else "config.yaml")
    with open(os.path.join(base, args.config), encoding="utf-8") as f:
        config = yaml.safe_load(f)
    models = "_".join(str(m.get("name", "model")).replace("/", "_") for m in config["llm"]["models"])
    out = os.path.join(base, args.output, models, datetime.now().strftime("%Y-%m-%d_%H-%M"))
    os.makedirs(out)
    config["log_dir"] = os.path.join(out, "logs/")
    config_path = os.path.join(out, "config.yaml")
    with open(config_path, "w", encoding="utf-8") as f:
        yaml.dump(config, f)
    program = shutil.copy2(os.path.join(base, seed), os.path.join(out, seed))

    cmd = [
        sys.executable,
        os.path.abspath(os.path.join(base, "../../openevolve/openevolve-run.py")),
        program,
        os.path.join(base, "evaluator.py"),
        "--config", config_path,
        "--output", out,
        "--iterations", str(args.iterations),
    ]
    print("output:", out, flush=True)
    with open(os.path.join(out, "execution.log"), "w", encoding="utf-8") as log:
        process = subprocess.Popen(cmd, cwd=base, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        for line in process.stdout:
            sys.stdout.write(line)
            log.write(line)
            log.flush()
        return process.wait()


if __name__ == "__main__":
    sys.exit(main())
