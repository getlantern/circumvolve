"""Scores a QUIC Initial layout.

The evolved program is either a .json file of hysteria2x outbound options
(initial_layout, pre_initial_junk, initial_packet_size, chrome_parrot), which
the harness applies as hysteria2x does, or a .go file, package
strategy, that defines Layout(p *quicinitial.Initial) []byte and is compiled
into the harness. Either way the harness runs real hysteria2 sessions with the
client's Initial packets re-framed by the layout and shows the datagrams to a
set of censors. No Docker is needed, only the Go toolchain.
"""

import json
import os
import shutil
import subprocess
import tempfile

from openevolve.evaluation_result import EvaluationResult

HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "harness")
BUILD_TIMEOUT = 240
RUN_TIMEOUT = 90
MAX_TEXT = 4000


def _failed(stage: str, detail: str) -> EvaluationResult:
    return EvaluationResult(
        metrics={"combined_score": 0.0, "evasion_success": 0.0, "handshake_rate": 0.0},
        artifacts={"failed_at": stage, "detail": detail[-MAX_TEXT:]},
    )


def _go(workdir: str, args: list, timeout: int) -> subprocess.CompletedProcess:
    env = dict(os.environ, GOFLAGS="-mod=readonly", GOWORK="off")
    return subprocess.run(
        ["go", *args], cwd=workdir, env=env, capture_output=True, text=True, timeout=timeout
    )


def _report(run: subprocess.CompletedProcess) -> EvaluationResult:
    if run.returncode == 3:
        return _failed("config rejected", run.stdout)
    if run.returncode != 0:
        return _failed("run", run.stdout + run.stderr)
    try:
        result = json.loads(run.stdout)
    except json.JSONDecodeError:
        return _failed("run", "the harness printed no result: " + run.stdout + run.stderr)

    metrics = {
        "combined_score": float(result["combined_score"]),
        "evasion_success": float(result["evasion_success"]),
        "handshake_rate": float(result["handshake_rate"]),
        "handshake_ms": float(result["handshake_ms"]),
    }
    for name, share in result["evaded"].items():
        metrics[f"evaded_{name}"] = float(share)
    artifacts = {
        "censors": "\n".join(f"{k}: {v}" for k, v in sorted(result["censors"].items())),
        "verdicts_first_handshake": "\n".join(result.get("notes") or ["no handshake completed"]),
        "wire_layout_first_handshake": "\n".join(result.get("layout") or [])[:MAX_TEXT],
    }
    if result.get("errors"):
        artifacts["handshake_errors"] = "\n".join(result["errors"])[:MAX_TEXT]
    return EvaluationResult(metrics=metrics, artifacts=artifacts)


def evaluate(program_path: str) -> EvaluationResult:
    if not program_path.endswith(".go"):
        # Options are data: the harness as it stands applies them, so nothing
        # generated is compiled or run.
        try:
            return _report(_go(HARNESS, ["run", "./cmd/eval", "-config", os.path.abspath(program_path)], BUILD_TIMEOUT))
        except subprocess.TimeoutExpired as exc:
            return _failed("timeout", f"ran past {exc.timeout}s")
    workdir = tempfile.mkdtemp(prefix="quic-initial-go-")
    try:
        harness = os.path.join(workdir, "harness")
        shutil.copytree(HARNESS, harness)
        strategy = os.path.join(harness, "strategy", "strategy.go")
        shutil.copyfile(program_path, strategy)

        try:
            # The check is built without the strategy, so it runs before any
            # evolved code is compiled.
            check = _go(harness, ["run", "./cmd/check", strategy], BUILD_TIMEOUT)
            if check.returncode != 0:
                return _failed("check", check.stdout + check.stderr)
            build = _go(harness, ["build", "-o", "eval.bin", "./cmd/eval"], BUILD_TIMEOUT)
            if build.returncode != 0:
                return _failed("compile", build.stdout + build.stderr)
            run = subprocess.run(
                [os.path.join(harness, "eval.bin")],
                cwd=harness, capture_output=True, text=True, timeout=RUN_TIMEOUT,
            )
        except subprocess.TimeoutExpired as exc:
            return _failed("timeout", f"{exc.cmd} ran past {exc.timeout}s")
        return _report(run)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    import sys

    outcome = evaluate(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HARNESS), "client.json"))
    print(json.dumps(outcome.metrics, indent=2))
    for key, value in outcome.artifacts.items():
        print(f"--- {key}\n{value}")
