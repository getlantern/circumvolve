"""The live search's gate, its sample and its records (glamour DESIGN.md
§19.10).

A live run (fitness "live") runs every stage of §19.3: compile, loopback,
the censor ladder in docker, then in country through the coordinator
(coordinator.py). The ladder gates the last stage:

- A spec goes in country when it passes the rung that models the
  scenario's country: gfw-2025 for China, tspu-2026 for Russia. No other
  rung stands in for it.
- A spec the rung stops goes anyway when the sample draws it: a share of
  sample_share (10% by default), or approx_share (half) when its block on
  gfw-2025 is labelled an approximation (§19.9). The draw is a hash of the
  run's recorded seed and the spec's content hash, so it is reproducible
  and doesn't depend on which worker evaluates the spec, or when.
- A spec whose ladder evaluation is void has no verdict: the evaluator
  returns it void, to be evaluated again (ladder.py, evaluator.py).
- Iran gates on next-sni, which can't be enabled yet, so an Iran live run
  is refused.

A spec the gate stops and the sample skips scores zero, with an artifact
naming the rung. The run records each spec's gate decision (gate.json) and
every disagreement between the country's rung and the real censor, in both
directions, with both verdicts and the spec (disagreements.jsonl), under
<run_dir>/live/.
"""

import fcntl
import hashlib
import json
import math
import os
import tempfile
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
from typing import Dict, List, Optional

import ladder

# The rung that models each country, which gates its live search.
GATE_RUNG = {"cn": "gfw-2025", "ru": "tspu-2026", "ir": "next-sni"}

# Each country's measured residual block (§4.7): 180 s on the server port
# in China, 420 s on the 4-tuple in Russia, refreshed by every packet.
RESIDUAL_BLOCK_S = {"cn": 180.0, "ru": 420.0}

# A spec counts as passing, on a rung or in country, at this success rate
# (§19.3, §19.9).
PASS_RATE = 0.5

# What a live elite is evidence of (§19.4, §19.10): glamour-eval's client.
EVIDENCE = ("evidence about the censor and Lantern's hysteria2x client together: the in-country client is "
            "glamour-eval, lantern-box's hysteria2x outbound with its SNI cutting off, against a stock hysteria2 "
            "inbound. Users run it with SNI cutting on, so an elite is checked again with it on before it becomes "
            "a track, and specs that need the server-side normalizer were never run (§19.4)")
UNCONFIRMED = ("UNCONFIRMED: it passed at one vantage point and the run has no second to confirm it at, so it "
               "isn't an elite and can't be promoted until a second vantage point confirms it (§19.3, G4c)")


def evidence(unconfirmed: bool) -> str:
    """What a live result is evidence of, saying so when it is
    unconfirmed."""
    return f"{UNCONFIRMED}. {EVIDENCE}" if unconfirmed else EVIDENCE


@dataclass
class LiveSettings:
    # The vantage points and the test server: addresses, SSH users and key
    # paths, never secrets (vantage.py). Not in the repository; a run
    # freezes a copy.
    hosts_file: str = "live-hosts.yaml"
    # k: runs per spec in each in-country batch.
    runs: int = 3
    # A batch voided by its controls runs again this many times, after
    # void_wait_s, before the evaluation is void.
    void_retries: int = 2
    void_wait_s: float = 60.0
    sample_share: float = 0.1
    approx_share: float = 0.5
    # The sample's seed, recorded in the run; 0 means make_config.py draws
    # one when it creates the run.
    sample_seed: int = 0
    # The passing control: a framing builtin's seed, by scenario.
    positive_control: str = "framing-salamander-compat"
    # The late exchange waits the largest onset among the vantage point's
    # controls of the last onset_window_s, plus late_margin_s.
    late_margin_s: float = 2.0
    late_timeout_s: float = 10.0
    run_timeout_s: float = 30.0
    onset_window_s: float = 3600.0
    # A server port rests this long after a run; 0 means the country's
    # residual block (RESIDUAL_BLOCK_S) plus cooldown_margin_s.
    cooldown_s: float = 0.0
    cooldown_margin_s: float = 10.0
    port_low: int = 20000
    port_high: int = 32000
    # The port cooldown table, shared by every live run and checkout, since
    # a standing machine's ports stay blocked from one run to the next.
    state_dir: str = "~/.circumvolve/quic-glamour/live-state"
    # The harness for the vantage points and the test server, which are
    # linux/amd64; empty means build.sh's build of the run's harness.
    remote_bin: str = ""
    # VPS lifetimes: an instance idle this long is released; every
    # instance is released this long after the coordinator starts; an
    # instance's provider-side auto-release, its whole window charged up
    # front, is at most instance_window_h ahead.
    idle_release_s: float = 600.0
    teardown_after_h: float = 12.0
    instance_window_h: float = 2.0
    provision_timeout_s: float = 600.0

    def cooldown(self, country: str) -> float:
        return self.cooldown_s or RESIDUAL_BLOCK_S[country] + self.cooldown_margin_s


# The shortest late margin: the harness takes whole milliseconds, and refuses
# a late wait of none, which a control with no onset and no margin would ask
# for.
MIN_DURATION_S = 0.001


def live_settings(d: Optional[dict]) -> LiveSettings:
    ls = LiveSettings()
    names = {f.name for f in fields(LiveSettings)}
    for k, v in (d or {}).items():
        if k not in names:
            raise ValueError(f"no live setting {k!r}")
        setattr(ls, k, type(getattr(ls, k))(v))
    for k in ("sample_share", "approx_share"):
        v = getattr(ls, k)
        if not (math.isfinite(v) and 0 <= v <= 1):
            raise ValueError(f"live.{k} must be a share between 0 and 1")
    if ls.runs < 1 or ls.void_retries < 0:
        raise ValueError("live.runs must be at least 1 and live.void_retries 0 or more")
    for k in ("void_wait_s", "onset_window_s", "cooldown_s", "cooldown_margin_s"):
        if not (math.isfinite(getattr(ls, k)) and getattr(ls, k) >= 0):
            raise ValueError(f"live.{k} must be a finite number of seconds, 0 or more")
    if not (math.isfinite(ls.late_margin_s) and ls.late_margin_s >= MIN_DURATION_S):
        raise ValueError(f"live.late_margin_s must be a finite duration of at least {MIN_DURATION_S * 1000:.0f} ms")
    for k in ("late_timeout_s", "run_timeout_s", "idle_release_s", "teardown_after_h", "provision_timeout_s",
              "instance_window_h"):
        if not (math.isfinite(getattr(ls, k)) and getattr(ls, k) > 0):
            raise ValueError(f"live.{k} must be positive")
    if not 1024 <= ls.port_low < ls.port_high <= 32768:
        raise ValueError("the live port pool must lie in [1024, 32768), below the client's source ports")
    return ls


def check_country(country: str, rungs: List[str]) -> str:
    """The rung gating a live search in country, which the run must
    enable. Refuses Iran until next-sni can be enabled, and a country with
    no rung."""
    if country not in GATE_RUNG:
        raise ValueError(f"no live search for {country!r}: only {sorted(GATE_RUNG)} have a gating rung")
    rung = GATE_RUNG[country]
    if ladder.RUNGS[rung].unavailable:
        raise ValueError(f"a {country} live search gates on {rung}, which can't be enabled yet "
                         f"({ladder.RUNGS[rung].unavailable}); it waits for it (§19.10)")
    if rung not in rungs:
        raise ValueError(f"a {country} live search gates on {rung}: enable it in rungs")
    return rung


def draw(seed: int, content_hash: str) -> float:
    """The sample's draw for a spec, uniform on [0, 1): a hash of the run's
    seed and the spec's content hash."""
    h = hashlib.sha256(f"quic-glamour sample|{seed}|{content_hash}".encode()).digest()
    return int.from_bytes(h[:8], "big") / 2 ** 64


@dataclass
class Decision:
    rung: str
    passed: bool  # the country's rung passed the spec
    dispatch: bool  # it goes in country
    approximation: bool  # its block is labelled an approximation (§19.9)
    sampled: bool  # it goes despite failing the rung
    share: float  # the sample's share for it, when it failed the rung
    draw: float
    rate: float  # its success rate on the rung

    @property
    def kind(self) -> str:
        if self.passed:
            return "pass"
        return "sampled" if self.sampled else "stopped"

    def why(self) -> str:
        if self.passed:
            return f"passed {self.rung}"
        what = f"failed {self.rung} (success rate {self.rate:.2f})"
        if self.approximation:
            what += ", a block labelled an approximation"
        if self.sampled:
            return f"{what}; sampled in country anyway (share {self.share:g}, draw {self.draw:.4f})"
        return f"{what}; the sample skipped it (share {self.share:g}, draw {self.draw:.4f})"


def gate(country: str, results: Dict[str, dict], seed: int, content_hash: str, ls: LiveSettings) -> Decision:
    """The gate's decision for a spec with valid ladder results: in country
    when the country's rung passed it, or when the sample draws it."""
    rung = GATE_RUNG[country]
    r = results[rung]
    passed = bool(r.get("passed"))
    approx = not passed and bool(r.get("approximation"))
    share = ls.approx_share if approx else ls.sample_share
    d = draw(seed, content_hash)
    sampled = not passed and d < share
    return Decision(rung, passed, passed or sampled, approx, sampled, 0.0 if passed else share, d,
                    float(r.get("success_rate", 0.0)))


@contextmanager
def _locked(path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _read_json(path: str, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path: str, value) -> None:
    """Writes value to path atomically and durably: a temporary file,
    fsynced, renamed over path, then the directory fsynced, so a crash
    leaves the old file or the new one, never a torn one."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    fsync_dir(d)


def fsync_dir(d: str) -> None:
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _counts(items) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for i in items:
        out[i] = out.get(i, 0) + 1
    return out


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Records:
    """A live run's records under <run_dir>/live/: each spec's gate
    decision, keyed by content hash so a spec evaluated again (after a
    void) counts once, and the disagreements between the country's rung and
    the censor."""

    def __init__(self, run_dir: str):
        self.dir = os.path.join(run_dir, "live")
        self.gate_path = os.path.join(self.dir, "gate.json")
        self.disagreements_path = os.path.join(self.dir, "disagreements.jsonl")
        self.results_path = os.path.join(self.dir, "results.json")

    def note_result(self, content_hash: str, live_result: dict) -> None:
        """A spec's in-country outcome, keyed by content hash, so the report
        can say which results are unconfirmed."""
        with _locked(self.results_path):
            got = _read_json(self.results_path, {})
            got[content_hash] = {"at": now_iso(), "success_rate": live_result["success_rate"],
                                 "confirmed": bool(live_result.get("confirmed")),
                                 "unconfirmed": bool(live_result.get("unconfirmed")),
                                 "elite": bool(live_result.get("elite")),
                                 "host_key_source": {b["vantage"]: b.get("host_key_source", "")
                                                     for b in (live_result.get("primary"), live_result.get("confirm"))
                                                     if isinstance(b, dict) and b.get("vantage")}}
            write_json(self.results_path, got)

    def note_gate(self, content_hash: str, d: Decision) -> None:
        with _locked(self.gate_path):
            g = _read_json(self.gate_path, {})
            g[content_hash] = {**asdict(d), "kind": d.kind, "at": now_iso()}
            write_json(self.gate_path, g)

    def note_disagreement(self, content_hash: str, spec: str, d: Decision, live: dict) -> Optional[dict]:
        """Records a disagreement between the rung's verdict and the
        censor's, if there is one, and returns it: too strict when the rung
        stopped a spec that passes in country, too loose when it passed one
        that fails there."""
        live_passed = live["success_rate"] >= PASS_RATE
        if live_passed == d.passed:
            return None
        rec = {
            "at": now_iso(),
            "content_hash": content_hash,
            "rung": d.rung,
            "direction": "rung too strict" if live_passed else "rung too loose",
            "rung_verdict": {"passed": d.passed, "success_rate": d.rate, "approximation": d.approximation,
                             "sampled": d.sampled},
            "censor_verdict": {"passed": live_passed, "success_rate": live["success_rate"],
                               "vantage": live.get("primary", {}).get("vantage")},
            "spec": spec,
        }
        with _locked(self.disagreements_path):
            with open(self.disagreements_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
        return rec

    def report(self) -> dict:
        """The gate's counts, so a gate that lets nearly everything through
        shows early, and the disagreements' counts by direction."""
        g = _read_json(self.gate_path, {})
        kinds = [v.get("kind") for v in g.values()]
        sampled = [v for v in g.values() if v.get("kind") == "sampled"]
        dis = []
        try:
            with open(self.disagreements_path, encoding="utf-8") as f:
                dis = [json.loads(l) for l in f if l.strip()]
        except OSError:
            pass
        res = _read_json(self.results_path, {})
        return {
            "in_country": len(res),
            # How each batch's vantage host key was trusted: pinned,
            # console or first-use.
            "host_key_sources": _counts(s for v in res.values() for s in (v.get("host_key_source") or {}).values() if s),
            # Only confirmed elites can be promoted (§19.3); unconfirmed
            # results are listed apart and never promoted.
            "promotable": sorted(h for h, v in res.items() if v.get("elite") and v.get("confirmed")),
            # Passed at one vantage point with no second to confirm them:
            # not elites, and not promotable until confirmed.
            "unconfirmed": sorted(h for h, v in res.items() if v.get("unconfirmed")),
            "gated": len(g),
            "gate_passed": kinds.count("pass"),
            "gate_stopped": kinds.count("stopped"),
            "sampled": len(sampled),
            "sampled_approximation": sum(1 for v in sampled if v.get("approximation")),
            "pass_share": (kinds.count("pass") / len(g)) if g else None,
            "disagreements": {
                "rung too strict": sum(1 for d in dis if d["direction"] == "rung too strict"),
                "rung too loose": sum(1 for d in dis if d["direction"] == "rung too loose"),
            },
        }
