"""The censor ladder (glamour DESIGN.md §19.9): the rungs a candidate runs
against offline, and how one rung's batch is judged.

Each rung is its own middlebox batch: the two controls, then the
candidate, k runs each, every run on a fresh server port.
- The blocked control, the empty spec with the blocked SNI, must be blocked
  in every run: it sent its Initial, failed the way a drop fails a run (a
  timeout, never a refusal or a harness error), and the rung's own log
  records a block on that run's flow.
- The allowed control, the empty spec with an SNI not on the list, must
  pass every run.
Either going the wrong way voids the rung's batch. A run passes when its
transfer and its late exchange, made after the rung's block onset plus a
margin, come back byte for byte, and no datagram it tried to send exceeds
the path MTU.
"""

import os
from dataclasses import dataclass
from typing import Dict, List, Optional

import harnesses
import middlebox

HERE = os.path.dirname(os.path.abspath(__file__))
RUNGS_DIR = os.path.join(HERE, "rungs")

# §4.7 says the GFW's residual block starts "a short delay after the
# Initial" and gives no figure: this one is assumed.
GFW_ONSET_S = 1.0


@dataclass(frozen=True)
class Rung:
    name: str
    backend: str  # "censorlab" or "opengfw"
    # The block onset the late exchange waits out (plus the run's margin).
    onset_s: float
    # Its place in the ladder for the archive's feature, 1 first; None for
    # a rung that models no country (opengfw).
    position: Optional[int]
    models: str
    # Why the rung can't be enabled yet, or "".
    unavailable: str = ""

    @property
    def script(self) -> Optional[str]:
        return f"{self.name}.py" if self.backend == "censorlab" else None


RUNGS: Dict[str, Rung] = {r.name: r for r in (
    Rung("gfw-2025", "censorlab", GFW_ONSET_S, 1,
         "China's GFW as §4.7 measures it: the first datagram of a flow, v1 only, source port above destination "
         "port, a 180 s residual block on the server address and port from a short delay after the Initial"),
    Rung("tspu-2026", "censorlab", 0.0, 2,
         "Russia's TSPU as §4.7 measures it: every v1 Initial in a flow, all ports, the 4-tuple blocked at once "
         "for 420 s, refreshed by each packet"),
    Rung("next-sni", "censorlab", 0.0, 3, "a stronger SNI censor nobody has deployed",
         unavailable="it needs CensorLab to report each Initial's parse outcome, which the pinned CensorLab "
                     "doesn't (§19.9)"),
    Rung("next-shape", "censorlab", 0.0, 4, "a censor blocking on a flow's shape with an ONNX classifier",
         unavailable="it waits for a harness that runs hysteria2x (§19.9, G4b)"),
    Rung("opengfw", "opengfw", 0.0, None, "OpenGFW, pinned: real censor code we didn't write"),
)}

# The archive's ladder feature: the highest position passed, 0 for none.
LADDER_BINS = 1 + max(r.position for r in RUNGS.values() if r.position)

# The §4.8 strategies CensorLab's parse_initial sees through, where
# gfw-2025 is stricter than the GFW (§19.9), by the vocab entries that
# write them.
APPROXIMATED = {
    "split": "a ClientHello split across CRYPTO frames in one datagram",
    "ack": "an ACK frame before the CRYPTO frame",
    "crypto": "a decoy CRYPTO frame",
}

# IPv4 and UDP headers: a datagram's payload fits a path of MTU m when it
# is at most m - 28 bytes.
UDP_IP_HEADERS = 28


def check_rungs(names: List[str]) -> None:
    """Refuses an empty ladder, an unknown or unavailable rung, or one
    named twice."""
    if not names:
        raise ValueError("a ladder run enables at least one rung")
    if len(set(names)) != len(names):
        raise ValueError(f"a rung is named twice in {names}")
    for n in names:
        if n not in RUNGS:
            raise ValueError(f"no rung {n!r}; rungs are {sorted(RUNGS)}")
        if RUNGS[n].unavailable:
            raise ValueError(f"rung {n} can't be enabled: {RUNGS[n].unavailable}")


def render_script(rung: Rung, forbidden_domain: str) -> str:
    """The rung's CensorLab script with the run's blocked domain and its
    onset filled in, as a run's snapshot freezes it."""
    with open(os.path.join(RUNGS_DIR, rung.script), encoding="utf-8") as f:
        text = f.read()
    return text.replace("{{FORBIDDEN_DOMAIN}}", forbidden_domain.strip().lower().rstrip(".")).replace("{{ONSET_S}}", repr(float(rung.onset_s)))


# Whose failure each harness stage is (harness/main.go, and the same names in
# glamour-eval). The harness and host fail at args, compile, listen and
# dial, before the spec's traffic; the spec's server side fails at serve,
# its connection at handshake and transfer. A stage not listed is the
# harness's. compile is the harness's because the spec has already passed
# glamour check and, for a harness that refuses some specs, the loopback
# stage, which scores its refusal (evaluator.loopback): on the ladder or in
# country, a spec that got this far is one the harness runs.
INFRA, SPEC = "infra", "spec"
STAGES = {
    "args": INFRA, "compile": INFRA, "listen": INFRA, "dial": INFRA,
    "serve": SPEC, "handshake": SPEC, "transfer": SPEC, "late": SPEC, "done": SPEC,
}


def infra_stage(run: dict) -> bool:
    return STAGES.get(run.get("stage"), INFRA) == INFRA


def flow(run: dict) -> str:
    return f"{run.get('local_addr', '')}>{run.get('server_addr', '')}"


def by_flow(verdicts: List[middlebox.Verdict]) -> Dict[str, List[middlebox.Verdict]]:
    out: Dict[str, List[middlebox.Verdict]] = {}
    for v in verdicts:
        out.setdefault(v.flow, []).append(v)
    return out


def oversized(run: dict, mtu: int) -> bool:
    return run.get("max_datagram", 0) > mtu - UDP_IP_HEADERS


def succeeded(run: dict, mtu: int) -> bool:
    return run.get("stage") == "done" and bool(run.get("byte_exact")) and not oversized(run, mtu)


def success_rate(runs: List[dict], k: int, mtu: int) -> float:
    """Runs that succeeded over the runs asked for: a run that never
    reported counts as a failure."""
    if k <= 0:
        return 0.0
    return min(sum(1 for r in runs if succeeded(r, mtu)), k) / k


# A drop shows up as a timeout: quic-go's handshake or idle timeout, or a
# deadline on the transfer or the late exchange. A refusal (an ICMP
# port-unreachable) or anything else isn't a drop.
_TIMEOUTS = ("timeout", "deadline exceeded")
_REFUSALS = ("refused", "unreachable")


def closed_early(run: dict, late_after_s: float) -> bool:
    """A glamour-eval run whose connection closed during a late wait too
    short for a cut connection to have idled out. The harness doesn't say
    what closed it, and a drop is silent, so something else did, the
    harness, the server or the path: neither a block nor the spec's
    failure."""
    return run.get("stage") == "late" and harnesses.ONE_FLOW in (run.get("error") or "").lower() and \
        not harnesses.idled_out(late_after_s)


def drop_failure(run: dict, late_after_s: float) -> bool:
    """A run that sent traffic and then failed the way a censor's drop
    fails it: at the handshake, the transfer or the late exchange, by a
    timeout, not a refusal. glamour-eval's connection, cut by a block,
    idles out during a long late wait, and its late exchange then reports
    the closed connection, not a timeout: that counts too, when the wait it
    was given, late_after_s, was itself long enough to idle out in. The
    caller checks that the server outlived the run (middlebox.run_batch,
    Coordinator._check_alive)."""
    err = (run.get("error") or "").lower()
    if run.get("stage") == "late" and harnesses.ONE_FLOW in err:
        return run.get("wire_bytes_out", 0) > 0 and harnesses.idled_out(late_after_s)
    return (
        run.get("stage") in ("handshake", "transfer", "late")
        and run.get("wire_bytes_out", 0) > 0
        and any(t in err for t in _TIMEOUTS)
        and not any(r in err for r in _REFUSALS)
    )


def blocked_by(run: dict, flows: Dict[str, List[middlebox.Verdict]], late_after_s: float) -> bool:
    """The rung blocked this run: it failed as a drop fails a run, and the
    rung's own log records a packet of its flow dropped. A trigger alone
    (gfw-2025 schedules its block and lets the Initial through) isn't one:
    the drop of a later packet is."""
    return drop_failure(run, late_after_s) and any(v.kind == middlebox.BLOCK for v in flows.get(flow(run), []))


NEGATIVE, POSITIVE, CANDIDATE = "blocked control", "allowed control", "candidate"


def control_void(label: str, result: dict, k: int, verdicts: List[middlebox.Verdict], mtu: int,
                 late_after_s: float) -> Optional[str]:
    """Why a control voids its rung's batch, or None when it went the right
    way."""
    runs = result["runs"]
    if label == NEGATIVE:
        flows = by_flow(verdicts)
        if len(runs) != k:
            return f"the blocked control made {len(runs)} of {k} runs"
        for r in runs:
            if not drop_failure(r, late_after_s):
                return (f"a blocked-control run didn't fail as a drop fails it ({summary([r])}): "
                        "the censor isn't what stopped it, or nothing did")
            if not blocked_by(r, flows, late_after_s):
                return f"the rung's log records no drop on the blocked control's flow {flow(r)}"
        return None
    if label == POSITIVE and success_rate(runs, k, mtu) < 1:
        return f"the allowed control failed on this path ({summary(runs) or 'no runs'})"
    return None


def summary(runs: List[dict]) -> str:
    return "; ".join(
        f"{r.get('stage')}{'' if r.get('byte_exact') else ' (not byte-exact)'}"
        f"{', ' + r['error'] if r.get('error') else ''}, {r.get('wire_bytes', 0)} wire bytes"
        for r in runs
    )


def judge(rung: Rung, candidate: dict, verdicts: List[middlebox.Verdict], k: int, mtu: int,
          uses: List[str], late_after_s: float) -> dict:
    """The candidate's result on a rung with valid controls: its success
    rate, whether it passed (at least half its runs, §19.9), and labels
    for the verdicts a measurement doesn't back:
    - assumed: a run's flow got a pass the rung's script marks assumed;
    - approximation: gfw-2025 blocked a run of a candidate using a §4.8
      strategy CensorLab's parser sees through and the GFW doesn't."""
    runs = candidate["runs"]
    rate = success_rate(runs, k, mtu)
    flows = by_flow(verdicts)
    out = {"success_rate": rate, "passed": rate >= 0.5, "runs": summary(runs) or "no runs"}
    big = [r.get("max_datagram", 0) for r in runs if oversized(r, mtu)]
    if big:
        out["oversized"] = f"a datagram of {max(big)} bytes exceeds the {mtu}-byte path MTU"
    assumed = sorted({v.reason for r in runs for v in flows.get(flow(r), [])
                      if v.kind == middlebox.PASS and v.basis == middlebox.ASSUMED})
    if assumed:
        out["assumed"] = "unmeasured verdicts, assumed to pass: " + "; ".join(assumed)
    # The harness can't see which of a spec's operations fired on a flow
    # (glamour's client keeps no per-operation record), so this rests on
    # the vocabulary the spec uses, and says so.
    used = [f"{u} ({APPROXIMATED[u]})" for u in sorted(set(uses)) if u in APPROXIMATED]
    if rung.name == "gfw-2025" and used and any(blocked_by(r, flows, late_after_s) for r in runs):
        out["approximation"] = (
            "the spec uses " + ", ".join(used) + ": CensorLab's parser sees through these and the GFW "
            "doesn't (§4.8), so this block may be stricter than the GFW's verdict, not a measured one. "
            "Whether the operation fired on the blocked flow isn't recorded")
    return out


def highest_passed(results: Dict[str, dict]) -> int:
    """The ladder feature: the highest position among the rungs passed,
    whether or not those below were, or 0 for none; opengfw has none."""
    return max((RUNGS[n].position for n, r in results.items() if r.get("passed") and RUNGS[n].position), default=0)
