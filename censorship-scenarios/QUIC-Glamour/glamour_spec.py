"""Candidate specs for the QUIC-Glamour scenario: their file format, the
base check, `glamour check --json` results, the result cache and the score
(glamour DESIGN.md §19.2–19.4).

A candidate is a glamour spec in JSON, pretty-printed one element per line,
with its `rules` (and any `defs`) between OpenEvolve's EVOLVE-BLOCK marker
lines. JSON has no comments, so the markers are stripped before parsing.
"""

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import quote

MARKER_START = "# EVOLVE-BLOCK-START"
MARKER_END = "# EVOLVE-BLOCK-END"

# Sections a candidate may change. Everything else is the scenario's base.
# The name is a label (the content hash ignores it), and defs expand into
# rules at compile time.
EVOLVED = ("rules", "defs")
IGNORED = ("name",)


class CandidateError(Exception):
    """The candidate isn't a spec this scenario can compile."""


def strip_markers(text: str) -> str:
    """Drops the EVOLVE-BLOCK marker lines, and only them."""
    lines = text.split("\n")
    return "\n".join(l for l in lines if l.strip() not in (MARKER_START, MARKER_END))


def _no_duplicates(pairs):
    o = {}
    for k, v in pairs:
        if k in o:
            raise CandidateError(f"the key {k!r} appears twice in one object; glamour would reject it")
        o[k] = v
    return o


def load_candidate(text: str) -> dict:
    """Parses a candidate file into a spec object. A key repeated within an
    object is an error, not the last value wins: the evaluator compiles the
    candidate's own bytes, and must judge the spec those bytes are."""
    try:
        spec = json.loads(strip_markers(text), object_pairs_hook=_no_duplicates)
    except json.JSONDecodeError as e:
        raise CandidateError(f"not JSON once the marker lines are dropped: {e}") from e
    if not isinstance(spec, dict):
        raise CandidateError("the spec must be a JSON object")
    return spec


def outside(spec: dict) -> dict:
    return {k: v for k, v in spec.items() if k not in EVOLVED + IGNORED}


def check_base(spec: dict, base: dict) -> Optional[str]:
    """Returns why the candidate's sections outside rules differ from the
    scenario's base, or None when they match."""
    got, want = outside(spec), outside(base)
    if got == want:
        return None
    diffs = []
    for k in sorted(set(got) | set(want)):
        if k not in got:
            diffs.append(f"{k} was removed")
        elif k not in want:
            diffs.append(f"{k} was added")
        elif got[k] != want[k]:
            diffs.append(f"{k} was changed")
    return (
        "only rules and defs may change; the scenario's base fixes the rest: "
        + ", ".join(diffs)
        + f". The base is {json.dumps(want, sort_keys=True)}"
    )


def _compact(v) -> str:
    return json.dumps(v, separators=(", ", ": "))


def _rules_lines(rules: list, indent: str) -> List[str]:
    if not rules:
        return [f'{indent}"rules": []']
    out = [f'{indent}"rules": [']
    for i, r in enumerate(rules):
        out.append(f"{indent}  {{")
        keys = [k for k in r if k != "do"]
        for k in keys:
            out.append(f'{indent}    "{k}": {_compact(r[k])},')
        steps = r.get("do", [])
        if steps:
            out.append(f'{indent}    "do": [')
            for j, s in enumerate(steps):
                out.append(f"{indent}      {_compact(s)}" + ("," if j < len(steps) - 1 else ""))
            out.append(f"{indent}    ]")
        else:
            out.append(f'{indent}    "do": []')
        out.append(f"{indent}  }}" + ("," if i < len(rules) - 1 else ""))
    out.append(f"{indent}]")
    return out


def format_candidate(base: dict, rules: list, defs: Optional[dict] = None, name: Optional[str] = None) -> str:
    """Writes a candidate: the base's sections, then defs and rules between
    the markers, each rule's trigger and each step on a line of its own."""
    head = {}
    if name is not None:
        head["name"] = name
    head.update((k, v) for k, v in base.items() if k not in EVOLVED + IGNORED)
    if "shaping" in head:
        head = {"shaping": head.pop("shaping"), **head}
    lines = ["{"]
    for k, v in head.items():
        body = json.dumps(v, indent=2).replace("\n", "\n  ")
        lines.append(f'  "{k}": {body},')
    lines.append(MARKER_START)
    if defs:
        body = json.dumps(defs, indent=2).replace("\n", "\n  ")
        lines.append(f'  "defs": {body},')
    lines.extend(_rules_lines(rules, "  "))
    lines.append(MARKER_END)
    lines.append("}")
    return "\n".join(lines) + "\n"


@dataclass
class CompileResult:
    """One spec's object from `glamour check --json`."""

    ok: bool
    error: str = ""
    cls: str = ""
    outer: str = ""
    max_overhead: int = 0
    level: int = 0
    uses: List[str] = field(default_factory=list)
    hash: str = ""
    content_hash: str = ""
    notes: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def parse_check(stdout: str, returncode: int, stderr: str = "") -> CompileResult:
    """Reads `glamour check --json` output for a single spec."""
    lines = [l for l in stdout.splitlines() if l.strip()]
    if len(lines) != 1:
        detail = stderr.strip() or stdout.strip() or f"exit status {returncode}"
        return CompileResult(ok=False, error=f"glamour check printed no result: {detail}")
    try:
        o = json.loads(lines[0])
    except json.JSONDecodeError as e:
        return CompileResult(ok=False, error=f"glamour check printed {lines[0]!r}: {e}")
    r = CompileResult(
        ok=bool(o.get("ok")) and returncode == 0,
        error=o.get("error", ""),
        cls=o.get("class", ""),
        outer=o.get("outer", ""),
        max_overhead=int(o.get("max_overhead", 0)),
        level=int(o.get("level", 0)),
        uses=list(o.get("uses") or []),
        hash=o.get("hash", ""),
        content_hash=o.get("content_hash", ""),
        notes=list(o.get("notes") or []),
        warnings=list(o.get("warnings") or []),
    )
    if not r.ok and not r.error:
        r.error = f"glamour check exited {returncode}"
    return r


def parse_runs(stdout: str) -> List[dict]:
    """glamour-loop's result lines, one per run; other lines are ignored."""
    runs = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(o, dict) and "stage" in o:
            runs.append(o)
    return runs


def _safe(part: str) -> str:
    """An injective file-name encoding, even on a case-insensitive
    filesystem: percent-encoding, which encodes "/" and "%", with uppercase
    letters encoded too, so the only letters left are lowercase ones and
    the escapes' uppercase hex; behind a prefix, so no name is empty, "."
    or ".."."""
    return "=" + "".join(f"%{ord(c):02X}" if "A" <= c <= "Z" else quote(c, safe="") for c in str(part))


class ResultCache:
    """Evaluation results by content hash, scoped to the run, the vantage
    point and the UTC day (§19.3): censorship changes by the hour, so an
    older result says little. One file per result, written atomically, so
    parallel evaluators share it."""

    def __init__(self, root: str, run_id: str, vantage: str, day: str):
        self.dir = os.path.join(root, _safe(run_id), _safe(vantage), _safe(day))

    def path(self, key: str) -> str:
        return os.path.join(self.dir, _safe(key) + ".json")

    def get(self, key: str) -> Optional[dict]:
        try:
            with open(self.path(key), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return None

    def put(self, key: str, value: dict) -> None:
        os.makedirs(self.dir, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f)
        os.replace(tmp, self.path(key))


def cache_key(content_hash: str, scoring: dict) -> str:
    """A result's key within a run, vantage point and day: the spec's
    content hash and every setting that changes what its score means (the
    scenario, level, fitness mode, transfer, run counts and weights), so a
    loopback-only result never stands in for an OpenGFW one."""
    canon = json.dumps({"content": content_hash, "scoring": scoring}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


@dataclass
class Weights:
    """How notes and overhead count against a candidate (§17.7, §19.4)."""

    note_penalty: float = 0.1  # each compile note or warning keeps (1 - this) of the score
    overhead_weight: float = 0.05  # the most the overhead penalty takes
    overhead_free: float = 0.01  # wire overhead below this fraction is noise, and free


def overhead_ratio(wire_bytes: float, baseline_bytes: float) -> float:
    """The spec's wire bytes for the fixed transfer over the unshaped
    baseline's, minus one: 0.1 is 10% more on the wire."""
    if baseline_bytes <= 0:
        return 0.0
    return wire_bytes / baseline_bytes - 1.0


def score(success_rate: float, notes: int, overhead: float, w: Weights = Weights()) -> float:
    """The candidate's fitness: its success rate, cut by its compile notes,
    less a small penalty for wire overhead that breaks ties toward cheaper
    specs. Zero when nothing succeeded."""
    s = success_rate * (1.0 - w.note_penalty) ** notes
    excess = min(1.0, max(0.0, overhead - w.overhead_free))
    return max(0.0, s - w.overhead_weight * excess)
