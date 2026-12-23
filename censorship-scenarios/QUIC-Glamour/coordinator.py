"""The coordinator: the in-country stage of a live search (glamour
DESIGN.md §19.3 stage 4, §19.4, §19.10).

It runs beside CircumVolve as one process per run (`coordinator.py serve`),
since OpenEvolve's evaluations run in a process pool and in-country work
must outlive any one of them: an instance is kept between batches, and
released on the coordinator's own clock. Evaluations reach it over a Unix
socket (Client). It owns:

- **Ports** (PortTable): a cooldown table per vantage point, server address
  and port, shared by every live run, so no run gets a port another run
  touched within the country's residual block (180 s in China, 420 s in
  Russia, plus a margin). The pool lies below the client's source ports.
  Russia's block is per 4-tuple, so a fresh source port would do there; the
  table rests the server port anyway, which costs throughput, not
  correctness.
- **Controls**: every batch runs the empty spec, which must fail as a drop
  fails a run, and a framing builtin, which must pass every run, before the
  candidate, all with the blocked SNI. Either going the wrong way voids the
  batch, which runs again after void_wait_s, a bounded number of times. So
  does a server, a control's or the candidate's, that isn't still running
  when its runs end: they would time out as a censor's block does.
- **Onset**: the failing control's runs trace every datagram and send
  probes, and the test server logs every arrival (harness/main.go). A
  run's onset is when the first datagram from which none of the rest
  arrived was sent, counted from its first datagram; none when its last
  datagram arrived. The late exchange waits the largest onset among the
  vantage point's controls of the last onset_window_s, plus a margin.
  The harness counts that wait from the end of the transfer, which is
  after the Initial, so the exchange is never before the onset.
- **The hosts' files**: under ~/.quic-glamour on each host, in the SSH
  user's own home, 0700 and checked before anything is written or run
  there (_dirs), since /tmp is anyone's on a standing machine.
- **The harness** (harnesses.py): the run's frozen one, deployed under its
  hash, so a host that has it isn't sent it again. Each server process has
  a directory of its own, removed after its runs. A glamour-eval server
  writes its certificate there, and the coordinator copies it, never the
  key, to the vantage point for the client to pin.
- **Confirmation**: a spec at a success rate of at least one half runs k
  more times at the second vantage point, with its own controls; its
  success rate is the lower of the two, so it counts as an elite only if
  both pass it. A run with one vantage point (Russia, until G4c adds a
  second ISP) scores such a spec on that one, marks it unconfirmed, and
  never calls it an elite.
- **The budget** (Budget): an approved limit in in-country runs and
  VPS-hours, both charged up front. Before an evaluation dispatches
  anything, it reserves its worst case in runs: each vantage point's
  batches with every retry, controls included; a spec whose reservation
  doesn't fit isn't dispatched and is void. VPS-hours are charged per
  instance before it exists: Alibaba Cloud releases an instance at its
  AutoReleaseTime, so before RunInstances the instance's whole window,
  now to that time, is charged against the approval, keyed by the call's
  ClientToken, and no instance is created whose window doesn't fit, or
  would be under Alibaba's 31 minutes. A charge is refunded down to the
  instance's lifetime only once its deletion is confirmed by ID; an entry
  that can't be resolved (no ID, a refused retry, a lagging lookup) keeps
  its full window, which bounds it. However state is lost, a run spends
  at most the sum of its windows. tick() releases an instance idle for idle_release_s (on the
  monotonic clock) or near its auto-release, releases everything at the
  limit or the teardown deadline, and provisions nothing after. On start,
  a sweep by tag adopts what a crashed coordinator of the run left.
  SIGTERM and SIGHUP stop the coordinator as a shutdown request does: it
  waits, bounded, for provisions in flight, releases what it holds, and
  leaves anything still unresolved open in the ledger for the next start. The limit
  comes from the run's approvals file, which only `coordinator.py
  approve` writes: nothing the run does raises it. An approval lowered
  below what is charged stops the run (one lowered while the coordinator
  was down is judged at startup, before any refund), and the stop, saved
  with the lowered baseline, holds across restarts until a new approval.
  A stopped run dispatches nothing, from standing hosts either, and a
  stopped or shutting-down coordinator never resends RunInstances.
- **One per run**: `serve` holds the run's instance lock, and `sweep`
  refuses while it is held. The socket is 0600, in the run's directory or
  a 0700 directory of the user's, and refuses a peer of another UID.
"""

import argparse
import base64
import fcntl
import hashlib
import json
import logging
import math
import os
import posixpath
import random
import re
import shutil
import signal
import socket
import socketserver
import stat
import struct
import sys
import tempfile
import threading
import time
import uuid
import weakref
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import harnesses  # noqa: E402
import ladder  # noqa: E402
import live  # noqa: E402
import vantage as vp  # noqa: E402
from glamour_spec import parse_runs  # noqa: E402
from middlebox import check_cert, go_duration  # noqa: E402

logger = logging.getLogger(__name__)

EMPTY_SPEC = b'{"shaping":1}'
NEGATIVE, POSITIVE, CANDIDATE = ladder.NEGATIVE, ladder.POSITIVE, ladder.CANDIDATE
LABELS = (NEGATIVE, POSITIVE, CANDIDATE)

# How long the probes run after a run's first datagram (harness/main.go).
PROBE_S = 10.0
# How long spawn() may take on the test server (its SSH timeout).
SPAWN_S = vp.SPAWN_S
# How long a stopped test-server harness is polled for before SIGKILL,
# and again after it.
STOP_WAIT_S = 5.0
STOP_POLL_S = 0.5
STOP_CHECK_MIN_S = 2.0
# A test-server harness's lifetime beyond its batch's runs.
SERVER_SLACK_S = 120
# The line a test-server harness prints when its arrival log fails (its
# ArrivalsErrorPrefix).
ARRIVALS_ERROR = "arrivals-error "
# The most a spec's startup may take: its upload, its server's start and
# ready line, and its copy and the certificate's to the vantage point. Small
# files all; a startup that takes longer fails before the client runs.
STARTUP_S = 60.0
# How long a server may take of that to be ready.
READY_S = 15.0
# A client's SSH round trip and start, beyond its runs' own time.
CLIENT_SLACK_S = 10.0
# The most that what a batch's result needs may take after a spec's runs:
# the check that its server is alive, its stop and its logs. Past it the
# batch is void.
FINISH_S = 30.0
# The most stopping a server may take: for each signal, a check, the signal,
# and the wait with its last check. It is always tried, past FINISH_S too.
STOP_S = 2 * (STOP_WAIT_S + vp.KILL_S + STOP_WAIT_S + STOP_CHECK_MIN_S)
# How long removing a server's directory from a host may take. That is tried
# whatever came before, and its failure voids nothing.
CLEANUP_S = 10.0
# The most a spec can take after its runs: FINISH_S used up before the stop,
# then the stop and a directory on each host.
SPEC_OVERHEAD_S = FINISH_S + STOP_S + 2 * CLEANUP_S


def spec_fixed_s() -> float:
    """The longest a spec can take beside its runs, in every estimate of a
    batch."""
    return STARTUP_S + CLIENT_SLACK_S + SPEC_OVERHEAD_S


# How long hashing the harness on a host, and moving it into place, may each
# take.
HASH_S = 60.0
# How long each command preparing a host's directories may take, and how
# many there are.
SETUP_S, SETUP_CALLS = 30.0, 5
# What each entry of the records of what is left on the hosts must hold: for
# a server, what tells its process from another (is_server), whether or not
# the entry is old enough to have no directory.
RECORD_FIELDS = {"servers.json": ("host", "binary", "ports"), "dirs.json": ("host", "dir")}
# How long a shutdown waits for the evaluations it stopped to clean up after
# themselves: past a spawn (SPAWN_S) and stopping its server.
DRAIN_S = 60.0
# The coordinator's directory on a host, in the SSH user's home: bin/ holds
# the harnesses, under their hashes, and runs/<run_id>/ the run's files.
HOST_DIR = ".quic-glamour"
# The SSH user's home, uid and home with every symlink resolved, a line each.
# The paths under it are absolute: every argument is quoted, so ~ wouldn't
# expand.
HOME_CMD = 'printf "%s\\n" "$HOME" && id -u && readlink -f "$HOME"'
# Makes each directory for this user alone, unless it exists, and reports
# what is there, never following a symlink: type, owner and mode.
DIRS_CMD = 'umask 077; for d do mkdir "$d" 2>/dev/null; LC_ALL=C stat -c "%F|%u|%a" "$d" || exit 1; done'
# The same report on the home and the directories above it, through any
# symlink.
HOME_STAT_CMD = 'for d do LC_ALL=C stat -L -c "%F|%u|%a" "$d" || exit 1; done'


@dataclass(frozen=True)
class HostDirs:
    """The coordinator's directories on one host, made and checked."""

    bin: str
    run: str


def above(path: str) -> List[str]:
    """The directories above an absolute path, up to /."""
    out = []
    while posixpath.dirname(path) != path:
        path = posixpath.dirname(path)
        out.append(path)
    return out


def not_private(report: str, *owners: str, home: bool = False, parent: bool = False) -> Optional[str]:
    """Why a directory, as DIRS_CMD reports it, isn't its owners' (uids)
    alone, 0700, or None. The SSH user's home need only be one no other user
    can write to, and so its parents, where a sticky one will do: no other
    user can rename in it what isn't theirs."""
    kind, _, rest = report.partition("|")
    owner, _, mode = rest.partition("|")
    if kind != "directory":
        return f"is a {kind or 'thing that cannot be read'}, not a directory"
    if owner not in owners:
        return f"belongs to uid {owner}, not {owners[0]}"
    bits = int(mode, 8) & 0o777 if re.fullmatch(r"[0-7]+", mode) else 0o777
    if bits & 0o022 and not (parent and int(mode, 8) & 0o1000):
        return f"is writable by its group or others (mode {mode})"
    if bits != 0o700 and not (home or parent):
        return f"isn't private (mode {mode}, not 700)"
    return None


def deploy_s(size: int) -> float:
    """The longest deploying a harness of size bytes to one host may take:
    its directories, the check for it, its upload, the check of the upload
    and the move."""
    return SETUP_CALLS * SETUP_S + vp.put_timeout(size) + 3 * HASH_S


# A server's own directory on the test server, as this run made it: under
# its private directory, or under /tmp by a coordinator from before it.
def own_dir(path: str, run_id: str) -> bool:
    rid = re.escape(run_id)
    return re.fullmatch(rf"(/tmp/qg-{rid}|/(?:[^/]+/)*{re.escape(HOST_DIR)}/runs/{rid})/b-[0-9a-f]+", path) is not None


def is_server(argv: List[str], info: dict, run_id: str) -> bool:
    """Whether a process's arguments are those of the server info records:
    by the directory its spec is in, which no other server ever has. A
    record from before that was kept must be this run's by its spec's
    directory, and name the same binary and ports."""
    if "server" not in argv or "--spec" not in argv[:-1]:
        return False
    d = posixpath.dirname(argv[argv.index("--spec") + 1])
    if info.get("dir"):
        return d == info["dir"]
    return own_dir(d, run_id) and info.get("binary") in argv and info.get("ports") in argv


class LimitReached(Exception):
    """The run's approved live work doesn't cover what a spec needs."""


def resend_used(r: Optional[dict]) -> bool:
    """Whether a token's one resend is used: its entry was sent, or has been
    closed (refunded, or spent). A closed entry is never charged again, so
    resending under it would make an instance nothing covers."""
    return r is not None and (bool(r.get("sent")) or r.get("refunded_s") is not None)


class Abandoned(Exception):
    """The client stopped waiting, or the deadline passed, mid-batch."""


class NoPorts(Exception):
    """No server port cooled down in time."""


@contextmanager
def _flock(path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _read(path: str, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


# The port table's entry while every port rests.
RESTING = "resting"


def _damaged(path: str) -> List[str]:
    """The damaged copies of a record set aside, each still to be looked
    into: what it recorded may be left."""
    d, name = os.path.split(path)
    names = os.listdir(d) if os.path.isdir(d) else []
    return sorted(os.path.join(d, n) for n in names if n.startswith(name + ".damaged-"))


# How often, and how far apart, a file that can't be read is tried.
READ_TRIES, READ_RETRY_S = 3, 0.1


def _contents(path: str) -> bytes:
    """The file's bytes. An error reading it says nothing of what it holds:
    it is tried again, and then raised."""
    for left in reversed(range(READ_TRIES)):
        try:
            with open(path, "rb") as f:
                return f.read()
        except FileNotFoundError:
            raise
        except OSError:
            if not left:
                raise
            time.sleep(READ_RETRY_S)


def _read_or_set_aside(path: str, fields: tuple = (), instead: Optional[dict] = None) -> Dict[str, dict]:
    """A record of what is left on a host, {} only when there is no file.
    One that doesn't parse, or whose entries lack fields, is set aside,
    never overwritten, and reported from then on (_damaged). With instead,
    that takes its place in one step, so there is never a moment without a
    file. One that can't be read raises OSError, and stays as it is. Called
    with path's lock."""
    try:
        got = json.loads(_contents(path))
        if isinstance(got, dict) and all(
                isinstance(e, dict) and all(isinstance(e.get(k), str) and e[k] for k in fields)
                and isinstance(e.get("dir", ""), str) for e in got.values()):
            return got
        why = "not a record"
    except FileNotFoundError:
        return {}
    except ValueError as e:
        why = str(e)
    aside = f"{path}.damaged-{uuid.uuid4().hex[:8]}"
    if instead is None:
        os.rename(path, aside)
    else:
        shutil.copy2(path, aside)
        try:
            live.write_json(path, instead)
        except BaseException:
            os.unlink(aside)  # the damaged one is still in place, for the next try
            raise
    logger.error("%s is damaged (%s): set aside as %s. What it recorded may still be on the hosts", path, why, aside)
    return instead or {}


class PortTable:
    """Server ports per (vantage point, its address, the server's address):
    a port is free when no run touched it within cooldown_s. A lease marks
    its ports as in use until hold_s from now, so a coordinator that dies
    holding them frees them after hold_s plus the cooldown; release() marks
    them used now. Persisted under a file lock, for every run sharing the
    state directory."""

    def __init__(self, path: str, low: int, high: int, cooldown_s: float,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 rng: Optional[random.Random] = None):
        if not 1024 <= low < high <= 32768:
            raise ValueError(f"the port pool [{low}, {high}) must lie below the client's source ports (32768+)")
        self.path, self.low, self.high, self.cooldown_s = path, low, high, cooldown_s
        self.clock, self.sleep, self.rng = clock, sleep, rng or random.SystemRandom()

    def _free(self, used: Dict[str, float], now: float) -> List[int]:
        return [p for p in range(self.low, self.high) if now - used.get(str(p), -1e18) >= self.cooldown_s]

    def _table(self) -> dict:
        """The table, called with its lock. A damaged one is set aside, and
        every port then rests a full cooldown: which of them a censor still
        blocks isn't known any more."""
        return _read_or_set_aside(self.path, instead={RESTING: {"until": self.clock() + self.cooldown_s}})

    @staticmethod
    def _held_until(entry) -> float:
        # An active entry: {"until", "owner"}, or a bare time from older code.
        return entry.get("until", -1e18) if isinstance(entry, dict) else float(entry)

    def try_lease(self, key: str, n: int, hold_s: float, server: str = "", owner: str = "") -> Optional[List[int]]:
        """Besides each key's cooldowns, a port in use on a server is taken
        for every key, vantage point and run sharing the table: all of a
        server's harnesses bind 0.0.0.0. Each such hold carries its
        lease's owner token, so only that lease's release clears it."""
        with _flock(self.path):
            table = self._table()
            used = table.setdefault(key, {})
            active = table.setdefault(f"active|{server}", {}) if server else {}
            now = self.clock()
            if table.get(RESTING, {}).get("until", 0.0) > now:
                return None
            free = [p for p in self._free(used, now) if self._held_until(active.get(str(p), -1e18)) <= now]
            if len(free) < n:
                return None
            start = self.rng.randrange(len(free))
            got = [free[(start + i) % len(free)] for i in range(n)]
            for p in got:
                used[str(p)] = now + hold_s
                if server:
                    active[str(p)] = {"until": now + hold_s, "owner": owner}
            live.write_json(self.path, table)
            return got

    def lease(self, key: str, n: int, hold_s: float, until: float, server: str = "", owner: str = "") -> List[int]:
        """n ports free under key, waiting for them to cool down until the
        clock reaches until."""
        while True:
            got = self.try_lease(key, n, hold_s, server, owner)
            if got is not None:
                return got
            if self.clock() >= until:
                raise NoPorts(f"fewer than {n} server ports cooled down for {key} in time")
            self.sleep(min(5.0, max(0.1, until - self.clock())))

    def hold(self, ports: List[int], server: str, owner: str, until: float) -> bool:
        """Extends this lease's holds on the server to until (timeout's
        lifetime counts from the spawn, not the lease). Whether every port
        is still this lease's: False when a hold expired and another lease
        took one."""
        with _flock(self.path):
            table = self._table()
            active = table.setdefault(f"active|{server}", {})
            now, ours = self.clock(), True
            for p in ports:
                entry = active.get(str(p))
                if isinstance(entry, dict) and entry.get("owner") == owner:
                    entry["until"] = max(entry["until"], until)
                elif isinstance(entry, dict) and self._held_until(entry) > now:
                    ours = False
                else:
                    active[str(p)] = {"until": until, "owner": owner}  # lapsed, and nobody's: ours again
            live.write_json(self.path, table)
            return ours

    def release(self, key: str, ports: List[int], server: str = "", owner: str = "",
                keep_active: bool = False) -> None:
        """Starts the ports' cooldowns under key, and frees their holds on
        the server: only holds this lease (owner) made, and none when
        keep_active, as for a server not confirmed stopped, whose hold then
        lasts its full lifetime."""
        with _flock(self.path):
            table = self._table()
            used = table.setdefault(key, {})
            active = table.setdefault(f"active|{server}", {}) if server else {}
            now = self.clock()
            for p in ports:
                used[str(p)] = now
                entry = active.get(str(p))
                if not keep_active and isinstance(entry, dict) and entry.get("owner") == owner:
                    active.pop(str(p))
            live.write_json(self.path, table)


# Approvals: the only source of the run's limit.

def approvals_path(run_dir: str) -> str:
    return os.path.join(run_dir, "live", "approvals.jsonl")


# The most one approval may grant: a sanity bound, not a budget.
MAX_APPROVED_RUNS = 1_000_000
MAX_APPROVED_VPS_HOURS = 1000.0


def _number(v) -> bool:
    """A finite int or float, and not a bool."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def check_approval(runs, vps_hours, approver) -> None:
    """ValueError unless an approval's limits and approver are valid."""
    if not isinstance(runs, int) or isinstance(runs, bool) or not 1 <= runs <= MAX_APPROVED_RUNS:
        raise ValueError(f"an approval's runs must be a whole number from 1 to {MAX_APPROVED_RUNS}")
    if not (_number(vps_hours) and 0 <= vps_hours <= MAX_APPROVED_VPS_HOURS):
        raise ValueError(f"an approval's VPS-hours must be finite, from 0 (a standing-host run) to "
                         f"{MAX_APPROVED_VPS_HOURS}")
    if not str(approver or "").strip():
        raise ValueError("an approval names its approver")


def approve(run_dir: str, runs: int, vps_hours: float, approver: str, note: str = "") -> dict:
    """Records a new approval of the run's live work: the limit from then
    on. Only an operator calls this (make_config.py when the run is
    created, `coordinator.py approve` later); the coordinator and the
    evaluator never do."""
    check_approval(runs, vps_hours, approver)
    rec = {"at": live.now_iso(), "approver": approver.strip(), "runs": int(runs), "vps_hours": float(vps_hours),
           "note": note}
    path = approvals_path(run_dir)
    with _flock(path):
        current_approval(run_dir)  # refuses to extend a file that doesn't parse
        try:
            with open(path, encoding="utf-8") as f:
                old = f.read()
        except FileNotFoundError:
            old = ""
        if old and not old.endswith("\n"):
            old += "\n"
        # The whole file, published at once: a reader without the lock, or
        # a crash mid-write, sees the old file or the new one.
        _write_atomic(path, old + json.dumps(rec, sort_keys=True) + "\n")
    return rec


def _write_atomic(path: str, text: str) -> None:
    """text to path as live.write_json writes JSON: a temporary file,
    fsynced, renamed over path, and the directory fsynced."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    live.fsync_dir(d)


class StateCorrupt(Exception):
    """A state file the budget depends on exists and doesn't parse: the
    coordinator refuses to start rather than reset the budget."""


def current_approval(run_dir: str) -> Optional[dict]:
    path = approvals_path(run_dir)
    try:
        with open(path, encoding="utf-8") as f:
            lines = [l for l in f if l.strip()]
    except FileNotFoundError:
        return None
    try:
        recs = [json.loads(l) for l in lines]
        for r in recs:
            if not isinstance(r, dict):
                raise ValueError(f"not an approval: {r!r}")
            # The bounds approve() writes with: a record outside them was
            # never approved through it.
            check_approval(r.get("runs"), r.get("vps_hours"), r.get("approver"))
    except ValueError as e:
        raise StateCorrupt(f"{path} doesn't parse ({e}); fix or restore it: the run's limit comes from it") from e
    return recs[-1] if recs else None


def negative_charges(state: dict) -> List[str]:
    """Entries whose window or refund is negative or not a number: a
    negative charge would grow the approval."""
    bad = []
    for k, e in state.get("instances", {}).items():
        for f in ("window_s", "refunded_s"):
            v = e.get(f)
            if f == "refunded_s" and v is None:
                continue
            if not _number(v) or v < 0:
                bad.append(f"{k}.{f}={v!r}")
    return bad


# An entry's times: start always, the others when set.
ENTRY_TIMES = ("start", "window_start", "requested_auto", "auto_release", "provider_created", "local_expiry",
               "clock_offset")


def ledger_problems(state: dict) -> List[str]:
    """Every numeric field a loaded ledger's limits and charges rest on
    that isn't a finite number (NaN, an infinity and a bool included):
    each would turn the budget's comparisons. Negative charges too."""
    bad = negative_charges(state)
    r = state.get("runs_used")
    if not isinstance(r, int) or isinstance(r, bool) or r < 0:
        bad.append(f"runs_used={r!r}")
    for f in ("teardown_at", "approval_seen"):
        v = state.get(f)
        if v is not None and (not _number(v) or (f == "approval_seen" and v < 0)):
            bad.append(f"{f}={v!r}")
    cut = state.get("cut")
    if cut:
        a = cut.get("approval") if isinstance(cut, dict) else None
        try:
            check_approval(a.get("runs"), a.get("vps_hours"), a.get("approver"))
        except (AttributeError, ValueError) as e:
            bad.append(f"cut.approval: {e}")
    for k, e in state["instances"].items():
        if not isinstance(e, dict):
            bad.append(f"{k}={e!r}")
            continue
        for f in ENTRY_TIMES:
            v = e.get(f)
            if (v is not None or f == "start") and not _number(v):
                bad.append(f"{k}.{f}={v!r}")
    return bad


def _read_state(path: str) -> Optional[dict]:
    """A state file's JSON, None when it doesn't exist; StateCorrupt when
    it exists and doesn't parse."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        return None
    try:
        got = json.loads(text)
        if not isinstance(got, dict) or not isinstance(got.get("instances"), dict):
            raise ValueError("not a ledger")
        bad = ledger_problems(got)
        if bad:
            raise ValueError(f"negative or invalid numbers: {', '.join(bad)}")
        return got
    except ValueError as e:
        raise StateCorrupt(f"{path} doesn't parse ({e}); fix or restore it rather than reset the run's charges") from e


# How long before a resend the end of an instance's CreationTime interval
# must be to count as the first call's.
CREATED_BEFORE_S = 1.0
# Charged beyond each instance's auto-release: Alibaba may round the time
# or release a little late.
CHARGE_MARGIN_S = 120.0
# How far the provider's clock may be from ours, read a moment apart and to
# the second, for an approval that covers just what a run needs.
CLOCK_SKEW_S = 10.0


class Budget:
    """The run's live work against its approved limit, in in-country runs
    and VPS-hours, persisted in <run_dir>/live/ledger.json.

    VPS-hours are charged up front. Alibaba Cloud releases every instance
    at its AutoReleaseTime, so an instance's most cost is known before it
    exists: before RunInstances, charge() records the full window from now
    to that auto-release, keyed by the call's ClientToken, and refuses
    unless it fits within what the approval leaves. A charge never shrinks
    except by refund(), which lowers it to the instance's actual lifetime
    once its deletion is confirmed by ID; an entry that can't be resolved
    keeps its full window, which bounds it. However state is lost or
    stuck, a run spends at most the sum of its windows, each checked
    against the approval before its instance was created. Only the
    coordinator holding the run's instance lock writes the ledger
    (instance_lock)."""

    def __init__(self, run_dir: str, clock: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic):
        self.run_dir, self.clock, self.mono = run_dir, clock, mono
        self.path = os.path.join(run_dir, "live", "ledger.json")
        self._lock = threading.RLock()
        self.state = _read_state(self.path) or {
            "runs_used": 0, "instances": {}, "limit_reached": [], "teardown_at": None, "stops": []}
        self.limit()  # refuses an approvals file that doesn't parse
        self.reserved = 0  # never persisted: a restart holds no reservation
        # Monotonic time each entry this process charged was opened at, for
        # a refund that a wall-clock step can't shrink.
        self._mono: Dict[str, float] = {}

    def _save(self) -> None:
        bad = negative_charges(self.state)
        if bad:
            raise AssertionError(f"refusing to persist negative charges: {bad}")
        with _flock(self.path):
            live.write_json(self.path, self.state)

    def spent(self, key: str) -> None:
        """Closes an entry at its whole window: past its auto-release, with
        nothing to confirm, it may have cost all of it."""
        self.set(key, refunded_s=self.state["instances"][key]["window_s"])

    def refund_none(self, key: str) -> None:
        """Closes a resend entry no instance appeared under: nothing to pay."""
        self.set(key, refunded_s=0.0)

    def extend(self, key: str, window_end: float) -> None:
        """Raises an entry's charge to window_end, and flags it unbounded:
        its instance doesn't report the auto-release it asked for."""
        with self._lock:
            e = self.state["instances"][key]
            # From where its window was charged: the provider's clock may be
            # behind ours, and start is ours.
            base = e.get("window_start", e["start"])
            e["window_s"] = max(e["window_s"], max(0.0, window_end - base) + CHARGE_MARGIN_S)
            e["unbounded"], e["refunded_s"] = True, None
            self._save()

    def limit(self) -> dict:
        a = current_approval(self.run_dir)
        return {"runs": 0, "vps_hours": 0.0} if a is None else a

    def charge_s(self, key: str) -> float:
        e = self.state["instances"][key]
        return e["window_s"] if e.get("refunded_s") is None else e["refunded_s"]

    def vps_hours(self, now: Optional[float] = None) -> float:
        """The VPS-hours charged: every window, refunds applied."""
        return sum(self.charge_s(k) for k in self.state["instances"]) / 3600

    def left_s(self) -> float:
        return self.limit()["vps_hours"] * 3600 - self.vps_hours() * 3600

    def open_keys(self) -> List[str]:
        """Entries not refunded: their instance's deletion isn't confirmed."""
        return [k for k, e in self.state["instances"].items() if e.get("refunded_s") is None]

    open_instances = open_keys

    def reserve(self, runs: int) -> "Reservation":
        """Reserves runs for a spec's worst case; LimitReached when they
        don't fit beside the other reservations."""
        with self._lock:
            lim = self.limit()
            left = lim["runs"] - self.state["runs_used"] - self.reserved
            if runs > left:
                raise LimitReached(f"a spec needs up to {runs} in-country runs, controls, retries and confirmation "
                                   f"included, and {max(left, 0)} of the {lim['runs']} approved are left")
            self.reserved += runs
            return Reservation(runs)

    def spend(self, r: "Reservation", runs: int) -> None:
        with self._lock:
            if runs > r.runs:
                raise LimitReached(f"{runs} runs dispatched past the {r.runs} reserved")
            lim = self.limit()["runs"]
            if self.state["runs_used"] + runs > lim:
                # A reservation made before an approval was cut doesn't
                # outlive the cut.
                raise LimitReached(f"{runs} more runs would cross the run's current limit of {lim} "
                                   f"({self.state['runs_used']} used)")
            r.runs -= runs
            self.reserved -= runs
            self.state["runs_used"] += runs
            self._save()

    def free(self, r: "Reservation") -> None:
        with self._lock:
            self.reserved -= r.runs
            r.runs = 0

    def charge(self, key: str, vantage: str, region: str, auto_release: float, tags: Dict[str, str],
               provider_now: Optional[float] = None, account: Optional[str] = None,
               resend_of: Optional[str] = None, since: Optional[float] = None) -> None:
        """Charges an instance's full window before its RunInstances call:
        from now to auto_release, plus CHARGE_MARGIN_S for a provider that
        rounds or releases late, with now the earlier of the local clock
        and the provider's (provider_now), since AutoReleaseTime is
        absolute. Persisted with what it takes to ask the same call again
        under its token, and the account it is charged under.
        LimitReached when it doesn't fit, ValueError for a window that has
        already ended or a charge without an account."""
        with self._lock:
            now = self.clock()
            start = min(now, provider_now) if provider_now is not None else now
            if since is not None:
                # Charged from an earlier time: a resend's instance may be the
                # original call's, created back then.
                start = min(start, since)
            if not account:
                raise ValueError(f"charging {key}: no account to charge it under")
            if auto_release - start <= 0:
                raise ValueError(f"charging {key}: its window ended {start - auto_release:.0f}s ago")
            window = max(0.0, auto_release - start) + CHARGE_MARGIN_S
            if window > self.left_s():
                raise LimitReached(f"an instance's {window / 3600:.2f} VPS-hours to its auto-release don't fit in the "
                                   f"{max(self.left_s(), 0) / 3600:.2f} the approval leaves")
            self.state["instances"][key] = {
                "vantage": vantage, "region": region, "instance_id": None,
                "start": now if since is None else min(now, since), "window_s": window,
                # Where the window starts: the earliest of our clock, the
                # provider's and since. A resend's window starts here too.
                "window_start": start,
                # What RunInstances asks for, which a resend must repeat;
                # auto_release may be raised later (adopt, extend).
                "requested_auto": auto_release,
                "refunded_s": None, "auto_release": auto_release, "tags": dict(tags), "delete_accepted": False,
                "not_found": False, "seen": False, "account": account, "resend_of": resend_of,
                # Set just before RunInstances goes out (Coordinator._acquire):
                # until then nothing can exist under the token.
                "sent": False}
            if since is None:
                self._mono[key] = self.mono()
            self._save()

    def adopt(self, key: str, vantage: str, region: str, instance_id: str, created: float, window_end: float,
              unbounded: bool = False, account: Optional[str] = None) -> None:
        """An instance a sweep found: charged its own full window, from its
        creation to its auto-release (window_end), plus the margin. An
        existing entry's charge becomes the larger of the two, so an
        adoption never lowers one; a refunded entry the provider still
        lists is open again. unbounded marks one whose reported
        auto-release is missing or later than its window_end."""
        with self._lock:
            e = self.state["instances"].get(key)
            if e is None:
                self.state["instances"][key] = {
                    "vantage": vantage, "region": region, "instance_id": instance_id, "start": created,
                    "window_s": max(0.0, window_end - created) + CHARGE_MARGIN_S, "refunded_s": None,
                    "auto_release": window_end, "tags": {}, "delete_accepted": False, "not_found": False,
                    "seen": True, "unbounded": unbounded, "verified": not unbounded, "account": account}
            else:
                e["unbounded"] = e.get("unbounded", False) or unbounded
                # A reported release time no later than its window_end, now
                # charged through: verified.
                e["verified"] = e.get("verified", False) or not unbounded
                # From the earlier of where its window was charged and the
                # creation the provider reports.
                base = min(e.get("window_start", e["start"]), created)
                e["window_start"] = base
                e["window_s"] = max(self.charge_s(key), max(0.0, window_end - base) + CHARGE_MARGIN_S)
                e["account"] = e.get("account") or account
                e["refunded_s"] = None
                e["auto_release"] = max(e.get("auto_release") or 0.0, window_end)
                e["instance_id"] = e.get("instance_id") or instance_id
                e["delete_accepted"], e["not_found"], e["seen"] = False, False, True
            self._save()

    def created(self, key: str, instance_id: str) -> None:
        self.set(key, instance_id=instance_id)

    def set(self, key: str, **fields) -> None:
        with self._lock:
            self.state["instances"][key].update(fields)
            self._save()

    def refund(self, key: str, provider_elapsed: Optional[float] = None) -> None:
        """Lowers a charge to the instance's lifetime: only once its
        deletion is confirmed by ID (Coordinator._resolve), and never more
        than the window. The lifetime needs a baseline a wall-clock step
        can't shrink: the monotonic clock, for an entry this process
        opened, or else the provider's own clock (provider_elapsed: its
        time at the confirmation less the instance's creation time). With
        neither, as for an entry restored after a restart with no provider
        times, the whole window stays charged."""
        with self._lock:
            e = self.state["instances"][key]
            if e.get("refunded_s") is not None:
                return
            wall = self.clock() - e["start"]
            if key in self._mono:
                lived = max(wall, self.mono() - self._mono.pop(key))
            elif provider_elapsed is not None:
                lived = max(wall, provider_elapsed)
            else:
                lived = e["window_s"]
            e["refunded_s"] = min(e["window_s"], max(0.0, lived))
            self._save()

    def key_for(self, instance_id: str) -> Optional[str]:
        return next((k for k, e in self.state["instances"].items() if e.get("instance_id") == instance_id), None)

    def note_limit(self, why: str) -> None:
        with self._lock:
            self.state["limit_reached"].append({"at": live.now_iso(), "why": why})
            self._save()

    def note_stop(self, why: str, **fields) -> None:
        """Records a stop, and any other state fields, in one save."""
        with self._lock:
            self.state["stops"].append({"at": live.now_iso(), "why": why})
            self.state.update(fields)
            self._save()

    def put(self, **fields) -> None:
        with self._lock:
            self.state.update(fields)
            self._save()


@dataclass
class Reservation:
    runs: int


# Onset.

def arrived_by_port(log: str) -> Dict[int, set]:
    out: Dict[int, set] = {}
    for line in log.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if "arrival" in a:
            out.setdefault(int(a.get("port", 0)), set()).add(a["arrival"])
    return out


def _port(run: dict) -> int:
    try:
        return int(run.get("server_addr", "").rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return 0


def run_onset(run: dict, arrived: set) -> Optional[float]:
    """When sustained loss began in a traced run, in seconds from its first
    datagram: the send time of the first datagram from which none of the
    rest arrived, not the first one lost. None when its last datagram
    arrived, or it sent nothing. Writes the socket refused never left, and
    are left out."""
    sent = [s for s in run.get("trace") or [] if s.get("ok")]
    if not sent or sent[-1]["id"] in arrived:
        return None
    i = len(sent) - 1
    while i > 0 and sent[i - 1]["id"] not in arrived:
        i -= 1
    return float(sent[i]["t_ms"]) / 1000


def batch_onset(runs: List[dict], log: str) -> Optional[float]:
    """The largest onset among a control's runs, or None when none set
    one."""
    by_port = arrived_by_port(log)
    got = [o for o in (run_onset(r, by_port.get(_port(r), set())) for r in runs) if o is not None]
    return max(got) if got else None


class Onsets:
    """The onsets measured at each vantage point, in <run_dir>/live/."""

    def __init__(self, run_dir: str, window_s: float, prior: float, clock: Callable[[], float] = time.time):
        self.path = os.path.join(run_dir, "live", "onsets.json")
        self.window_s, self.prior, self.clock = window_s, prior, clock
        self._lock = threading.Lock()

    def add(self, vantage: str, onset: float) -> None:
        with self._lock:
            got = _read(self.path, [])
            got.append({"vantage": vantage, "at": self.clock(), "onset_s": onset})
            live.write_json(self.path, got)

    def largest(self, vantage: str) -> float:
        """The largest onset among the vantage point's recent controls, or,
        before any, the country's rung's modelled onset."""
        now = self.clock()
        recent = [o["onset_s"] for o in _read(self.path, [])
                  if o["vantage"] == vantage and now - o["at"] <= self.window_s]
        return max(recent) if recent else self.prior


# Judging a batch.

def control_void(label: str, runs: List[dict], k: int, mtu: int, late_after_s: float) -> Optional[str]:
    """Why a control voids its batch, or None. A real censor keeps no log we
    can read, so the blocked control must only fail as a drop fails a run;
    the framing builtin must pass every run (§19.4)."""
    if label == NEGATIVE:
        if len(runs) != k:
            return f"the empty spec made {len(runs)} of {k} runs"
        for r in runs:
            if ladder.succeeded(r, mtu):
                return "the empty spec passed: the censor isn't blocking this path now"
            if not ladder.drop_failure(r, late_after_s):
                return (f"the empty spec didn't fail as a drop fails it ({ladder.summary([r])}): something "
                        "other than the censor stopped it")
        return None
    if label == POSITIVE and ladder.success_rate(runs, k, mtu) < 1:
        return f"the framing builtin failed on this path ({ladder.summary(runs) or 'no runs'}): the path or server is broken"
    return None


@dataclass
class Config:
    run_id: str
    run_dir: str
    country: str
    forbidden_domain: str
    transfer_bytes: int
    path_mtu: int
    ls: live.LiveSettings
    positive: bytes  # the framing builtin
    remote_bin: bytes  # the run's harness for linux
    harness: harnesses.Harness = harnesses.HARNESSES[harnesses.LIVE]

    @property
    def k(self) -> int:
        return self.ls.runs

    def per_run_s(self, late_after: float) -> float:
        return self.ls.run_timeout_s + late_after + self.ls.late_timeout_s + PROBE_S + 5

    def batch_s(self, late_after: float) -> float:
        """A batch's three specs: the failing control, whose late exchange
        waits out its probes (Coordinator._batch), then two at late_after."""
        neg = max(late_after, PROBE_S + self.ls.late_margin_s)
        runs_s = self.k * (self.per_run_s(neg) + 2 * self.per_run_s(late_after))
        return 3 * spec_fixed_s() + runs_s

    def deploy_s(self) -> float:
        return deploy_s(len(self.remote_bin))

    @property
    def prior_onset_s(self) -> float:
        """The onset a late exchange waits before any is measured: the
        country's rung's modelled one."""
        return ladder.RUNGS[live.GATE_RUNG[self.country]].onset_s

    def work_s(self, onset_s: float, deploys: int) -> float:
        """The lifetime a batch needs of an instance: any deployments left,
        the batch with its late margin, and a margin before the provider's
        release."""
        return self.batch_s(onset_s + self.ls.late_margin_s) + deploys * self.deploy_s() + AUTO_RELEASE_MARGIN_S

    def new_instance_s(self, onset_s: float, deploys: int) -> float:
        """The lifetime a new instance needs: its provisioning, then
        work_s."""
        return self.ls.provision_timeout_s + self.work_s(onset_s, deploys)

    def minimum_approval(self, vantages: List[vp.VantagePoint]) -> tuple:
        """The least (runs, VPS-hours) under which the run's first spec can
        be admitted and every vantage point provisioned, as reserve() and
        _release_by judge them. Each instance is charged its window, cut to
        a whole minute, and CHARGE_MARGIN_S. ValueError when no approval
        would do."""
        slots = sum(1 for v in vantages if v.provisioned)
        # Uploaded to the instance and to the test server.
        need = max(self.new_instance_s(self.prior_onset_s, 2), vp.MIN_AUTO_RELEASE.total_seconds()) + CLOCK_SKEW_S
        window = min(self.ls.instance_window_h, self.ls.teardown_after_h) * 3600
        if slots and need + 60 > window:
            raise ValueError(f"an instance may need {(need + 60) / 3600:.2f} hours for its provisioning, its uploads and "
                             f"one batch, and live.instance_window_h and live.teardown_after_h allow {window / 3600:g}")
        hours = slots * (need + 60 + CHARGE_MARGIN_S) / 3600
        return self.worst_runs(len(vantages)), math.ceil(hours * 100) / 100

    def worst_runs(self, vantages: int = 2) -> int:
        """The most runs one spec can dispatch: three specs, k runs each,
        every batch retried, at each of the run's vantage points."""
        return vantages * (self.ls.void_retries + 1) * 3 * self.k


@dataclass
class _Held:
    lease: vp.Lease
    started: float  # monotonic
    last_used: float  # monotonic
    key: str = ""  # its ledger entry, for a provisioned instance
    auto_release: float = float("inf")  # wall clock, the provider's: for accounting
    # When the provider releases it, on our monotonic clock: the provider's
    # window from the request, counted from our clock before it. Reuse and
    # release are judged by this, never by auto_release.
    expires: float = float("inf")
    busy: int = 0
    released: bool = False
    prepared: bool = False


# How close to its provider-side auto-release an idle instance is let go,
# rather than be cut off mid-batch.
AUTO_RELEASE_MARGIN_S = 60.0
# The periodic sweep of the run's tag: its interval, and its backoff's cap.
SWEEP_EVERY_S = 300.0
SWEEP_MAX_S = 1800.0
# Backoff between attempts to resolve an open entry.
RESOLVE_BACKOFF_S = (5.0, 600.0)


class Coordinator:
    def __init__(self, cfg: Config, server: vp.RemoteHost, primary: vp.VantagePoint,
                 confirm: Optional[vp.VantagePoint],
                 ports: PortTable, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep, mono: Callable[[], float] = time.monotonic,
                 registry: Optional[str] = None):
        self.cfg, self.server, self.clock, self.sleep, self.mono = cfg, server, clock, sleep, mono
        self.vps = {v.name: v for v in (primary, confirm) if v is not None}
        self.primary, self.confirm = primary, confirm
        self.ports = ports
        self.budget = Budget(cfg.run_dir, clock, mono)
        self.onsets = Onsets(cfg.run_dir, cfg.ls.onset_window_s,
                             cfg.prior_onset_s, clock)
        self.held: Dict[str, _Held] = {}
        self._lock = threading.RLock()
        self._vp_locks = {n: threading.Lock() for n in self.vps}
        # Why no more instances may be provisioned, once one applies.
        self.stopped: Optional[str] = None
        self.server_prepared = False
        self._bin_sha = hashlib.sha256(cfg.remote_bin).hexdigest()
        self.bin_name = f"{cfg.harness.name}-{self._bin_sha[:16]}"
        # Each host's directories, once checked: a new instance is a new host.
        self._host_dirs: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
        # Provisions in flight, by ledger key: shutdown waits for them.
        self._inflight: set = set()
        self._inflight_cv = threading.Condition()
        # When each open entry may next be resolved: key -> (monotonic, wait).
        self._backoff: Dict[str, tuple] = {}
        # The evaluations in progress: shutdown waits for them.
        self._active = 0
        self._active_cv = threading.Condition()
        # The next periodic sweep: (monotonic time, the wait before it).
        self._next_sweep = (0.0, 0.0)
        self._sweep_ok = True
        self.sweep_errors: List[str] = []
        # Why provisioning is blocked, while charges exceed the limit, and
        # the highest approval seen: one below it is a cut, which stops.
        self.blocked: Optional[str] = None
        # The approval last seen, persisted, so a cut made while the
        # coordinator was down is seen as a cut on restart.
        self._approval_seen = self.budget.state.get("approval_seen")
        # A stop for a cut approval, saved with the lowered baseline, stands
        # across restarts until a new approval is recorded.
        cut = self.budget.state.get("cut")
        if cut and cut.get("approval") == self.budget.limit():
            self.stopped = cut["why"]
        # Every live run's directory, by run ID, for sweep_all.
        self.registry = registry or os.path.join(os.path.dirname(ports.path), "runs.json")

    # Lifecycle.

    @property
    def teardown_at(self) -> float:
        return self.budget.state["teardown_at"]

    def start(self) -> List[str]:
        """Fixes the run's teardown deadline (once, across restarts),
        registers the run for other runs' sweeps, tries to resolve every
        entry a crashed coordinator left open (a refund, if it can), sweeps
        the run's tag for instances the ledger never saw, and then stops the
        test servers it left. Returns the IDs the sweep found."""
        if self.budget.state["teardown_at"] is None:
            self.budget.state["teardown_at"] = self.clock() + self.cfg.ls.teardown_after_h * 3600
            self.budget._save()
        # A cut made while the coordinator was down is judged against the
        # charges as they were left, before any resolution refunds them
        # under the lowered limit.
        with self._lock:
            approval = self.budget.limit()
            lim = approval["vps_hours"]
            if self._approval_seen is not None and lim < self._approval_seen and self.budget.vps_hours() > lim:
                why = self._cut_why(lim)
                self._stop(why, cut={"why": why, "approval": approval}, approval_seen=lim)
            # The baseline, saved before anything is charged or refunded: a
            # crash before the first tick still leaves one to judge a cut by.
            self._approval_seen = lim
            self.budget.put(approval_seen=lim)
        register_run(self.registry, self.cfg.run_id, self.cfg.run_dir)
        for k in self.budget.open_keys():
            self._resolve(k)
        swept = self.sweep(vp.sweep_tags(self.cfg.run_id))
        # After the instances, which cost while they run.
        try:
            stopped = self.kill_survivors()
            if stopped:
                logger.warning("stopped test-server harnesses a crashed coordinator left: %s", stopped)
        except Exception as e:
            logger.error("stopping survivors: %s", e)
        return swept

    def sweep(self, tags: Dict[str, str]) -> List[str]:
        """Finds the instances carrying tags at each vantage point, charges
        any the ledger never saw, and resolves them. The ledger is this
        run's: for every run's instances, use sweep_all."""
        found = []
        self._sweep_ok = True
        self.sweep_errors = []
        for v in self.vps.values():
            try:
                got = v.find(tags)
            except Exception as e:
                logger.error("sweeping %s: %s", v.name, e)
                self._sweep_ok = False
                self.sweep_errors.append(f"{v.name}: {e}")
                continue
            found += [i.id for i in got]
            self._take(v, got, self.budget)
        return found

    @staticmethod
    def _settled(budget: "Budget", ids: List[str]) -> tuple:
        """The found instances whose deletion is confirmed (their entry is
        closed), and those still unresolved."""
        deleted, unresolved = [], []
        for iid in dict.fromkeys(ids):
            k = budget.key_for(iid)
            closed = k is not None and budget.state["instances"][k].get("refunded_s") is not None
            (deleted if closed else unresolved).append(iid)
        return deleted, unresolved

    def sweep_run(self) -> dict:
        """`coordinator.py sweep`: the run's tag swept once, with what was
        found, which deletions are confirmed, which aren't, and which
        vantage points couldn't be searched."""
        found = self.sweep(vp.sweep_tags(self.cfg.run_id))
        deleted, unresolved = self._settled(self.budget, found)
        out = {"swept": found, "deleted": deleted, "unresolved": unresolved, "errors": list(self.sweep_errors)}
        out["servers_left"] = self._sweep_servers()
        return out

    def _sweep_servers(self) -> List[str]:
        """After the instances, which cost: stops the test servers the run
        still records and removes their directories. Returns what is left."""
        try:
            self.kill_survivors()
        except Exception as e:
            logger.error("stopping survivors: %s", e)
        left = []
        for path, kind in ((self._servers_path, "server "), (self._dirs_path, "")):
            try:
                left += [kind + k for k in self._recorded(path)]
                # Reported until someone has looked into them and removed them.
                left += [f"damaged record {p}" for p in _damaged(path)]
            except OSError as e:
                left.append(f"{path}: {e}")
        return left

    def _recorded(self, path: str) -> Dict[str, dict]:
        """servers.json or dirs.json."""
        with _flock(path):
            return _read_or_set_aside(path, RECORD_FIELDS[os.path.basename(path)])

    def _account(self, v: vp.VantagePoint, tries: int = 3) -> Optional[str]:
        for i in range(tries):
            acct = v.account()
            if acct is not None:
                return acct
            if i + 1 < tries:
                self.sleep(1.0)
        return None

    def _periodic_sweep(self) -> None:
        """Sweeps the run's tag every SWEEP_EVERY_S, backing off to
        SWEEP_MAX_S while sweeps fail, so adoption and the deletion of
        unbounded instances don't wait for a restart."""
        mono = self.mono()
        if mono < self._next_sweep[0]:
            return
        self.sweep(vp.sweep_tags(self.cfg.run_id))
        wait = SWEEP_EVERY_S if self._sweep_ok else min(SWEEP_MAX_S, 2 * max(self._next_sweep[1], SWEEP_EVERY_S))
        self._next_sweep = (mono + wait, wait)

    def _take(self, v: vp.VantagePoint, found: List[vp.Instance], budget: "Budget") -> None:
        """Charges and resolves instances a sweep found. Each gets a charge
        of its own: an instance under a token whose entry holds another ID
        gets a second entry."""
        now = self.clock()
        acct = self._account(v) if found else None
        if found and acct is None:
            # Never adopted without an account: a later sweep retries.
            logger.error("%s: the account can't be read; %d found instances wait for a later sweep",
                         v.name, len(found))
            self._sweep_ok = False
            return
        with self._lock:
            busy = {h.key for h in self.held.values() if not h.released} | set(self._inflight)
        for inst in found:
            key = budget.key_for(inst.id) or inst.tags.get(vp.TAG_TOKEN) or inst.id
            if budget is self.budget and key in busy and budget.state["instances"].get(key, {}).get("instance_id") in (
                    None, inst.id):
                continue  # a batch holds it, or it is being provisioned
            e = budget.state["instances"].get(key)
            if e is not None and e.get("instance_id") and e["instance_id"] != inst.id:
                # Another instance under the token: the resend's, charged
                # already when one was sent, else an entry of its own.
                r = budget.state["instances"].get(f"{key}/resend")
                if r is not None and not r.get("instance_id"):
                    budget.created(f"{key}/resend", inst.id)
                    key = f"{key}/resend"
                else:
                    key = f"{key}/{inst.id}"
            elif e is not None and not e.get("instance_id") and \
                    budget.state["instances"].get(f"{key}/resend", {}).get("instance_id") not in (None, inst.id):
                # The resend holds the instance it may have created: this
                # one is the first call's, the original entry's.
                budget.created(key, inst.id)
            # Its reported auto-release bounds its cost, if it has one no
            # later than the run's teardown deadline. One without, or with a
            # later one, is charged to the teardown deadline and, as every
            # instance a sweep finds, deleted at once.
            teardown = budget.state.get("teardown_at") or now
            at = vp.parse_utc(inst.auto_release)
            unbounded = at is None or at > teardown + vp.AUTO_RELEASE_SLACK_S
            if unbounded:
                logger.error("%s: %s reports auto-release %s, beyond the run's bound: deleting it", v.name, inst.id,
                             inst.auto_release or "unset")
            budget.adopt(key, v.name, inst.region or getattr(v, "region", ""), inst.id,
                         vp.parse_utc(inst.created) or now, teardown if unbounded else at, unbounded, acct)
            if budget is self.budget and self.budget.vps_hours() > self.budget.limit()["vps_hours"]:
                # It doesn't fit: no provisioning until its deletion, which
                # follows at once, resolves (_release_by finds nothing left).
                with self._lock:
                    self.blocked = f"an adopted instance ({inst.id}) took the run's charges past its limit"
                logger.error("%s", self.blocked)
            self._resolve(key, budget)

    def sweep_all(self) -> dict:
        """Every live run's instances, at this run's vantage points, each
        charged to its own run's ledger under that run's lock. A run whose
        coordinator holds its lock is skipped (its coordinator sweeps its
        own); a run not in the registry is reported and left alone."""
        runs = _read(self.registry, {})
        out = {"swept": [], "deleted": [], "unresolved": [], "errors": [], "skipped": {}}
        by_run: Dict[str, list] = {}
        for v in self.vps.values():
            try:
                for inst in v.find(vp.sweep_tags(None)):
                    by_run.setdefault(inst.tags.get(vp.TAG_RUN, ""), []).append((v, inst))
            except Exception as e:
                logger.error("sweeping %s: %s", v.name, e)
                out["errors"].append(f"{v.name}: {e}")

        def settle(budget, items):
            ids = [i.id for _, i in items]
            deleted, unresolved = self._settled(budget, ids)
            out["swept"] += ids
            out["deleted"] += deleted
            out["unresolved"] += unresolved

        for run_id, items in by_run.items():
            if run_id == self.cfg.run_id:
                for v, inst in items:
                    self._take(v, [inst], self.budget)
                settle(self.budget, items)
                continue
            run_dir = runs.get(run_id)
            if not run_dir:
                out["skipped"][run_id] = "not in the registry: its ledger is unknown"
                continue
            try:
                lock = instance_lock(run_dir)
            except AlreadyRunning:
                out["skipped"][run_id] = "its coordinator is running"
                continue
            with lock:
                budget = Budget(run_dir, self.clock, self.mono)
                for v, inst in items:
                    self._take(v, [inst], budget)
                settle(budget, items)
        out["servers_left"] = self._sweep_servers()
        return out

    def _vantage_for(self, e: dict) -> Optional[vp.VantagePoint]:
        """The vantage point that can see an entry's instance: the one it
        was charged under, by name, if it is in the entry's region; else one
        in that region."""
        v = self.vps.get(e.get("vantage"))
        if v is not None and v.provisioned and getattr(v, "region", None) == e.get("region"):
            return v
        for v in self.vps.values():
            if v.provisioned and getattr(v, "region", None) == e.get("region"):
                return v
        return None

    def _resolve(self, key: str, budget: Optional["Budget"] = None) -> bool:
        """Tries to delete an open entry's instance and refund its charge
        down to its lifetime. The refund is only an optimization: an entry
        left open keeps its full window, which already bounds its cost. A
        refund needs DeleteInstances accepted, then DescribeInstances by
        the ID showing the instance gone; NotFound alone counts only past
        its auto-release. Nothing is resolved unless the credentials act
        as the account the entry was charged under. An entry with no ID
        gets it by asking RunInstances again under its token, which first
        charges a second window (the resend entry) for an instance that
        call might create. Past its auto-release, an entry with no ID is
        spent: the provider has released anything created under it.
        Network calls only: never called with the coordinator's lock held."""
        budget = budget or self.budget
        e = budget.state["instances"].get(key)
        if e is None or e.get("refunded_s") is not None:
            return True
        v = self._vantage_for(e)
        if v is None:
            return False
        acct = v.account()
        if acct is None:
            return False
        if e.get("account") is None:
            # Stored without one by older code: resolved under the account
            # the credentials act as now.
            budget.set(key, account=acct)
        elif e["account"] != acct:
            return False
        if e.get("resend_of"):
            return self._resolve_resend(key, budget, v)
        iid = e.get("instance_id")
        if not iid and not e.get("sent", True):
            # RunInstances never went out (a ledger from before the marker
            # counts as sent): refund to nothing, and never resend.
            budget.refund_none(key)
            return True
        if not iid:
            if self.clock() >= (e.get("auto_release") or 0):
                budget.spent(key)
                return True
            if not e.get("tags"):
                return False
            resend = f"{key}/resend"
            if resend_used(budget.state["instances"].get(resend)):
                # One resend per entry: another, under a token whose record
                # may have expired, could create a third instance. Until a
                # sweep finds the first call's instance, or its auto-release
                # passes, the entry keeps its window.
                return False
            requested = e.get("requested_auto") or e["auto_release"]
            # The provider's clock, read before the claim: no charge without
            # it, and it places what the resend brings back.
            resent_at = v.server_now()
            if resent_at is None or not math.isfinite(resent_at):
                return False
            with self._lock:
                # Claimed under the lock, charge and marker together, so
                # overlapping resolvers resend at most once.
                if resend_used(budget.state["instances"].get(resend)):
                    return False
                if self.stopped:
                    # Stopped or shutting down: nothing that could create an
                    # instance. The entry keeps its window.
                    return False
                if resend not in budget.state["instances"]:
                    try:
                        budget.charge(resend, e["vantage"], e["region"], requested, {vp.TAG_TOKEN: key},
                                      provider_now=resent_at, account=acct, resend_of=key,
                                      since=e.get("window_start", e["start"]))
                    except (LimitReached, ValueError):
                        return False
                elif budget.left_s() < 0:
                    # Charged under an approval since cut: its window no
                    # longer fits, and it isn't charged twice.
                    return False
                budget.set(resend, sent=True)
            try:
                iid = v.recover(key, e["tags"], datetime.fromtimestamp(requested, timezone.utc))
            except Exception as ex:
                logger.error("recovering token %s: %s", key, ex)
                return False
            created = v.created_interval(iid)
            if created is not None and created[1] + CREATED_BEFORE_S <= resent_at:
                # Created before the resend, by the whole interval its
                # CreationTime covers (Alibaba gives whole minutes): the
                # first call's instance, answered idempotently. The resend
                # created nothing. An interval overlapping the resend can't
                # be placed, and takes the conservative branch below.
                budget.created(key, iid)
                budget.refund_none(resend)
            else:
                # Perhaps a second instance, created by the resend under an
                # expired token: the resend's. The first call's instance, if
                # there is one, stays on this entry, at its full window.
                budget.created(resend, iid)
                self._delete_and_refund(resend, budget, v, iid)
                return False
        return self._delete_and_refund(key, budget, v, iid)

    def _resolve_resend(self, rkey: str, budget: "Budget", v: vp.VantagePoint) -> bool:
        """A resend entry: it covers the instance a resend of RunInstances
        may have created. With that instance's ID (from recover(), or
        attached by a sweep), it is deleted and the charge refunded to its
        lifetime; without one, the entry keeps its window and is spent at
        its auto-release. A lookup finding nothing refunds nothing: an
        instance not yet listed would then run uncharged."""
        with self._lock:
            r = budget.state["instances"][rkey]
            if not r.get("sent"):
                # Its RunInstances never went out (a crash between the charge
                # and the marker): nothing can exist under it.
                budget.refund_none(rkey)
                return True
        if r.get("instance_id"):
            # A known instance is deleted by ID, whatever the time: past its
            # release time it may still run if its bound wasn't verified.
            return self._delete_and_refund(rkey, budget, v, r["instance_id"])
        if self.clock() >= r["auto_release"]:
            budget.spent(rkey)
            return True
        return False

    def _delete_and_refund(self, key: str, budget: "Budget", v: vp.VantagePoint, iid: str) -> bool:
        e = budget.state["instances"][key]
        if not e.get("verified") and not e.get("unbounded"):
            # Its release time was never seen (a crash before verification,
            # a resend's instance, an older ledger): verified now, or charged
            # through the teardown deadline until its deletion is confirmed.
            if vp.auto_matches(v.reported_auto(iid), e.get("requested_auto") or e["auto_release"]):
                budget.set(key, verified=True)
            else:
                budget.extend(key, max(e["auto_release"], budget.state.get("teardown_at") or 0.0))
        gone = v.confirm_gone(iid)
        if gone is None:
            return False
        if gone is False:
            budget.set(key, seen=True)
            if key not in budget._mono and budget.state["instances"][key].get("provider_created") is None:
                # A baseline for the refund, by the provider's clock.
                budget.set(key, provider_created=v.created_at(iid))
        if not budget.state["instances"][key].get("delete_accepted"):
            d = v.delete(iid)
            if d == "accepted":
                budget.set(key, delete_accepted=True)
            elif d == "not_found":
                budget.set(key, not_found=True)
            else:
                return False
            gone = v.confirm_gone(iid)
        e = budget.state["instances"][key]
        # A refund needs an accepted deletion, then the instance gone by
        # its ID. NotFound alone counts only past its auto-release by both
        # clocks, where it can no longer run. An empty describe alone never
        # refunds.
        trusted = e.get("delete_accepted")
        if not trusted and e.get("not_found") and not e.get("unbounded"):
            # Not for an unbounded entry: the provider never confirmed its
            # release time, so past it the instance may still run, and a
            # NotFound is no evidence it is gone.
            # Past the auto-release by the provider's clock, which is the
            # one it releases by; without it, not trusted.
            pnow = v.server_now()
            trusted = pnow is not None and min(pnow, self.clock()) >= e["auto_release"]
        if gone is True and trusted:
            elapsed = None
            if key not in budget._mono and e.get("provider_created") is not None:
                pnow = v.server_now()
                elapsed = pnow - e["provider_created"] if pnow is not None else None
            budget.refund(key, provider_elapsed=elapsed)
            return True
        return False

    def deadline_utc(self) -> datetime:
        return datetime.fromtimestamp(self.teardown_at, timezone.utc)

    def tick(self) -> None:
        """Enforces VPS lifetimes on the coordinator's own clocks: the
        teardown deadline, an approval cut below what is charged, the
        providers' auto-release and idle release; then, outside the lock
        and with backoff, the deletions and refunds."""
        now, mono = self.clock(), self.mono()
        with self._lock:
            approval = self.budget.limit()
            lim = approval["vps_hours"]
            lowered = self._approval_seen is not None and lim < self._approval_seen
            # A new baseline is saved with the stop it causes, if any, so a
            # crash between them can't turn a cut into a temporary block.
            seen = {"approval_seen": lim} if lim != self._approval_seen else {}
            self._approval_seen = lim
            over = self.budget.vps_hours() > lim
            # Over the limit through a charge raised while its deletion is
            # pending (an unbounded or adopted instance), provisioning is
            # blocked until it resolves (_release_by finds nothing left),
            # and held instances are shed; only a lowered approval stops
            # the run.
            self.blocked = f"charges exceed the {lim:g} approved VPS-hours until pending deletions resolve" \
                if over else None
            if self.teardown_at is not None and now >= self.teardown_at:
                detached = self._stop("the run's teardown deadline passed", **seen)
            elif over and lowered:
                why = self._cut_why(lim)
                detached = self._stop(why, cut={"why": why, "approval": approval}, **seen)
            elif over:
                if seen:
                    self.budget.put(**seen)
                detached = [self._detach(n) for n in list(self.held)]
            else:
                if seen:
                    self.budget.put(**seen)
                detached = []
                for name, h in list(self.held.items()):
                    if h.released:
                        continue
                    if mono >= h.expires or (h.busy == 0 and mono >= h.expires - AUTO_RELEASE_MARGIN_S):
                        detached.append(self._detach(name))
                    elif h.busy == 0 and mono - h.last_used >= self.cfg.ls.idle_release_s:
                        detached.append(self._detach(name))
        self._finish(detached)
        self._resolve_unheld()
        self._periodic_sweep()
        # Unblocked as soon as the pending deletions have resolved.
        with self._lock:
            if self.blocked and self.budget.vps_hours() <= self.budget.limit()["vps_hours"]:
                self.blocked = None

    @staticmethod
    def _cut_why(lim: float) -> str:
        return f"the approval was lowered to {lim:g} VPS-hours, below what is charged"

    def _resolve_unheld(self, force: bool = False) -> None:
        with self._lock:
            held = {h.key for h in self.held.values() if not h.released}
            keys = [k for k in self.budget.open_keys() if k not in held and k not in self._inflight]
        mono = self.mono()
        for k in keys:
            at, wait = self._backoff.get(k, (0.0, 0.0))
            if not force and mono < at:
                continue
            if self._resolve(k):
                self._backoff.pop(k, None)
            else:
                wait = min(RESOLVE_BACKOFF_S[1], max(RESOLVE_BACKOFF_S[0], 2 * wait))
                self._backoff[k] = (mono + wait, wait)

    def _stop(self, why: str, **fields) -> List[_Held]:
        """Stops provisioning and detaches every held instance; called with
        the lock, the caller releases what it returns (_finish) after.
        fields are saved to the ledger with the stop."""
        if self.stopped is None:
            self.stopped = why
            self.budget.note_stop(why, **fields)
        elif fields:
            self.budget.put(**fields)
        return [self._detach(n) for n in list(self.held)]

    def shutdown(self, why: str = "the run ended", wait_s: Optional[float] = None) -> List[str]:
        """Stops provisioning, waits up to wait_s (the provisioning deadline
        plus a margin, by default) for provisions in flight to finish, then
        releases every held instance and tries to resolve every open
        entry. Only then, since instances cost and servers don't, it waits
        up to DRAIN_S for the evaluations in progress, which the stop and
        their hosts' release cut short, and stops every test server still
        recorded: none is left listening for a run that has ended. Returns the entries still open: each keeps its full charge,
        keyed by its RunInstances token, for the next start to resolve."""
        wait_s = self.cfg.ls.provision_timeout_s + 30 if wait_s is None else wait_s
        self.halt(why)
        with self._inflight_cv:
            self._inflight_cv.wait_for(lambda: not self._inflight, timeout=wait_s)
        with self._lock:
            detached = self._stop(why)
        self._finish(detached)
        self._resolve_unheld(force=True)
        with self._active_cv:
            if not self._active_cv.wait_for(lambda: not self._active, timeout=DRAIN_S):
                logger.warning("%d evaluations still running after %.0fs; stopping their servers", self._active, DRAIN_S)
        servers = self._sweep_servers()
        if servers:
            logger.error("shutdown leaves test servers or their directories, for the next start or sweep: %s", servers)
        left = self.budget.open_keys()
        if left:
            logger.error("shutdown leaves %d entries open at their full charge, for the next start: %s",
                         len(left), left)
        return left

    def halt(self, why: str) -> None:
        """Stops the run, provisioning and dispatch alike, and records the
        stop if the ledger can still be written: a stop that can't be saved
        still holds in this process."""
        with self._lock:
            if self.stopped is None:
                self.stopped = why
                try:
                    self.budget.note_stop(why)
                except Exception as e:
                    logger.error("recording the stop (%s): %s", why, e)

    def _detach(self, name: str) -> Optional[_Held]:
        h = self.held.pop(name, None)
        if h is None or h.released:
            return None
        h.released = True
        return h

    def _finish(self, detached: List[Optional[_Held]]) -> None:
        """Releases detached holders: network calls, outside the lock."""
        for h in detached:
            if h is None:
                continue
            if not h.key:
                try:
                    self.vps[h.lease.vantage].release(h.lease)
                except Exception as e:
                    logger.error("releasing %s: %s", h.lease.vantage, e)
                continue
            try:
                h.lease.host.close()
            except Exception:
                pass
            if not self._resolve(h.key):
                logger.warning("%s: %s isn't confirmed deleted yet; it keeps its full charge", h.lease.vantage,
                               h.lease.instance_id)

    def _release(self, name: str) -> None:
        with self._lock:
            h = self._detach(name)
        self._finish([h])

    def _release_by(self, v: vp.VantagePoint, provider_now: Optional[float] = None) -> float:
        """When a new instance at v must be auto-released by the provider:
        at most instance_window_h ahead and never past the teardown
        deadline, within what the approval leaves, shared by the vantage
        points still to provision. Its whole window is charged up front.
        LimitReached when that is under Alibaba's 31-minute floor, or too
        short to deploy the harness and run one batch. Sized
        from the same start charge() uses: the earlier of our clock and the
        provider's."""
        now = min(self.clock(), provider_now) if provider_now is not None else self.clock()
        later = max(self.clock(), provider_now) if provider_now is not None else self.clock()
        held = {n for n, h in self.held.items() if not h.released}
        slots = max(1, sum(1 for n, x in self.vps.items() if x.provisioned and n not in held))
        auto_s = min(self.teardown_at - now, self.budget.left_s() / slots - CHARGE_MARGIN_S,
                     self.cfg.ls.instance_window_h * 3600)
        floor = vp.MIN_AUTO_RELEASE.total_seconds()
        # ECS keeps whole minutes of AutoReleaseTime, rounding down: ask for
        # a whole minute, so what it keeps is what was charged and checked.
        release_by = math.floor((now + auto_s) / 60) * 60
        auto_s = release_by - now
        # The floor holds by both clocks: acquire() checks it against the
        # later one, which it is given (Coordinator._acquire).
        need = self.cfg.new_instance_s(self.onsets.largest(v.name), self._deploys_left(None))
        if release_by - later >= floor and release_by - later < need:
            raise LimitReached(f"{v.name} could run only {(release_by - later) / 60:.0f} more minutes within the run's "
                               f"VPS-hours, window and teardown deadline, and provisioning it, deploying "
                               f"{self.cfg.harness.name} and one batch may take {need / 60:.0f}")
        if release_by - later < floor:
            raise LimitReached(f"{v.name} could run only {max(auto_s, 0) / 60:.0f} more minutes within the run's "
                               f"VPS-hours and teardown deadline, under Alibaba Cloud's {floor / 60:.0f}-minute "
                               "minimum auto-release")
        return now + auto_s

    def _work_s(self, v: vp.VantagePoint, h: Optional[_Held]) -> float:
        """The lifetime a batch at v needs of h, or of a new instance."""
        return self.cfg.work_s(self.onsets.largest(v.name), self._deploys_left(h))

    def _reusable(self, v: vp.VantagePoint) -> Optional[_Held]:
        """The held host a batch at v would run from, or None when _acquire
        would provision one. Called with the lock."""
        h = self.held.get(v.name)
        if h is None or h.released or h.expires - self.mono() < self._work_s(v, h):
            return None
        return h

    def _acquire(self, v: vp.VantagePoint) -> _Held:
        """The vantage point's held host, provisioned if none is held or the
        held one's auto-release is too near for a batch. Called with the
        vantage point's lock."""
        key, release_by = "", None
        with self._lock:
            h = self._reusable(v)
            if h is not None:
                h.busy += 1
                return h
            stale = self._detach(v.name)
        self._finish([stale])
        with self._lock:
            past = self.teardown_at is not None and self.clock() >= self.teardown_at
            detached = self._stop("the run's teardown deadline passed") if past else []
        self._finish(detached)
        # Read before taking the lock: both are API calls. Our clocks first:
        # the window the provider counts from provider_now runs out, on our
        # clock, no later than from here.
        mono0, wall0 = self.mono(), self.clock()
        provider_now = v.server_now() if v.provisioned else None
        account = v.account() if v.provisioned else None
        if v.provisioned and account is None:
            # Without it, no later answer could be told to be about this
            # instance: refuse rather than charge an entry nothing resolves.
            raise vp.RemoteError(f"{v.name}: the provider's account can't be read (STS GetCallerIdentity)")
        if v.provisioned and (provider_now is None or not math.isfinite(provider_now)):
            # AutoReleaseTime is by the provider's clock: without it a skew
            # could outlast the window charged.
            raise vp.RemoteError(f"{v.name}: the provider's clock can't be read; nothing is charged without it")
        with self._lock:
            if self.stopped:
                raise LimitReached(self.stopped)
            tags = vp.run_tags(self.cfg.run_id, v.name, self.deadline_utc())
            if v.provisioned:
                release_by = self._release_by(v, provider_now)
                key = uuid.uuid4().hex
                # Charged in full, and persisted, before RunInstances.
                self.budget.charge(key, v.name, getattr(v, "region", ""), release_by, tags,
                                   provider_now=provider_now, account=account)
                with self._inflight_cv:
                    self._inflight.add(key)
        when = datetime.fromtimestamp(release_by, timezone.utc) if release_by else self.deadline_utc()
        later = datetime.fromtimestamp(max(self.clock(), provider_now if provider_now is not None else self.clock()),
                                       timezone.utc)
        try:
            lease = v.acquire(tags, when, token=key, created=lambda iid: key and self.budget.created(key, iid),
                              sending=lambda: key and self.budget.set(key, sent=True), now=later)
        except vp.ProvisionError as e:
            try:
                if key:
                    if e.unbounded:
                        # It may outlive its window: charged to the teardown
                        # deadline until its deletion is confirmed.
                        self.budget.extend(key, self.teardown_at)
                    else:
                        self.budget.set(key, verified=True)
                    if e.deleted:
                        self.budget.set(key, delete_accepted=True, seen=True)
                    self._resolve(key)
            finally:
                self._not_inflight(key)
            raise
        except BaseException as e:
            sent = key and self.budget.state["instances"][key].get("sent")
            try:
                if key and not sent:
                    # Nothing went out: nothing can exist under the token.
                    self.budget.refund_none(key)
            finally:
                self._not_inflight(key)
            if isinstance(e, Exception) and not sent:
                raise vp.RemoteError(f"{v.name}: provisioning failed before RunInstances: {e}") from e
            raise
        # Registered as held and taken out of flight in one step, so no
        # tick or shutdown sees it as neither.
        now = self.mono()
        with self._lock:
            expires = mono0 + (release_by - provider_now) if release_by else float("inf")
            h = _Held(lease, now, now, key=key, auto_release=release_by or float("inf"), busy=1, expires=expires)
            self.held[v.name] = h
            self._not_inflight(key)
            stopped = self.stopped
        if key:
            # The local expiry, kept across a restart as our wall clock with
            # the offset it was measured at.
            self.budget.set(key, host_key_source=lease.host_key_source, seen=True, verified=True,
                            local_expiry=wall0 + (release_by - provider_now), clock_offset=provider_now - wall0)
        if stopped:
            # Stopped while it was being provisioned.
            self._release(v.name)
            raise LimitReached(self.stopped)
        if h.expires - self.mono() < self._work_s(v, h):
            # Provisioning took longer than allowed for: let go now, before
            # an upload and runs that its release would cut off.
            self._release(v.name)
            raise vp.RemoteError(f"{v.name}: provisioning left too little of the instance's window for a batch")
        return h

    def _not_inflight(self, key: str) -> None:
        if key:
            with self._inflight_cv:
                self._inflight.discard(key)
                self._inflight_cv.notify_all()

    def _done_with(self, h: _Held) -> None:
        with self._lock:
            h.busy -= 1
            h.last_used = self.mono()

    # Evaluation.

    def evaluate(self, spec: bytes, content_hash: str, deadline: Optional[float] = None,
                 waiting: Callable[[], bool] = lambda: True) -> dict:
        """_evaluate, counted for shutdown to wait for."""
        with self._active_cv:
            self._active += 1
        try:
            return self._evaluate(spec, content_hash, deadline, waiting)
        finally:
            with self._active_cv:
                self._active -= 1
                self._active_cv.notify_all()

    def _pause(self, wait_s: float) -> None:
        """Sleeps wait_s, or until the run stops."""
        while wait_s > 0 and not self.stopped:
            self.sleep(min(1.0, wait_s))
            wait_s -= 1.0

    def _evaluate(self, spec: bytes, content_hash: str, deadline: Optional[float],
                  waiting: Callable[[], bool]) -> dict:
        """The spec's in-country result: {"void": why} when it couldn't be
        scored, else its success rate, its batches and whether it
        confirmed."""
        c = self.cfg
        try:
            with self._lock:
                # Standing hosts too: a stopped run dispatches nothing.
                if self.stopped:
                    raise LimitReached(self.stopped)
                # Each instance's window is charged when it is created; this
                # only spares a spec batches it couldn't finish: every
                # provisioned vantage point without an instance needs at
                # least Alibaba's 31-minute window.
                held = {n for n, h in self.held.items() if not h.released}
                need = sum(vp.MIN_AUTO_RELEASE.total_seconds() for n, v in self.vps.items()
                           if v.provisioned and n not in held)
                if need > self.budget.left_s():
                    raise LimitReached(f"a spec needs at least {need / 3600:.2f} more VPS-hours for its instances, "
                                       f"and {max(self.budget.left_s(), 0) / 3600:.2f} are left")
                res = self.budget.reserve(c.worst_runs(len(self.vps)))
        except LimitReached as e:
            self.budget.note_limit(str(e))
            return {"void": f"the run's approved live work is used up: {e}", "limit_reached": True}
        try:
            p = self._confirmed_batch(self.primary, spec, res, deadline, waiting)
            if "void" in p:
                return p
            out = {"primary": p, "confirm": None}
            rate = p["success_rate"]
            if rate >= live.PASS_RATE and self.confirm is not None:
                cf = self._confirmed_batch(self.confirm, spec, res, deadline, waiting)
                if "void" in cf:
                    return {"void": f"confirmation at {self.confirm.name}: {cf['void']}",
                            "limit_reached": cf.get("limit_reached", False), "primary": p}
                out["confirm"] = cf
                rate = min(rate, cf["success_rate"])
            out["success_rate"] = rate
            out["confirmed"] = out["confirm"] is not None
            # At one half on a single vantage point, with no second to
            # confirm it: scored, but no elite until confirmed (§19.3, G4c).
            out["unconfirmed"] = rate >= live.PASS_RATE and not out["confirmed"]
            out["elite"] = out["confirmed"] and rate >= live.PASS_RATE
            out["evidence"] = live.evidence(out["unconfirmed"])
            return out
        finally:
            self.budget.free(res)

    def _confirmed_batch(self, v: vp.VantagePoint, spec: bytes, res: Reservation,
                         deadline: Optional[float], waiting: Callable[[], bool] = lambda: True) -> dict:
        """A batch at v, run again while its controls void it, up to
        void_retries more times."""
        whys = []
        for attempt in range(self.cfg.ls.void_retries + 1):
            if attempt:
                self._pause(self.cfg.ls.void_wait_s)
            late = self.onsets.largest(v.name) + self.cfg.ls.late_margin_s
            if deadline is not None and self.clock() + self._batch_need(v, late) > deadline:
                return {"void": "the evaluation's deadline leaves no time for a batch at " + v.name
                                + (f" (earlier batches: {' | '.join(whys)})" if whys else "")}
            def check(need_s: float) -> None:
                if not waiting():
                    raise Abandoned("the client stopped waiting")
                if deadline is not None and self.clock() + need_s > deadline:
                    raise Abandoned("the evaluation's deadline leaves no time for the next runs")

            try:
                with self._vp_locks[v.name]:
                    # The wait for the lock may have outlasted the deadline,
                    # or the client; and the batch ahead may have measured a
                    # longer onset, which this batch starts with.
                    late = self.onsets.largest(v.name) + self.cfg.ls.late_margin_s
                    if deadline is not None and self.clock() + self._batch_need(v, late) > deadline:
                        return {"void": f"the evaluation's deadline passed while waiting for {v.name}"}
                    if not waiting():
                        return {"void": f"the client stopped waiting while {v.name} was busy"}
                    r = self._batch(v, spec, res, check)
            except Abandoned as e:
                return {"void": f"{v.name}: {e}"}
            except LimitReached as e:
                self.budget.note_limit(str(e))
                return {"void": f"the run's live work stopped: {e}", "limit_reached": True}
            except (vp.RemoteError, NoPorts) as e:
                whys.append(str(e))
                continue
            if "void" in r:
                whys.append(r["void"])
                continue
            return r
        return {"void": f"{v.name}: still void after {len(whys)} batches: " + " | ".join(whys)}

    def _deploys_left(self, h: Optional[_Held]) -> int:
        """The hosts still to be sent the harness before a batch on h: it,
        and the test server."""
        return (h is None or not h.prepared) + (not self.server_prepared)

    def _deploy_left(self, h: Optional[_Held]) -> float:
        return self.cfg.deploy_s() * self._deploys_left(h)

    def _batch_need(self, v: vp.VantagePoint, late: float) -> float:
        """The longest a batch at v can take, the provisioning and the
        deployments it would need included."""
        with self._lock:
            h = self._reusable(v)
            provision = self.cfg.ls.provision_timeout_s if h is None and v.provisioned else 0.0
            return provision + self.cfg.batch_s(late) + self._deploy_left(h)

    def _dirs(self, host: vp.RemoteHost) -> HostDirs:
        """The coordinator's directories on host, made 0700 and checked
        before anything is written or run there. One that exists but is a
        symlink, another user's or open to others is refused, never
        repaired: whoever can change it could swap the harness between its
        check and its run, or read the test server's key. So is a home that
        another user, root aside, could write to, or put another in the place
        of, at any directory on its path."""
        with self._lock:
            got = self._host_dirs.get(host)
        if got is not None:
            return got

        def sh(script: str, *args: str) -> List[str]:
            r = host.run(["sh", "-c", script, "sh", *args], SETUP_S)
            if r.code != 0:
                raise vp.RemoteError(f"preparing {host.address}: {r.stderr.strip()[-300:] or f'exit {r.code}'}")
            return r.stdout.splitlines()

        def check(paths: List[str], reports: List[str], *owners: str, **kind: bool) -> None:
            for i, path in enumerate(paths):
                why = not_private(reports[i] if i < len(reports) else "", *owners, **kind)
                if why:
                    raise vp.RemoteError(f"{host.address}: {path} {why}; nothing is written or run there")

        lines = sh(HOME_CMD)
        home, uid, real = lines if len(lines) == 3 else ("", "", "")
        if not home.startswith("/") or not real.startswith("/") or not posixpath.normpath(real).strip("/") \
                or not uid.isdigit():
            raise vp.RemoteError(f"{host.address}: the SSH user's home {home!r} (uid {uid!r}) isn't an absolute "
                                 "path to keep files under")
        # Used by its real path from here on, so no symlink on it can be
        # changed under the run.
        # normpath keeps a leading //, so each is given one slash first.
        named, home = (posixpath.normpath("/" + p.lstrip("/")) for p in (home, real))
        parents = list(dict.fromkeys(above(home) + above(named)))
        reports = sh(HOME_STAT_CMD, home, *parents)
        check([home], reports[:1], uid, "0", home=True)
        check(parents, reports[1:], uid, "0", parent=True)
        base = f"{home}/{HOST_DIR}"
        run = f"{base}/runs/{self.cfg.run_id}"
        # Each directory is checked before anything is made in it.
        for paths in ([base], [f"{base}/bin", f"{base}/runs"], [run]):
            check(paths, sh(DIRS_CMD, *paths), uid)
        got = HostDirs(f"{base}/bin", run)
        with self._lock:
            self._host_dirs[host] = got
        return got

    def _has_binary(self, host: vp.RemoteHost, path: str) -> bool:
        """Whether path on host is the run's harness, by its SHA-256."""
        r = host.run(["sha256sum", path], HASH_S)
        if r.code not in (0, 1):  # 1: no such file
            raise vp.RemoteError(f"hashing {path} on {host.address}: exit {r.code}: {r.stderr.strip()[-200:]}")
        return r.code == 0 and r.stdout.split()[:1] == [self._bin_sha]

    def _prepare(self, host: vp.RemoteHost) -> str:
        """Deploys the harness under its hash, unless the host already has
        it whole, from an earlier batch, coordinator or run: a standing
        machine and the test server keep it, and it takes minutes over a
        slow link. It goes to a temporary name, is checked, and is then
        renamed into place, so an interrupted upload is never run."""
        path = f"{self._dirs(host).bin}/{self.bin_name}"
        if self._has_binary(host, path):
            return path
        tmp = f"{path}.{uuid.uuid4().hex[:8]}"
        try:
            host.put(tmp, self.cfg.remote_bin, 0o700)
            if not self._has_binary(host, tmp):
                raise vp.RemoteError(f"deploying {self.cfg.harness.name} on {host.address}: the uploaded file's "
                                     "SHA-256 isn't its own")
            r = host.run(["mv", "-f", tmp, path], HASH_S)
            if r.code != 0:
                raise vp.RemoteError(f"deploying {self.cfg.harness.name} on {host.address}: "
                                     f"{r.stderr.strip()[-300:]}")
        except vp.RemoteError:
            self._remove(host, tmp)
            raise
        return path

    def _remove(self, host: vp.RemoteHost, path: str) -> bool:
        """Removes a path the coordinator made on a host, and returns whether
        the host confirmed it. One that didn't is only logged: the runs'
        results stand without it."""
        try:
            return self._rm(host, path)
        except vp.RemoteError as e:
            logger.warning("removing %s on %s: %s", path, host.address, e)
            return False

    def _rm(self, host: vp.RemoteHost, path: str) -> bool:
        """_remove, raising RemoteError when the host can't be asked."""
        r = host.run(["rm", "-rf", path], CLEANUP_S)
        if r.code != 0:
            logger.warning("removing %s on %s: exit %d: %s", path, host.address, r.code, r.stderr.strip()[-200:])
        return r.code == 0

    @property
    def _dirs_path(self) -> str:
        return os.path.join(self.cfg.run_dir, "live", "dirs.json")

    def _note_dir(self, host: vp.RemoteHost, path: str, gone: bool = False) -> None:
        """Records a server's or client's directory before it is made on a
        host that outlives the run, until its removal is confirmed: it holds
        the server's private key."""
        with _flock(self._dirs_path):
            got = _read_or_set_aside(self._dirs_path, RECORD_FIELDS["dirs.json"])
            key = f"{host.address}:{path}"
            if gone:
                got.pop(key, None)
            else:
                got[key] = {"host": host.address, "dir": path}
            live.write_json(self._dirs_path, got)

    def _discard(self, host: vp.RemoteHost, path: str) -> None:
        if self._remove(host, path):
            self._note_dir(host, path, gone=True)

    def _discard_left(self, down: set) -> None:
        """Removes the recorded directories whose removal was never
        confirmed, but one whose server may still run. down holds the
        addresses that couldn't be reached in this pass, and aren't tried
        again in it."""
        hosts = {v.host.address: v.host for v in self.vps.values() if isinstance(v, vp.StandingVantage)}
        hosts[self.server.address] = self.server
        running = {i.get("dir") for i in self._recorded(self._servers_path).values()}
        for e in self._recorded(self._dirs_path).values():
            host = hosts.get(e["host"])
            if host is None or e["dir"] in running or not own_dir(e["dir"], self.cfg.run_id):
                logger.warning("%s on %s can't be removed now", e["dir"], e["host"])
                continue
            if e["host"] in down:
                continue
            try:
                if self._rm(host, e["dir"]):
                    self._note_dir(host, e["dir"], gone=True)
            except vp.RemoteError as err:
                logger.warning("%s: the directories left there wait for the next pass: %s", e["host"], err)
                down.add(e["host"])

    def _copy_cert(self, cert_path: str, label: str, host: vp.RemoteHost, to: str,
                   left: Callable[[], float]) -> None:
        """Copies the certificate a ready server wrote, from the test server
        to a path on the vantage point, each step within what left() gives.
        Its key stays where it is."""
        cert = self.server.read(cert_path, timeout=left())
        why = check_cert(cert)
        if why:
            raise vp.RemoteError(f"{label}: the test server's certificate {why}")
        host.put(to, cert, timeout=left())

    @property
    def _servers_path(self) -> str:
        return os.path.join(self.cfg.run_dir, "live", "servers.json")

    def _track_server(self, handle: str, info: Optional[dict]) -> None:
        with _flock(self._servers_path):
            got = _read_or_set_aside(self._servers_path, RECORD_FIELDS["servers.json"])
            if info is None:
                got.pop(handle, None)
            else:
                got[handle] = info
            live.write_json(self._servers_path, got)

    def kill_survivors(self) -> List[str]:
        """Stops the test-server harnesses the run still records, each only
        while its PID is still that server (is_server), and removes every
        directory left recorded. Returns the PIDs stopped."""
        stopped, down = [], set()
        for pid, info in self._recorded(self._servers_path).items():
            if info.get("host") != self.server.address:
                logger.warning("server %s on %s isn't on this run's test server; left alone", pid, info.get("host"))
                continue
            try:
                argv = self._argv(pid, CLEANUP_S)
                ours = is_server(argv, info, self.cfg.run_id)
                # An older record has no directory: its server's spec is in it.
                d = info.get("dir") or (posixpath.dirname(argv[argv.index("--spec") + 1]) if ours else "")
                if own_dir(d, self.cfg.run_id):
                    self._note_dir(self.server, d)
                if ours:
                    if not self._kill_server(pid, info):
                        continue  # still tracked, for the next start
                    stopped.append(pid)
            except vp.RemoteError as e:
                logger.error("%s: the servers left there wait for the next pass: %s", self.server.address, e)
                down.add(self.server.address)
                break
            self._track_server(pid, None)
        self._discard_left(down)
        return stopped

    def _argv(self, handle: str, timeout: float) -> List[str]:
        """The process's arguments on the test server, or [] when there is no
        such process (cat's exit 1), or only a zombie. Any other failure says
        nothing about the process, and raises RemoteError."""
        r = self.server.run(["cat", f"/proc/{handle}/cmdline"], timeout)
        if r.code not in (0, 1):
            raise vp.RemoteError(f"reading process {handle} on {self.server.address}: exit {r.code}")
        return [a for a in r.stdout.split("\x00") if a] if r.code == 0 else []

    def _batch(self, v: vp.VantagePoint, spec: bytes, res: Reservation,
               check: Callable[[float], None] = lambda need_s: None) -> dict:
        c = self.cfg
        h = self._acquire(v)
        try:
            # Provisioning may have used up the evaluation's deadline: known
            # before an upload.
            check(c.batch_s(self.onsets.largest(v.name) + c.ls.late_margin_s) + self._deploy_left(h))
            if not h.prepared:
                self._prepare(h.lease.host)
                h.prepared = True
            if not self.server_prepared:
                self._prepare(self.server)
                self.server_prepared = True
            key = f"{v.name}|{h.lease.host.address}|{self.server.address}"
            started = self.clock()
            out = {"vantage": v.name, "address": h.lease.host.address, "region": h.lease.region,
                   "instance": h.lease.instance_id, "started": live.now_iso(),
                   "host_key_source": h.lease.host_key_source}
            # The failing control's late exchange waits out its probes, so a
            # block that begins within them is seen, not missed.
            neg_late = max(self.onsets.largest(v.name), PROBE_S) + c.ls.late_margin_s
            neg = self._run_spec(h, key, NEGATIVE, EMPTY_SPEC, neg_late, True, res, check)
            why = control_void(NEGATIVE, neg["runs"], c.k, c.path_mtu, neg_late)
            if why:
                return {"void": f"{v.name}: {why}"}
            onset = batch_onset(neg["runs"], neg["arrivals"])
            if onset is not None:
                self.onsets.add(v.name, onset)
            late = self.onsets.largest(v.name) + c.ls.late_margin_s
            pos = self._run_spec(h, key, POSITIVE, c.positive, late, False, res, check)
            why = control_void(POSITIVE, pos["runs"], c.k, c.path_mtu, late)
            if why:
                return {"void": f"{v.name}: {why}"}
            cand = self._run_spec(h, key, CANDIDATE, spec, late, False, res, check)
            bad = [r for r in cand["runs"] if ladder.infra_stage(r)]
            if bad:
                return {"void": f"{v.name}: the candidate's run failed at {bad[0].get('stage')}, before its traffic"}
            early = [r for r in cand["runs"] if ladder.closed_early(r, late)]
            if early:
                return {"void": f"{v.name}: a candidate's connection closed, not by a drop "
                                f"({ladder.summary(early[:1])})"}
            rate = ladder.success_rate(cand["runs"], c.k, c.path_mtu)
            out.update({
                "success_rate": rate,
                "passed": rate >= live.PASS_RATE,
                "runs": ladder.summary(cand["runs"]) or "no runs",
                "onset_s": onset,
                "late_after_s": late,
                "controls": {NEGATIVE: ladder.summary(neg["runs"]), POSITIVE: ladder.summary(pos["runs"])},
                "ports": {NEGATIVE: neg["ports"], POSITIVE: pos["ports"], CANDIDATE: cand["ports"]},
                "elapsed_s": round(self.clock() - started, 1),
            })
            return out
        finally:
            self._done_with(h)

    def _run_spec(self, h: _Held, key: str, label: str, data: bytes, late_after: float, probe: bool,
                  res: Reservation, check: Callable[[float], None] = lambda need_s: None) -> dict:
        """k runs of one spec: its server on the test server, on k ports
        from the cooldown table, and its client at the vantage point.
        check(need_s) raises Abandoned when the client has stopped waiting,
        or the deadline leaves less than need_s, before anything is spent."""
        c = self.cfg
        k = c.k
        run_s = k * c.per_run_s(late_after) + CLIENT_SLACK_S
        # A bounded lifetime is the backstop for a server whose coordinator
        # dies before killing it. It covers the startup, which is bounded, so
        # a slow one can't use up the runs' time. Its ports are held from the
        # lease through the upload and the start, for that whole lifetime.
        lifetime = int(STARTUP_S + run_s + SPEC_OVERHEAD_S + SERVER_SLACK_S)
        owner = uuid.uuid4().hex
        # Held through the spec's upload and the spawn first, each at its
        # longest; once spawned, held for timeout's lifetime from then.
        ports = self.ports.lease(key, k, hold_s=STARTUP_S + SPAWN_S + lifetime,
                                 until=self.clock() + 2 * c.ls.cooldown(c.country), server=self.server.address,
                                 owner=owner)
        plist = ",".join(str(p) for p in ports)
        mine = f"b-{uuid.uuid4().hex[:12]}"
        host = h.lease.host
        # The same names on both hosts, each under its own home.
        d, vd = f"{self._dirs(self.server).run}/{mine}", f"{self._dirs(host).run}/{mine}"
        tag = label.replace(" ", "-")
        spec_path, out_path, arr_path = f"{d}/{tag}.json", f"{d}/{tag}.out", f"{d}/{tag}.arrivals"
        cert_path, key_path = f"{d}/{tag}.crt", f"{d}/{tag}.key"
        v_spec, v_cert = f"{vd}/{tag}.json", f"{vd}/{tag}.crt"
        needs_cert = c.harness.needs_cert
        binary = f"{self._dirs(self.server).bin}/{self.bin_name}"
        copied = kept = False
        stopped = True  # no server, nothing to stop
        left = self._allowance(STARTUP_S, f"{label}: its files and server took too long to be ready")

        try:
            self._note_dir(self.server, d)
            self.server.put(spec_path, data, timeout=left())
            # Still this lease's ports, held through the spawn and the
            # server's lifetime: a stall may have let them go to another.
            if not self.ports.hold(ports, server=self.server.address, owner=owner,
                                   until=self.clock() + SPAWN_S + lifetime):
                raise vp.RemoteError(f"{label}: the server ports' lease was lost before the spawn")
            # From here a listener may exist even if spawn() raises (its
            # reply lost): the hold is kept unless it is confirmed stopped.
            with self._lock:
                # A shutdown stops the servers recorded by then: none starts
                # after it.
                if self.stopped:
                    raise LimitReached(self.stopped)
            left(SPAWN_S)  # the spawn's own timeout must fit too
            stopped = False
            info = {"host": self.server.address, "binary": binary, "ports": plist, "dir": d, "started": self.clock()}
            handle = self.server.spawn(["timeout", f"{lifetime}s", binary, "server", "--spec", spec_path,
                                        "--listen", "0.0.0.0:0", "--ports", plist, "--sni", c.forbidden_domain,
                                        "--arrivals", arr_path]
                                       + (["--cert", cert_path, "--cert-key", key_path] if needs_cert else []),
                                       out_path)
            try:
                self._track_server(handle, info)
                # A spawn that stalled past the hold may have lost a port to
                # another lease: the server just started is stopped (finally).
                if not self.ports.hold(ports, server=self.server.address, owner=owner,
                                       until=self.clock() + lifetime):
                    raise vp.RemoteError(f"{label}: the server ports' lease was lost during the spawn")
                self._wait_ready(out_path, min(READY_S, left()))
                copied = True
                if not h.lease.provisioned:  # an instance's go with it
                    self._note_dir(host, vd)
                host.put(v_spec, data, timeout=left())
                if needs_cert:
                    self._copy_cert(cert_path, label, host, v_cert, left)
                argv = [f"{self._dirs(host).bin}/{self.bin_name}", "client", "--spec", v_spec,
                        "--server", f"{self.server.address}:{ports[0]}", "--ports", plist, "--sni",
                        c.forbidden_domain, "--bytes", str(c.transfer_bytes),
                        "--timeout", go_duration(c.ls.run_timeout_s), "--late-after", go_duration(late_after),
                        "--late-timeout", go_duration(c.ls.late_timeout_s)]
                if needs_cert:
                    argv += ["--cert", v_cert]
                if probe:
                    argv.append("--probe")
                left()
                check(run_s + SPEC_OVERHEAD_S)
                with self._lock:
                    # A stop, the deadline or a release during the earlier
                    # specs: a held host has no _acquire() to refuse it.
                    if self.stopped:
                        raise LimitReached(self.stopped)
                    if self.teardown_at is not None and self.clock() >= self.teardown_at:
                        raise LimitReached("the run's teardown deadline passed")
                    if h.released:
                        raise vp.RemoteError(f"{label}: {h.lease.vantage} was released mid-batch")
                    self.budget.spend(res, k)
                r = host.run(argv, run_s)
                left = self._allowance(FINISH_S, f"{label}: checking and stopping its server and reading its logs "
                                                 "took too long")
                self._check_alive(handle, info, out_path, label, left)
            finally:
                stopped = self._stop_server(handle, info)
                kept = not stopped  # tracked, its directory with it
            arrivals = self.server.read(arr_path, timeout=left()).decode("utf-8", "replace")
            log_errors = [l for l in self.server.read(out_path, timeout=left()).decode("utf-8", "replace").splitlines()
                          if l.startswith(ARRIVALS_ERROR)]
        finally:
            self.ports.release(key, ports, server=self.server.address, owner=owner, keep_active=not stopped)
            # Nothing is kept: each server's certificate, key and logs are
            # its own.
            if not kept:
                self._discard(self.server, d)
            if copied:
                self._discard(host, vd)
        if log_errors:
            # A line the log lost would read as a datagram the censor
            # dropped, and the onset as earlier than it is: void, not scored.
            raise vp.RemoteError(f"{label}: the test server couldn't log arrivals "
                                 f"({log_errors[0][len(ARRIVALS_ERROR):].strip()[:200]})")
        runs = parse_runs(r.stdout)
        if r.code not in (0, 1) or len(runs) != k:
            raise vp.RemoteError(f"{label}: the client exited {r.code}{harnesses.exit_why(r.code)} after {len(runs)} "
                                 f"of {k} runs: {harnesses.last_failure(runs)}{r.stderr.strip()[-500:]}")
        return {"runs": runs, "ports": ports, "arrivals": arrivals}

    def _allowance(self, total_s: float, what: str) -> Callable[..., float]:
        """A deadline total_s from now that several steps share: what is
        left of it, or RemoteError when that isn't more than need_s."""
        begun = self.mono()

        def left(need_s: float = 0.0) -> float:
            got = total_s - (self.mono() - begun)
            if got <= need_s:
                raise vp.RemoteError(f"{what} (over {total_s - need_s:.0f}s)")
            return got

        return left

    def _check_alive(self, handle: str, info: dict, out_path: str, label: str, left: Callable[..., float]) -> None:
        """Raises RemoteError, which voids the batch, unless the server
        info records still runs once its client is done (§19.4).
        Runs against a dead server time out as a censor's block does, so a
        candidate's would be scored as blocked, and an empty spec's would
        pass for the censor at work. handle is timeout's PID, which exits
        with its server, an expired lifetime included."""
        if not is_server(self._argv(handle, left()), info, self.cfg.run_id):
            if self.stopped:  # a shutdown that waited long enough stopped it
                raise LimitReached(self.stopped)
            said = self.server.read(out_path, timeout=left()).decode("utf-8", "replace").strip()[-300:]
            raise vp.RemoteError(f"{label}: the test server's process exited before its runs ended: {said}")

    def _stop_server(self, handle: str, info: dict) -> bool:
        """_kill_server, with a host that can't be asked as unconfirmed."""
        try:
            return self._kill_server(handle, info)
        except vp.RemoteError as e:
            logger.error("stopping test-server harness %s: %s", handle, e)
            return False

    def _kill_server(self, handle: str, info: dict) -> bool:
        """Kills the test-server harness info records and confirms it is
        gone: its PID has no process, or another's. The PID is checked before
        each signal, so a process that got it since is never signalled.
        Unconfirmed, it stays tracked, for a restart to stop, and its ports
        stay held for its lifetime."""
        def running(wait_s: float) -> bool:
            return is_server(self._argv(handle, max(STOP_CHECK_MIN_S, wait_s)), info, self.cfg.run_id)

        def gone_within(wait_s: float) -> bool:
            until = self.mono() + wait_s
            while True:
                # Each check within what is left of the phase; one that
                # times out raises, and the server stays tracked.
                if not running(until - self.mono()):
                    return True
                if self.mono() >= until:
                    return False
                self.sleep(min(STOP_POLL_S, max(0.0, until - self.mono())))

        gone = False
        for force in (False, True):
            gone = gone or not running(STOP_WAIT_S)
            if not gone:
                self.server.kill(handle, force=force)
                gone = gone_within(STOP_WAIT_S)
        if gone:
            self._track_server(handle, None)
        return gone

    def _wait_ready(self, out_path: str, timeout_s: float = READY_S) -> None:
        until = self.clock() + timeout_s
        while True:
            text = self.server.read(out_path, timeout=max(1.0, until - self.clock())).decode("utf-8", "replace")
            if any(l.startswith("ready ") for l in text.splitlines()):
                return
            if self.clock() >= until:
                raise vp.RemoteError(f"the test server's {self.cfg.harness.name} never got ready: {text.strip()[-300:]}")
            self.sleep(0.5)

    def report(self) -> dict:
        now = self.clock()
        lim = self.budget.limit()
        return {
            "limit": {"runs": lim["runs"], "vps_hours": lim["vps_hours"], "approver": lim.get("approver")},
            "runs_used": self.budget.state["runs_used"],
            "runs_reserved": self.budget.reserved,
            "vps_hours_used": round(self.budget.vps_hours(now), 4),
            "instances_live": [h.lease.instance_id for h in self.held.values()
                               if not h.released and h.lease.provisioned],
            # Deletions not yet confirmed: still charged, retried each tick.
            # Entries no batch holds whose deletion isn't confirmed: each
            # keeps its full window's charge.
            "charges_open": [k for k in self.budget.open_keys()
                             if k not in {h.key for h in self.held.values() if not h.released}],
            "host_key_sources": _count(e.get("host_key_source") for e in self.budget.state["instances"].values()
                                       if e.get("host_key_source")),
            "limit_reached": self.budget.state["limit_reached"],
            "stopped": self.stopped,
            "blocked": self.blocked,
            "teardown_at": self.teardown_at,
        }


def _count(items) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for i in items:
        out[i] = out.get(i, 0) + 1
    return out


# The daemon and its client.

# Unix socket paths are limited to about 104 bytes.
MAX_SOCKET_PATH = 100


def register_run(path: str, run_id: str, run_dir: str) -> None:
    with _flock(path):
        runs = _read(path, {})
        runs[run_id] = os.path.abspath(run_dir)
        live.write_json(path, runs)


def socket_path(run_dir: str) -> str:
    """The run's socket: in its own live directory, or, when that path is
    too long for a Unix socket, in a 0700 directory of the user's own."""
    p = os.path.join(os.path.abspath(run_dir), "live", "coordinator.sock")
    if len(p.encode()) <= MAX_SOCKET_PATH:
        return p
    d = os.path.join(tempfile.gettempdir(), f"qg-{os.getuid()}")
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise RuntimeError(f"{d} must be a directory of this user's, mode 0700")
    return os.path.join(d, hashlib.sha256(os.path.abspath(run_dir).encode()).hexdigest()[:16] + ".sock")


def peer_open(sock) -> bool:
    """Whether the client is still connected: a non-blocking peek reads
    EOF from a socket whose peer has closed."""
    if sock is None:
        return True
    try:
        return sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) != b""
    except (BlockingIOError, InterruptedError):
        return True
    except OSError:
        return False


def peer_uid(sock) -> Optional[int]:
    """The connecting process's UID: SO_PEERCRED on Linux, LOCAL_PEERCRED
    on macOS and the BSDs; None where neither is available."""
    try:
        if hasattr(socket, "SO_PEERCRED"):
            pid, uid, gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                                 struct.calcsize("3i")))
            return uid
        if sys.platform == "darwin" or "bsd" in sys.platform:
            # struct xucred: u_int cr_version, uid_t cr_uid, ...; SOL_LOCAL
            # is 0, LOCAL_PEERCRED 1.
            raw = sock.getsockopt(0, 1, 76)
            return struct.unpack_from("II", raw)[1]
    except OSError:
        return None
    return None


class AlreadyRunning(Exception):
    """Another coordinator holds the run's instance lock."""


def instance_lock(run_dir: str):
    """The run's single-instance lock, held for as long as the returned
    file stays open: one coordinator per run, and no sweep beside it."""
    path = os.path.join(run_dir, "live", "coordinator.lock")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    f = open(path, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        raise AlreadyRunning(f"a coordinator already holds {path}")
    return f


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        uid = peer_uid(self.request)
        line = self.rfile.readline()  # read before answering, so the client's send never meets a closed socket
        if uid is not None and uid != os.getuid():
            self.wfile.write((json.dumps({"void": f"refused: peer UID {uid} isn't this user's"}) + "\n").encode())
            return
        try:
            req = json.loads(line)
            resp = self.server.dispatch(req, self.request)
        except StateCorrupt as e:
            self.server.fail(e)
            resp = {"void": f"the coordinator stopped: {e}"}
        except Exception as e:
            logger.exception("coordinator request")
            resp = {"void": f"the coordinator failed: {e!r}"}
        self.wfile.write((json.dumps(resp) + "\n").encode())


# serve's exit status when the run's state stopped parsing: run_search stops
# the search rather than restart a coordinator that can't start.
EXIT_FATAL = 3


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, coord: Coordinator, path: str, tick_s: float = 5.0):
        if os.path.exists(path):
            os.unlink(path)
        # The socket is 0600 from the moment it exists: the umask is set
        # before any of the server's threads start.
        old = os.umask(0o177)
        try:
            super().__init__(path, _Handler)
        finally:
            os.umask(old)
        self.coord, self.tick_s = coord, tick_s
        self._stop = threading.Event()
        self._ticker = threading.Thread(target=self._tick, daemon=True)
        self.fatal: Optional[str] = None
        self._fatal_lock = threading.Lock()

    def _tick(self):
        while not self._stop.wait(self.tick_s):
            try:
                self.coord.tick()
            except StateCorrupt as e:
                # Without the run's limit, no tick can enforce teardown, idle
                # release or pending deletions: the run stops.
                self.fail(e)
                return
            except Exception:
                logger.exception("tick")

    def fail(self, e: Exception) -> None:
        """A state file the budget rests on stopped parsing: the run stops,
        and the server shuts down, releasing and deleting what it holds,
        then exits EXIT_FATAL."""
        with self._fatal_lock:
            if self.fatal is not None:
                return
            self.fatal = f"the run's state can't be read: {e}"
        logger.critical("%s; stopping the run", self.fatal)
        self.coord.halt(self.fatal)
        threading.Thread(target=self.shutdown, daemon=True).start()

    def serve(self) -> int:
        """Serves until shut down; the process's exit status: EXIT_FATAL
        when the run's state stopped parsing, else 0."""
        self._ticker.start()
        try:
            self.serve_forever(poll_interval=0.2)
        finally:
            self._stop.set()
            self.coord.shutdown(self.fatal or "the run ended")
        return EXIT_FATAL if self.fatal else 0

    def install_signals(self) -> None:
        """SIGTERM and SIGHUP stop the server, so serve()'s finally runs
        Coordinator.shutdown, as a shutdown request does."""
        def stop(signum, frame):
            logger.warning("signal %d: shutting down", signum)
            threading.Thread(target=self.shutdown, daemon=True).start()

        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, stop)

    def dispatch(self, req: dict, conn=None) -> dict:
        op = req.get("op")
        if op == "evaluate":
            return self.coord.evaluate(base64.b64decode(req["spec_b64"]), req["content_hash"], req.get("deadline"),
                                       waiting=lambda: peer_open(conn))
        if op == "report":
            return self.coord.report()
        if op == "ping":
            return {"ok": True}
        if op == "shutdown":
            threading.Thread(target=self.shutdown, daemon=True).start()
            return {"ok": True}
        return {"void": f"unknown op {op!r}"}


class Client:
    def __init__(self, path: str):
        self.path = path

    def call(self, req: dict, timeout: Optional[float]) -> dict:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(self.path)
            s.sendall((json.dumps(req) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        finally:
            s.close()
        return json.loads(buf)

    def evaluate(self, spec: bytes, content_hash: str, deadline: float) -> dict:
        """The coordinator's verdict, waiting no later than the wall-clock
        deadline; a coordinator that can't be reached gives a void."""
        try:
            return self.call({"op": "evaluate", "spec_b64": base64.b64encode(spec).decode(),
                              "content_hash": content_hash, "deadline": deadline},
                             max(1.0, deadline - time.time() + 30))
        except (OSError, ValueError) as e:
            return {"void": f"the coordinator at {self.path} couldn't be reached: {e}"}


def run_minimum(s, hosts_file: str, remote_bin: str) -> tuple:
    """The least approval (runs, VPS-hours) a live run with settings s, this
    hosts file and this harness binary can start with
    (Config.minimum_approval). It reaches no host and no provider."""
    import yaml

    ls = live.live_settings(s.live)
    with open(hosts_file, encoding="utf-8") as f:
        hosts = vp.load_hosts(yaml.safe_load(f) or {}, s.country, ls.provision_timeout_s)
    with open(remote_bin, "rb") as f:
        cfg = Config(s.run_id, "", s.country, s.forbidden_domain, s.transfer_bytes, s.path_mtu, ls, b"", f.read(),
                     harnesses.get(s.harness))
    return cfg.minimum_approval([v for v in (hosts.primary, hosts.confirm) if v is not None])


def _too_small(run_dir: str, rec: dict) -> str:
    """What `approve` warns of: an approval that leaves less than the run's
    next spec may need, beside what is used and charged already. Only a
    warning, as a cut is always taken, and instances the run holds are paid
    for."""
    import snapshot

    try:
        snap = snapshot.open_run(run_dir)
        runs, hours = run_minimum(snap.settings, snap.live_file("hosts.yaml"), snap.live_file(snap.settings.harness))
        b = Budget(run_dir)
        used_runs, used_hours = b.state["runs_used"], b.vps_hours(time.time())
    except Exception as e:
        return f"whether the approval covers the run's next spec couldn't be checked: {e}"
    if rec["runs"] >= used_runs + runs and rec["vps_hours"] >= used_hours + hours:
        return ""
    return (f"the approval is recorded, but may not cover the run's next spec: {used_runs} runs and {used_hours:.2f} "
            f"VPS-hours are used or charged already, and a spec with no instance held needs {runs} runs and "
            f"{hours:g} VPS-hours more")


def from_snapshot(run_dir: str, ecs: Optional[vp.EcsApi] = None,
                  ssh: Optional[Callable[..., vp.RemoteHost]] = None) -> Coordinator:
    """The coordinator of a live run, from its frozen snapshot: settings,
    hosts file, framing builtin and its harness for linux."""
    import snapshot
    import yaml

    snap = snapshot.open_run(run_dir)
    s = snap.settings
    if s.fitness != "live":
        raise SystemExit(f"{run_dir} isn't a live run")
    ls = live.live_settings(s.live)
    with open(snap.live_file("hosts.yaml"), encoding="utf-8") as f:
        hosts_cfg = yaml.safe_load(f) or {}
    hosts = vp.load_hosts(hosts_cfg, s.country, ls.provision_timeout_s, ecs=ecs, ssh=ssh)
    with open(snap.live_file("positive.json"), "rb") as f:
        positive = f.read()
    with open(snap.live_file(s.harness), "rb") as f:
        remote_bin = f.read()
    if hashlib.sha256(remote_bin).hexdigest() != snap.manifest()["files"].get(f"live/{s.harness}"):
        raise SystemExit(f"{run_dir}: the frozen {s.harness} for the live hosts isn't the one its manifest names")
    cfg = Config(s.run_id, snap.run_dir, s.country, s.forbidden_domain, s.transfer_bytes, s.path_mtu, ls,
                 positive, remote_bin, harnesses.get(s.harness))
    ports = PortTable(os.path.join(s.path(os.path.expanduser(ls.state_dir)), "ports.json"), ls.port_low, ls.port_high,
                      ls.cooldown(s.country))
    return Coordinator(cfg, hosts.server, hosts.primary, hosts.confirm, ports)


class Cleanup(Coordinator):
    """A coordinator that only cleans up: it finds and deletes the run's
    instances, settles their charges and stops its test servers. It is
    stopped from the start, in memory only, so it dispatches nothing and
    never resends RunInstances, and it can't provision, deploy or run."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.stopped = self.stopped or "cleanup only"

    def _refuse(self, *a, **kw):
        raise RuntimeError("a cleanup never provisions or evaluates")

    start = evaluate = _acquire = _batch = _prepare = _run_spec = _refuse


def for_cleanup(run_dir: str, ecs: Optional[vp.EcsApi] = None,
                ssh: Optional[Callable[..., vp.RemoteHost]] = None) -> Cleanup:
    """What `sweep` needs of a live run, whatever else of its snapshot is
    damaged or no longer allowed (its harness, a setting): its ID, its hosts
    and its ledger. An instance left running costs until it is deleted."""
    import yaml

    frozen = os.path.join(run_dir, "snapshot")
    with open(os.path.join(frozen, "settings.json"), encoding="utf-8") as f:
        s = json.load(f)
    if s.get("fitness") != "live":
        raise SystemExit(f"{run_dir} isn't a live run")
    with open(os.path.join(frozen, "live", "hosts.yaml"), encoding="utf-8") as f:
        hosts_cfg = yaml.safe_load(f) or {}
    ls = live.LiveSettings()
    ls.state_dir = str((s.get("live") or {}).get("state_dir") or ls.state_dir)
    hosts = vp.load_hosts(hosts_cfg, s["country"], ls.provision_timeout_s, ecs=ecs, ssh=ssh)
    cfg = Config(s["run_id"], os.path.abspath(run_dir), s["country"], "", 0, 0, ls, b"", b"")
    ports = PortTable(os.path.join(HERE, os.path.expanduser(ls.state_dir), "ports.json"), ls.port_low, ls.port_high,
                      ls.cooldown(s["country"]))
    return Cleanup(cfg, hosts.server, hosts.primary, hosts.confirm, ports)


def main(argv=None):
    ap = argparse.ArgumentParser(description="The QUIC-Glamour live coordinator")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve", help="run the coordinator for a live run until stopped")
    p.add_argument("run_dir")
    p = sub.add_parser("stop", help="stop a running coordinator, releasing every instance")
    p.add_argument("run_dir")
    p = sub.add_parser("report", help="the run's gate counts, disagreements and live work")
    p.add_argument("run_dir")
    p = sub.add_parser("sweep", help="release instances a crashed coordinator left behind")
    p.add_argument("run_dir")
    p.add_argument("--all-runs", action="store_true", help="every instance any live run of the scenario tagged")
    p = sub.add_parser("approve", help="record a new approval of the run's live work, its limit from now on")
    p.add_argument("run_dir")
    p.add_argument("--runs", type=int, required=True)
    p.add_argument("--vps-hours", type=float, required=True)
    p.add_argument("--approver", required=True)
    p.add_argument("--note", default="")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    run_dir = os.path.abspath(a.run_dir)
    if a.cmd == "approve":
        rec = approve(run_dir, a.runs, a.vps_hours, a.approver, a.note)
        print(json.dumps(rec))
        why = _too_small(run_dir, rec)
        if why:
            print(f"warning: {why}", file=sys.stderr)
        return 0
    if a.cmd == "report":
        out = {"gate": live.Records(run_dir).report()}
        try:
            out["live"] = Client(socket_path(run_dir)).call({"op": "report"}, 10)
        except OSError:
            b = Budget(run_dir)
            out["live"] = {"limit": b.limit(), "runs_used": b.state["runs_used"],
                           "vps_hours_used": round(b.vps_hours(time.time()), 4),
                           "limit_reached": b.state["limit_reached"], "coordinator": "not running"}
        print(json.dumps(out, indent=2))
        return 0
    if a.cmd == "stop":
        print(json.dumps(Client(socket_path(run_dir)).call({"op": "shutdown"}, 30)))
        return 0
    try:
        lock = instance_lock(run_dir)
    except AlreadyRunning as e:
        # A running coordinator sweeps its own run when it starts and
        # releases everything when it stops; a sweep beside it would race it.
        print(f"{e}: stop it first (coordinator.py stop)", file=sys.stderr)
        return 1
    with lock:
        if a.cmd == "sweep":
            coord = for_cleanup(run_dir)
            # Nonzero while a vantage point couldn't be searched or a found
            # instance's deletion isn't confirmed, or a test server or its
            # directory is left: a cleanup that left any isn't reported as
            # done.
            out = coord.sweep_all() if a.all_runs else coord.sweep_run()
            print(json.dumps(out))
            if out["errors"] or out["unresolved"] or out["servers_left"]:
                print(f"the sweep left {len(out['unresolved'])} instances unresolved, {len(out['errors'])} vantage "
                      f"points unsearched, and {len(out['servers_left'])} test servers or their directories"
                      + (f": {', '.join(out['servers_left'])}" if out["servers_left"] else ""), file=sys.stderr)
                return 1
            return 0
        coord = from_snapshot(run_dir)
        swept = coord.start()
        if swept:
            logger.warning("swept %d instances a crashed coordinator left: %s", len(swept), swept)
        srv = Server(coord, socket_path(run_dir))
        srv.install_signals()
        logger.info("coordinator for %s on %s", run_dir, srv.server_address)
        return srv.serve()


if __name__ == "__main__":
    sys.exit(main())
