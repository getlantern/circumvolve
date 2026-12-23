"""The harnesses a run can use (glamour DESIGN.md §19.4, §19.10): the client
and server that carry a spec's transfers.

A run uses one harness for every stage, loopback, ladder and in country,
frozen in its snapshot, so the stages vouch for each other. Both take the
same flags and print the same result lines, but for glamour-eval's "closed"
and "closed_error"; what differs is here.

- glamour-loop (harness/): glamour's own client and server, the server's
  normalizer included, around a plain QUIC echo. It runs every spec
  `glamour check` passes, but isn't the stack users run. Offline runs use
  it by default.
- glamour-eval (lantern-box's cmd/glamour-eval): the hysteria2x outbound,
  as Lantern's clients run it but with SNI cutting off, against a stock
  hysteria2 inbound. A live run must use it. Until the inbound has
  glamour's normalizer it refuses engine-class specs, and any spec setting
  a transport knob hysteria2x doesn't run.
"""

from dataclasses import dataclass
from typing import Dict, Optional


@dataclass(frozen=True)
class Harness:
    name: str
    # Its docker image (build.sh).
    image: str
    # The Go package path its binary carries in its build info.
    package: str
    # Its client pins its server's certificate, which must be copied to it.
    needs_cert: bool
    # It may refuse a spec glamour check passed, at its loopback.
    refuses_specs: bool
    # The longest a run may last, its late wait included, before the
    # server drops the connection for idling; None when keepalives hold it.
    max_connection_s: Optional[float]
    # The largest linux binary a live run's deadlines allow for deploying.
    max_remote_bytes: int
    # The prompt: what carries a transfer, and the specs it runs.
    stack: str
    accepts: str

    @property
    def host_bin(self) -> str:
        return f"bin/{self.name}"

    @property
    def remote_bin(self) -> str:
        """Its build for the live hosts, which are linux/amd64 VPSes."""
        return f"bin/{self.name}-linux-amd64"


GLAMOUR_LOOP = Harness(
    name="glamour-loop",
    image="quic-glamour-harness:latest",
    package="github.com/getlantern/circumvolve/censorship-scenarios/QUIC-Glamour/harness",
    needs_cert=False,
    refuses_specs=False,
    # Its server drops a connection idle for 5 minutes (serverIdle in
    # harness/main.go), and it sends nothing during the late wait.
    max_connection_s=240,
    max_remote_bytes=20 << 20,
    stack="glamour's client and server, normalizer included",
    accepts="This run's harness runs every spec that compiles, of any class: `client_only`, `stock_compatible` "
            "or `engine`.",
)

GLAMOUR_EVAL = Harness(
    name="glamour-eval",
    image="quic-glamour-harness-eval:latest",
    package="github.com/getlantern/lantern-box/cmd/glamour-eval",
    needs_cert=True,
    refuses_specs=True,
    # hysteria2 keeps the connection alive every 10 s, so a path that
    # carries packets holds it through any wait.
    max_connection_s=None,
    max_remote_bytes=80 << 20,
    stack="Lantern's production client (lantern-box's `hysteria2x`) and a stock Hysteria2 server",
    accepts="This run's harness has a stock Hysteria2 server, which can't undo what a spec does. So it runs only "
            "specs of class `client_only` or `stock_compatible`, and refuses the rest before any traffic: they "
            "score zero, with the reason in the artifact. A rule that makes an Initial a stock server rejects "
            "makes the spec class `engine`, which is refused: tampering with header bits (`tamper`), an inserted "
            "`ack` frame, or a decoy `crypto` frame. Splitting, reordering, padding and PINGs in the Initial, and "
            "injecting, delaying, duplicating or dropping datagrams, keep it `client_only`.",
)

HARNESSES: Dict[str, Harness] = {h.name: h for h in (GLAMOUR_LOOP, GLAMOUR_EVAL)}
DEFAULT = GLAMOUR_LOOP.name
# The one harness a live run may use: the stack Lantern's clients run.
LIVE = GLAMOUR_EVAL.name


def get(name: str) -> Harness:
    if name not in HARNESSES:
        raise ValueError(f"harness must be one of {sorted(HARNESSES)}, not {name!r}")
    return HARNESSES[name]


def check_fitness(name: str, fitness: str) -> None:
    """Refuses a live run on any harness but LIVE."""
    if fitness == "live" and get(name).name != LIVE:
        raise ValueError(f"a live run must use the {LIVE} harness, not {name}: its in-country client has to be the "
                         f"stack Lantern's clients run (--harness {LIVE})")


def check_binary(h: Harness, path: str) -> None:
    """Refuses a binary that is another harness, by the package path Go
    writes into every binary's build info."""
    with open(path, "rb") as f:
        data = f.read()
    for other in HARNESSES.values():
        if other is not h and f"path\t{other.package}\n".encode() in data:
            raise ValueError(f"{path} is {other.name}, not {h.name}, this run's harness")


# What the harnesses' exit codes past a run's own 0 and 1 mean.
_EXITS = {2: "it was given bad arguments", 3: "it couldn't write its output"}


def exit_why(code) -> str:
    """" (why)" for a harness exit code that says why, else nothing."""
    return f" ({_EXITS[code]})" if code in _EXITS else ""


def last_failure(runs) -> str:
    """The last result line's stage and error, for a job that stopped
    short: a refused spec prints one compile line in place of its runs."""
    if not runs or not runs[-1].get("error"):
        return ""
    return f"{runs[-1].get('stage')}: {runs[-1]['error']}; "


# glamour-eval's error when a run's connection closed before its late
# exchange: it refuses to dial a second flow (lantern-box's errOneFlow).
ONE_FLOW = "a run is one flow"
# glamour-eval's "closed": why a run's working connection closed, as its
# client saw it (lantern-box's Closed constants). CUT is what a censor's
# block looks like while the server lives: silence, a reset from a server
# that idled out behind a block since lifted, or a middlebox's ICMP reject.
# ENDED is one end closing it.
CUT = ("idle", "reset", "unreachable")
ENDED = ("peer", "local")
