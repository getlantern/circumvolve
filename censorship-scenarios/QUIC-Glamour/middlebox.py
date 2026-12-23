"""The docker stage: transfers through a censor in a middlebox container
(glamour DESIGN.md §19.9).

Containers on docker's bridge network, for one batch:
- one middlebox, running one backend: OpenGFW with its frozen config, or
  CensorLab with one rung's frozen script. Both filter through a netfilter
  queue, NAT the clients' traffic to the servers so replies come back
  through them, and log their verdicts per flow;
- for each spec of the batch (the controls, then the candidate), a
  server of the run's harness (harnesses.py) running it, listening on the
  spec's own server ports, and a client of the same harness making one run
  to each port, with a host route sending its traffic to the server
  through the middlebox. A glamour-eval client gets a copy of its server's
  certificate, never the key.

Every run uses a fresh server port from a pool below the client's source
ports (§19.9). The result feeds a separate, non-deployable archive (§19.3):
nothing scored here is deployed or seeds a live search without being scored
live.
"""

import hashlib
import io
import logging
import os
import random
import re
import shlex
import shutil
import tarfile
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Dict, List, NamedTuple, Optional

import harnesses
from glamour_spec import parse_runs

HERE = os.path.dirname(os.path.abspath(__file__))
OPENGFW_SETUP = os.path.join(HERE, "..", "QUIC-SNI-Blocking", "evaluator_setup", "opengfw")
HARNESS_SETUP = os.path.join(HERE, "evaluator_setup", "harness")
# Not opengfw:latest, which QUIC-SNI-Blocking rebuilds without the label.
OPENGFW_IMAGE = "quic-glamour-opengfw:latest"
HARNESS_IMAGES = {h.image: h for h in harnesses.HARNESSES.values()}
CENSORLAB_IMAGE = "quic-glamour-censorlab:latest"

# The CensorLab build every run uses: build.sh builds the flake's slim
# image from this commit (or relabels one built from it) and labels it with
# CENSORLAB_SOURCE, which a run's snapshot checks.
CENSORLAB_REPO = "https://github.com/SPIN-UMass/censorlab"
CENSORLAB_COMMIT = "cdeb63f8b0178541aa3bf420a52a3de652aeab47"
CENSORLAB_SOURCE = f"{CENSORLAB_REPO}@{CENSORLAB_COMMIT}#docker-live"

# Linux's ephemeral range starts at 32768, so a client's source ports are
# at or above it: a server port pool must end below it (§19.4, §19.9).
CLIENT_SOURCE_PORT_MIN = 32768

logger = logging.getLogger(__name__)


class StageError(Exception):
    """The stage couldn't run: docker, an image or a container failed."""


class DeadlineExceeded(Exception):
    """The scenario's own deadline passed during a batch: its containers
    were stopped, and the evaluation is void."""


def render_config(dst: str, forbidden_domain: str) -> None:
    """Writes into dst the OpenGFW config, with a rule blocking
    forbidden_domain: a run's snapshot holds it, and every OpenGFW batch of
    the run mounts that copy."""
    src = os.path.join(OPENGFW_SETUP, "config")
    os.makedirs(dst, exist_ok=True)
    shutil.copy2(os.path.join(src, "config.toml"), os.path.join(dst, "config.toml"))
    with open(os.path.join(dst, "rules.yaml"), "w", encoding="utf-8") as f:
        f.write(opengfw_rules(forbidden_domain))


def opengfw_rules(forbidden_domain: str) -> str:
    """OpenGFW's rule, matching the domain as the rung scripts' blocked()
    does: the SNI equal to it or ending in "." and it, a trailing dot
    allowed, so notblocked.example isn't blocked.example. QUIC-SNI-Blocking's
    shared rules.yaml matches any suffix, which would block such an allowed
    control."""
    d = forbidden_domain.strip().lower().rstrip(".")
    sni = "lower(string(quic?.req?.sni))"
    expr = " || ".join([f'{sni} == "{d}"', f'{sni} == "{d}."', f'hasSuffix({sni}, ".{d}")', f'hasSuffix({sni}, ".{d}.")'])
    return f"- name: block forbidden quic\n  action: block\n  expr: {expr}\n"


# SOURCE_LABEL ties an image to what it was built from: harness_source of
# a harness image's Dockerfile and linux harness binary, the SHA-256 of
# Dockerfile.opengfw for OpenGFW's, and CENSORLAB_SOURCE for CensorLab's.
# build.sh sets it.
SOURCE_LABEL = "org.circumvolve.quic-glamour.source"
HARNESS_DOCKERFILE = os.path.join(HARNESS_SETUP, "Dockerfile.harness")
OPENGFW_DOCKERFILE = os.path.join(OPENGFW_SETUP, "Dockerfile.opengfw")


def harness_binary(h: harnesses.Harness) -> str:
    """build.sh's linux build of the harness, for its image."""
    return os.path.join(HARNESS_SETUP, h.name)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def harness_source(dockerfile: str, binary: str) -> str:
    """A harness image's source label: the SHA-256 of its Dockerfile's
    and its harness binary's digests, space-separated, as build.sh computes
    it, so a change to either needs a rebuild."""
    return hashlib.sha256(f"{sha256_file(dockerfile)} {sha256_file(binary)}".encode()).hexdigest()


def ensure_images(client, sources: Dict[str, str], harness_context: Optional[str] = None) -> None:
    """Builds the images a run needs when they're missing, labeled with
    their sources. A harness image is built from harness_context, a
    directory holding Dockerfile.harness and the linux harness binary, by
    default build.sh's evaluator_setup/harness; a snapshot passes its own
    copies, so the image holds exactly what it hashed. CensorLab's image
    takes minutes to build, so only build.sh builds it."""
    import docker

    builds = {
        OPENGFW_IMAGE: (OPENGFW_SETUP, "Dockerfile.opengfw"),
        **{image: (harness_context or HARNESS_SETUP, "Dockerfile.harness") for image in HARNESS_IMAGES},
    }
    for tag in sources:
        try:
            client.images.get(tag)
            continue
        except docker.errors.ImageNotFound:
            pass
        if tag not in builds:
            raise StageError(f"no {tag} image; run build.sh, which builds it from CensorLab {CENSORLAB_COMMIT}")
        context, dockerfile = builds[tag]
        args = {"HARNESS": HARNESS_IMAGES[tag].name} if tag in HARNESS_IMAGES else {}
        client.images.build(path=context, dockerfile=dockerfile, tag=tag, rm=True, buildargs=args,
                            labels={SOURCE_LABEL: sources[tag]})


def image_ids(sources: Dict[str, str], client=None, harness_context: Optional[str] = None) -> Dict[str, str]:
    """The IDs the image tags in sources name now, building any missing one
    that can be built, each of which must carry the source given for it: an
    image built from other sources (an older harness, or CensorLab from
    another commit) is refused. A run's snapshot records the IDs once, and
    its batches start containers by them, so retagging an image mid-run
    changes nothing for it."""
    try:
        import docker

        client = client or docker.from_env()
        ensure_images(client, sources, harness_context)
        ids = {}
        for tag in sources:
            image = client.images.get(tag)
            got = (image.labels or {}).get(SOURCE_LABEL)
            if got != sources[tag]:
                raise StageError(f"{tag} wasn't built from this checkout's sources ({SOURCE_LABEL} is {got}, "
                                 f"want {sources[tag]}); run build.sh")
            ids[tag] = image.id
        return ids
    except StageError:
        raise
    except Exception as e:
        raise StageError(f"docker: {e}") from e


# Verdicts, as both backends' logs give them: one per packet a censor acts
# on or (CensorLab's scripts) explicitly lets through.
BLOCK, TRIGGER, PASS = "block", "trigger", "pass"
MEASURED, ASSUMED = "measured", "assumed"


class Verdict(NamedTuple):
    kind: str  # BLOCK (a packet dropped), TRIGGER (a block scheduled) or PASS
    src: str  # client ip:port, as the run reports its local address
    dst: str  # server ip:port
    basis: str  # MEASURED or ASSUMED: whether §4.7 or §4.8 measured it
    reason: str

    @property
    def flow(self) -> str:
        return f"{self.src}>{self.dst}"


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# The CensorLab scripts' verdict lines (rungs/*.py).
_CL_VERDICT = re.compile(r"QG verdict=(\w+) flow=(\S+)>(\S+) basis=(\w+)(?: reason=(.*))?$")
# OpenGFW's JSON log names each UDP stream a rule acted on, with its
# addresses: {"msg":"UDP stream action","src":...,"dst":...,"action":"block"}.
_OG_MSG, _OG_ACTIONS = "UDP stream action", {"block", "drop"}


def censorlab_verdicts(log: str) -> List[Verdict]:
    out = []
    for line in log.splitlines():
        m = _CL_VERDICT.search(_ANSI.sub("", line).rstrip())
        if not m:
            continue
        verdict, src, dst, basis, reason = m.groups()
        kind = {"drop": BLOCK, "trigger": TRIGGER}.get(verdict, PASS)
        out.append(Verdict(kind, src, dst, basis, f"{verdict}: {reason or ''}".strip(": ")))
    return out


def opengfw_verdicts(log: str) -> List[Verdict]:
    """OpenGFW's blocks, from its JSON log: each is OpenGFW's own verdict,
    so measured, OpenGFW being the censor itself."""
    import json

    out = []
    for line in log.splitlines():
        line = _ANSI.sub("", line).strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if o.get("msg") != _OG_MSG or str(o.get("action", "")).lower() not in _OG_ACTIONS:
            continue
        src, dst = o.get("src"), o.get("dst")
        if not src or not dst:
            continue
        out.append(Verdict(BLOCK, src, dst, MEASURED, f"opengfw {o['action']}"))
    return out


@dataclass(frozen=True)
class Backend:
    """A middlebox: its image, how it starts, how to tell it filters, and
    how to read its verdicts. config is the snapshot directory it mounts
    read-only at mount."""

    name: str
    image: str
    shell: str
    mount: str
    start: str
    ready_check: str
    parse: Callable[[str], List[Verdict]]

    def command(self) -> List[str]:
        # The middlebox NATs the clients' traffic, so the servers' replies
        # come back through it, and never redirects a client to the server
        # directly.
        return [self.shell, "-c",
                "iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE && "
                "iptables -A OUTPUT -p icmp --icmp-type redirect -j DROP && "
                f"exec {self.start}"]


def opengfw_backend() -> Backend:
    return Backend(
        name="opengfw", image=OPENGFW_IMAGE, shell="sh", mount="/etc/opengfw",
        start="opengfw -f json -c /etc/opengfw/config.toml /etc/opengfw/rules.yaml",
        # OpenGFW installs its NFQUEUE rule once it is filtering.
        ready_check="iptables-save | grep -q NFQUEUE",
        parse=opengfw_verdicts,
    )


# CensorLab's queue rules: client-to-server traffic it forwards passes the
# raw table's PREROUTING chain. It can come up with only the IPv6 inbound
# rule installed and still add an IPv4 OUTPUT rule (§19.9), so readiness is
# its IPv4 inbound rule in exactly this chain.
CENSORLAB_TABLE, CENSORLAB_CHAIN = "raw", "PREROUTING"


def censorlab_backend(script: str) -> Backend:
    return Backend(
        name="censorlab", image=CENSORLAB_IMAGE, shell="bash", mount="/cfg",
        start=f"censorlab -p /cfg/{script} nfq --iptables-table {CENSORLAB_TABLE} "
              f"--iptables-chain-in {CENSORLAB_CHAIN} --queue-num-in 0",
        ready_check=f"iptables-save -t {CENSORLAB_TABLE} | grep -qE "
                    f"'^-A {CENSORLAB_CHAIN} .*-j NFQUEUE --queue-num 0( |$)'",
        parse=censorlab_verdicts,
    )


class PortPool:
    """Server ports for one evaluation: every run, control or candidate,
    gets one no other run of the evaluation used, from [low, high), which
    lies below the client's source ports (§19.9). Starts at a random place,
    so evaluations running side by side rarely meet."""

    def __init__(self, low: int, high: int, rng: Optional[random.Random] = None):
        if not 1024 <= low < high <= CLIENT_SOURCE_PORT_MIN:
            raise ValueError(f"the server port pool [{low}, {high}) must lie in [1024, {CLIENT_SOURCE_PORT_MIN}), "
                             "below the client's source ports")
        self.low, self.size = low, high - low
        self.next = (rng or random.SystemRandom()).randrange(self.size)
        self.used = 0

    def take(self, n: int) -> List[int]:
        if self.used + n > self.size:
            raise StageError(f"the server port pool has {self.size - self.used} unused ports, {n} wanted")
        out = []
        for _ in range(n):
            out.append(self.low + self.next)
            self.next = (self.next + 1) % self.size
        self.used += n
        return out


class Spec(NamedTuple):
    label: str
    data: bytes
    sni: str


@dataclass
class Batch:
    """A batch's outcome: per spec, its runs and the ports they used, and
    the middlebox's verdicts."""

    results: Dict[str, dict]
    verdicts: List[Verdict]


def go_duration(seconds: float) -> str:
    """A duration Go's flag package parses: whole milliseconds, at least
    one, never in exponent notation."""
    import math

    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError(f"not a positive finite duration: {seconds!r}")
    return f"{max(1, round(seconds * 1000))}ms"


def _tar(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# A glamour-eval server's certificate and key, in its own container, and the
# certificate's copy in its client's.
CERT_PATH, CERT_KEY_PATH = "/server.crt", "/server.key"


def check_cert(data: bytes) -> Optional[str]:
    """Why data can't be the server's certificate for a client to pin, or
    None: missing or empty, or anything but certificates, a key above
    all."""
    if not data.strip():
        return "is missing or empty"
    if b"PRIVATE KEY" in data:
        return "holds a private key"
    if b"-----BEGIN CERTIFICATE-----" not in data or b"-----END CERTIFICATE-----" not in data:
        return "isn't a PEM certificate"
    return None


def _server_cert(server, label: str, deadline: Optional[float]) -> bytes:
    """The certificate a ready server wrote, read from its container."""
    import docker

    def fetch():
        try:
            chunks, _ = server.get_archive(CERT_PATH)
        except docker.errors.NotFound:
            return b""
        with tarfile.open(fileobj=io.BytesIO(b"".join(chunks))) as tar:
            f = tar.extractfile(tar.getmembers()[0])
            return f.read() if f else b""

    data = _call(fetch, deadline)
    why = check_cert(data)
    if why:
        raise StageError(f"{label}: the server's certificate {why}")
    return data


def _ip(container, deadline: Optional[float] = None) -> str:
    _call(container.reload, deadline)
    return container.attrs["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]


READY_TIMEOUT_S = 15


def _check_deadline(deadline: Optional[float]) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise DeadlineExceeded("the scenario's deadline passed; its containers were stopped")


def wait_ready(server, label: str, deadline: Optional[float] = None) -> None:
    """Waits for the harness server to print its ready line, which it
    does once it listens on all its ports, so no client of the batch starts
    against a server that isn't there yet. A server that never gets ready
    is the stage failing: StageError, never the candidate's."""
    until = time.monotonic() + READY_TIMEOUT_S
    while True:
        _check_deadline(deadline)
        out = _call(lambda: server.logs(stdout=True, stderr=False), deadline) or b""
        _call(server.reload, deadline)
        # A ready line counts only from a server still running now: the
        # logs keep the line of one that has since exited.
        if server.status == "running" and any(l.startswith(b"ready ") for l in out.splitlines()):
            return
        if server.status not in ("created", "running") or time.monotonic() >= until:
            err = _call(lambda: server.logs(stdout=False, stderr=True), deadline) or b""
            raise StageError(f"{label}: the server never got ready ({server.status}): "
                             f"{err.decode('utf-8', 'replace').strip()[-500:]}")
        time.sleep(0.1)


def wait_filtering(middlebox, backend: Backend, deadline: Optional[float] = None) -> None:
    """Waits for the backend's queue rule, which it installs once it is
    filtering, so no control runs through a middlebox still starting up: an
    unfiltered negative control would void a sound batch. A middlebox that
    exits, or never filters, is the stage failing: StageError."""
    until = time.monotonic() + READY_TIMEOUT_S
    while True:
        _check_deadline(deadline)
        _call(middlebox.reload, deadline)
        if middlebox.status not in ("created", "running"):
            err = _call(lambda: middlebox.logs(stdout=True, stderr=True), deadline) or b""
            raise StageError(f"the {backend.name} middlebox exited ({middlebox.status}): "
                             f"{err.decode('utf-8', 'replace').strip()[-500:]}")
        if middlebox.status == "running":
            rc, _ = _call(lambda: middlebox.exec_run([backend.shell, "-c", backend.ready_check]), deadline)
            if rc == 0:
                return
        if time.monotonic() >= until:
            raise StageError(f"the {backend.name} middlebox never started filtering")
        time.sleep(0.1)


# The longest one Docker call after a client's run may take, within the
# deadline too: Docker's own timeout is a minute, which would eat
# OpenEvolve's grace past the scenario's deadline.
CALL_TIMEOUT_S = 10


def _call(fn, deadline: Optional[float], abandoned: Optional[list] = None):
    """fn(), waiting at most CALL_TIMEOUT_S and never past deadline: a call
    still running then is abandoned (cleanup still runs, and its thread is
    added to abandoned) and raises DeadlineExceeded past the deadline,
    StageError before it. Nothing starts once the deadline has passed."""
    import threading

    _check_deadline(deadline)
    limit = CALL_TIMEOUT_S
    if deadline is not None:
        limit = max(0.0, min(limit, deadline - time.monotonic()))
    box = {}

    def run():
        try:
            box["value"] = fn()
        except BaseException as e:  # handed back to the caller
            box["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(limit)
    if t.is_alive():
        if abandoned is not None:
            abandoned.append(t)
        _check_deadline(deadline)
        raise StageError(f"a docker call took over {limit:.1f}s")
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _logs(c) -> str:
    return (c.logs(stdout=True, stderr=True) or b"").decode("utf-8", "replace")


def run_batch(
    backend: Backend,
    specs: List[Spec],
    images: Dict[str, str],
    config_dir: str,
    ports: PortPool,
    runs: int,
    transfer_bytes: int,
    run_timeout_s: float,
    late_after_s: float = 0.0,
    late_timeout_s: float = 5.0,
    proceed: Optional[Callable[[str, dict, List[Verdict]], bool]] = None,
    client=None,
    deadline: Optional[float] = None,
    harness: harnesses.Harness = harnesses.GLAMOUR_LOOP,
) -> Batch:
    """Runs each spec through one middlebox, in order, runs times each,
    each run to a fresh server port of ports, with its own server and
    client. The controls and the candidate of one batch thus share the path.
    Containers start from the image IDs in images (by tag), and the
    middlebox mounts config_dir, both from the run's snapshot; harness
    names the image and its binary. After each
    spec, proceed(label, result, verdicts so far) may stop the batch by
    returning False. Raises StageError when docker fails, and
    DeadlineExceeded, having removed every container, once deadline (a
    time.monotonic() value) passes."""
    import docker

    if runs < 1:
        raise ValueError("a batch makes at least one run per spec")
    try:
        client = client or _call(docker.from_env, deadline)
    except (StageError, DeadlineExceeded):
        raise
    except Exception as e:
        raise StageError(f"docker: {e}") from e

    uid = uuid.uuid4().hex[:12]
    # Every container's name is recorded before it is created, and every
    # creation is bounded: one whose create is abandoned, or whose response
    # is lost, is still removed by name, after its create returns too.
    containers, names, stragglers = [], [], []

    def create(make, name):
        names.append(name)
        c = _call(make, deadline, stragglers)
        containers.append(c)
        return c

    def labels(role):
        return {"org.circumvolve.quic-glamour": role, BATCH_LABEL: uid}

    out: Dict[str, dict] = {}
    verdicts: List[Verdict] = []
    late = ["--late-after", go_duration(late_after_s), "--late-timeout", go_duration(late_timeout_s)] \
        if late_after_s > 0 else []
    per_run_s = run_timeout_s + (late_after_s + late_timeout_s if late else 0) + 5
    try:
        _check_deadline(deadline)
        middlebox = create(lambda: client.containers.run(
            images[backend.image],
            name=f"qg-middlebox-{uid}",
            command=backend.command(),
            detach=True,
            cap_add=["NET_ADMIN", "NET_RAW", "SYS_ADMIN"],
            sysctls={"net.ipv4.ip_forward": "1"},
            volumes={os.path.abspath(config_dir): {"bind": backend.mount, "mode": "ro"}},
            network_mode="bridge",
            labels=labels("middlebox"),
        ), f"qg-middlebox-{uid}")
        wait_filtering(middlebox, backend, deadline)
        mb_ip = _ip(middlebox, deadline)

        for i, spec in enumerate(specs):
            _check_deadline(deadline)
            archive = _tar({"spec.json": spec.data})
            mine = ports.take(runs)
            plist = ",".join(str(p) for p in mine)
            server = create(lambda: client.containers.create(
                images[harness.image],
                name=f"qg-server-{uid}-{i}",
                command=[harness.name, "server", "--spec", "/spec.json",
                         "--listen", "0.0.0.0:0", "--ports", plist, "--sni", spec.sni]
                + (["--cert", CERT_PATH, "--cert-key", CERT_KEY_PATH] if harness.needs_cert else []),
                network_mode="bridge",
                labels=labels("server"),
            ), f"qg-server-{uid}-{i}")
            _call(lambda: server.put_archive("/", archive), deadline)
            _call(server.start, deadline)
            wait_ready(server, spec.label, deadline)
            srv_ip = _ip(server, deadline)
            pin = ""
            if harness.needs_cert:
                archive = _tar({"spec.json": spec.data,
                                CERT_PATH.lstrip("/"): _server_cert(server, spec.label, deadline)})
                pin = f"--cert {CERT_PATH} "

            cl = create(lambda: client.containers.create(
                images[harness.image],
                name=f"qg-client-{uid}-{i}",
                command=[
                    "sh",
                    "-c",
                    f"ip route add {srv_ip}/32 via {mb_ip} && "
                    f"exec {harness.name} client --spec /spec.json --server {srv_ip}:{mine[0]} --ports {plist} "
                    f"--sni {shlex.quote(spec.sni)} --bytes {transfer_bytes} --timeout {go_duration(run_timeout_s)} "
                    f"{pin}{' '.join(late)}".rstrip(),
                ],
                cap_add=["NET_ADMIN"],
                sysctls={"net.ipv4.conf.all.accept_redirects": "0"},
                network_mode="bridge",
                labels=labels("client"),
            ), f"qg-client-{uid}-{i}")
            _call(lambda: cl.put_archive("/", archive), deadline)
            _call(cl.start, deadline)
            wait_s = runs * per_run_s + 30
            if deadline is not None:
                wait_s = max(0.1, min(wait_s, deadline - time.monotonic()))
            try:
                status = cl.wait(timeout=wait_s)
            except Exception:
                _check_deadline(deadline)
                raise
            stdout = _call(lambda: cl.logs(stdout=True, stderr=False), deadline).decode("utf-8", errors="replace")
            stderr = _call(lambda: cl.logs(stdout=False, stderr=True), deadline).decode("utf-8", errors="replace")
            results = parse_runs(stdout)
            code = status.get("StatusCode")
            # The client exits 0, or 1 when a run failed; anything else, a
            # missing trial, or a server or middlebox that died, is the
            # stage failing, never the spec: runs against a dead server time
            # out as a block does (§19.4).
            if code not in (0, 1) or len(results) != runs:
                raise StageError(f"{spec.label}: the client exited {code}{harnesses.exit_why(code)} after "
                                 f"{len(results)} of {runs} runs: {harnesses.last_failure(results)}"
                                 f"{stderr.strip()[-2000:]}")
            for c, role in ((server, "server"), (middlebox, "middlebox")):
                _call(c.reload, deadline)
                if c.status != "running":
                    raise StageError(f"{spec.label}: the {role} container stopped ({c.status})")
            verdicts = backend.parse(_call(lambda: _logs(middlebox), deadline))
            _check_deadline(deadline)
            out[spec.label] = {"runs": results, "ports": mine, "sni": spec.sni, "stderr": stderr[-2000:]}
            if proceed is not None and not proceed(spec.label, out[spec.label], verdicts):
                break
        return Batch(out, verdicts)
    except (StageError, DeadlineExceeded):
        raise
    except Exception as e:
        raise StageError(f"docker: {e}") from e
    finally:
        _remove(client, containers, names, stragglers)


# How long a batch's teardown may take: removal runs in the background
# beyond it, and the containers carry the scenario's label to find them.
CLEANUP_TIMEOUT_S = 10
# How long the background cleanup waits for an abandoned create to return
# before removing its container by name once more.
LATE_CREATE_S = 120
BATCH_LABEL = "org.circumvolve.quic-glamour.batch"


def _remove(client, containers, names, stragglers) -> None:
    """Removes the batch's containers, each in a removal of its own, so one
    stalled request can't hold up the others: each one created, then by
    name each one whose create didn't return, and, once the abandoned
    creates return (or LATE_CREATE_S passes), those names again. The caller
    waits at most CLEANUP_TIMEOUT_S; the rest goes on in the background."""
    import threading

    def spawn(fn, *args):
        t = threading.Thread(target=fn, args=args, daemon=True)
        t.start()
        return t

    def by_object(c):
        try:
            c.remove(force=True)
        except Exception as e:
            logger.warning("removing %s: %s", getattr(c, "name", c), e)

    def by_name(name):
        try:
            client.containers.get(name).remove(force=True)
        except Exception as e:
            logger.debug("removing %s by name: %s", name, e)

    unknown = names[len(containers):]
    removals = [spawn(by_object, c) for c in reversed(containers)] + [spawn(by_name, n) for n in unknown]

    def after_late_creates():
        for t in stragglers:
            t.join(LATE_CREATE_S)
        for n in unknown:
            spawn(by_name, n)

    if stragglers:
        spawn(after_late_creates)
    until = time.monotonic() + CLEANUP_TIMEOUT_S
    for t in removals:
        t.join(max(0.0, until - time.monotonic()))
    if any(t.is_alive() for t in removals):
        logger.warning("container removal still running after %ss; continuing", CLEANUP_TIMEOUT_S)
