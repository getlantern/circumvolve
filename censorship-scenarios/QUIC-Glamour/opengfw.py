"""The offline OpenGFW stage: transfers through OpenGFW in docker.

Containers on docker's bridge network:
- one middlebox per batch, QUIC-SNI-Blocking's OpenGFW image and config
  as the run's snapshot froze them,
  with the scenario's forbidden domain in its QUIC SNI rule;
- for each spec of the batch (the controls, then the candidate), a
  glamour-loop server running it, normalizer included, and a glamour-loop
  client running it k times, with a host route that sends its traffic to
  the server through the middlebox.

The result feeds G4a's separate, non-deployable archive (§19.3): OpenGFW is
not a real censor, and nothing scored here is deployed or seeds a live
search without being scored live.
"""

import hashlib
import io
import logging
import os
import shutil
import tarfile
import time
import uuid
from typing import Callable, Dict, List, Optional, Tuple

from glamour_spec import parse_runs

HERE = os.path.dirname(os.path.abspath(__file__))
OPENGFW_SETUP = os.path.join(HERE, "..", "QUIC-SNI-Blocking", "evaluator_setup", "opengfw")
HARNESS_SETUP = os.path.join(HERE, "evaluator_setup", "harness")
# Not opengfw:latest, which QUIC-SNI-Blocking rebuilds without the label.
OPENGFW_IMAGE = "quic-glamour-opengfw:latest"
HARNESS_IMAGE = "quic-glamour-harness:latest"
SERVER_PORT = 4433

logger = logging.getLogger(__name__)


class StageError(Exception):
    """The stage couldn't run: docker, an image or a container failed."""


def render_config(dst: str, forbidden_domain: str) -> None:
    """Writes into dst the OpenGFW config, with a rule blocking
    forbidden_domain: a run's snapshot holds it, and every batch of the run
    mounts that copy."""
    src = os.path.join(OPENGFW_SETUP, "config")
    os.makedirs(dst, exist_ok=True)
    shutil.copy2(os.path.join(src, "config.toml"), os.path.join(dst, "config.toml"))
    with open(os.path.join(src, "rules.yaml"), encoding="utf-8") as f:
        rules = f.read()
    with open(os.path.join(dst, "rules.yaml"), "w", encoding="utf-8") as f:
        f.write(rules.replace("{{FORBIDDEN_DOMAIN}}", forbidden_domain))


# SOURCE_LABEL ties an image to what it was built from: harness_source of
# the harness image's Dockerfile and linux glamour-loop, and the SHA-256 of
# Dockerfile.opengfw for OpenGFW's. build.sh sets it.
SOURCE_LABEL = "org.circumvolve.quic-glamour.source"
HARNESS_BINARY = os.path.join(HARNESS_SETUP, "glamour-loop")
HARNESS_DOCKERFILE = os.path.join(HARNESS_SETUP, "Dockerfile.harness")
OPENGFW_DOCKERFILE = os.path.join(OPENGFW_SETUP, "Dockerfile.opengfw")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def harness_source(dockerfile: str, binary: str) -> str:
    """The harness image's source label: the SHA-256 of its Dockerfile's
    and its glamour-loop's digests, space-separated, as build.sh computes
    it, so a change to either needs a rebuild."""
    return hashlib.sha256(f"{sha256_file(dockerfile)} {sha256_file(binary)}".encode()).hexdigest()


def ensure_images(client, sources: Dict[str, str], harness_context: Optional[str] = None) -> None:
    """Builds the images a run needs when they're missing, labeled with
    their sources. The harness image is built from harness_context, a
    directory holding Dockerfile.harness and the linux glamour-loop, by
    default build.sh's evaluator_setup/harness; a snapshot passes its own
    copies, so the image holds exactly what it hashed."""
    import docker

    for tag, context, dockerfile in (
        (OPENGFW_IMAGE, OPENGFW_SETUP, "Dockerfile.opengfw"),
        (HARNESS_IMAGE, harness_context or HARNESS_SETUP, "Dockerfile.harness"),
    ):
        try:
            client.images.get(tag)
            continue
        except docker.errors.ImageNotFound:
            pass
        client.images.build(path=context, dockerfile=dockerfile, tag=tag, rm=True,
                            labels={SOURCE_LABEL: sources[tag]})


def image_ids(sources: Dict[str, str], client=None, harness_context: Optional[str] = None) -> Dict[str, str]:
    """The IDs the image tags name now, building any that are missing, each
    of which must carry the source hash given for it in sources: an image
    built from other sources (an older glamour-loop, without the ready line
    a batch waits for, say) is refused. A run's snapshot records the IDs
    once, and its batches start containers by them, so retagging an image
    mid-run changes nothing for it."""
    try:
        import docker

        client = client or docker.from_env()
        ensure_images(client, sources, harness_context)
        ids = {}
        for tag in (OPENGFW_IMAGE, HARNESS_IMAGE):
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


def _tar(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _ip(container) -> str:
    container.reload()
    return container.attrs["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]


READY_TIMEOUT_S = 15


def wait_ready(server, label: str) -> None:
    """Waits for the glamour-loop server to print its ready line, which it
    does once it is bound and listening, so no client of the batch starts
    against a server that isn't there yet. A server that never gets ready
    is the stage failing: StageError, never the candidate's."""
    deadline = time.monotonic() + READY_TIMEOUT_S
    while True:
        out = server.logs(stdout=True, stderr=False) or b""
        server.reload()
        # A ready line counts only from a server still running now: the
        # logs keep the line of one that has since exited.
        if server.status == "running" and any(l.startswith(b"ready ") for l in out.splitlines()):
            return
        if server.status not in ("created", "running") or time.monotonic() >= deadline:
            err = server.logs(stdout=False, stderr=True) or b""
            raise StageError(f"{label}: the server never got ready ({server.status}): "
                             f"{err.decode('utf-8', 'replace').strip()[-500:]}")
        time.sleep(0.1)


def wait_filtering(middlebox) -> None:
    """Waits for OpenGFW to install its NFQUEUE rule, which it does once it
    is filtering, so no control runs through a middlebox still starting up:
    an unfiltered negative control would void a sound batch. A middlebox
    that exits, or never filters, is the stage failing: StageError."""
    deadline = time.monotonic() + READY_TIMEOUT_S
    while True:
        middlebox.reload()
        if middlebox.status not in ("created", "running"):
            err = middlebox.logs(stdout=True, stderr=True) or b""
            raise StageError(f"the middlebox exited ({middlebox.status}): "
                             f"{err.decode('utf-8', 'replace').strip()[-500:]}")
        if middlebox.status == "running":
            rc, _ = middlebox.exec_run(["sh", "-c", "iptables-save | grep -q NFQUEUE"])
            if rc == 0:
                return
        if time.monotonic() >= deadline:
            raise StageError("the middlebox never started filtering")
        time.sleep(0.1)


def success_rate(runs: List[dict], k: int) -> float:
    """Runs that came back byte for byte over the runs asked for: a run
    that never reported counts as a failure."""
    if k <= 0:
        return 0.0
    ok = sum(1 for r in runs if r.get("stage") == "done" and r.get("byte_exact"))
    return min(ok, k) / k


def run_batch(
    specs: List[Tuple[str, bytes]],
    images: Dict[str, str],
    config_dir: str,
    forbidden_domain: str,
    runs: int,
    transfer_bytes: int,
    run_timeout_s: int,
    proceed: Optional[Callable[[str, dict], bool]] = None,
    client=None,
) -> Dict[str, dict]:
    """Runs each (label, spec) through one OpenGFW middlebox, in order, runs
    times each, each with its own server and client. The controls and the
    candidate of one batch thus share the path. Containers start from the
    image IDs in images (by tag), and the middlebox mounts config_dir,
    both from the run's snapshot. After each spec, proceed(label, result)
    may stop the batch by returning False. Returns each run spec's per-run
    results and success rate; raises StageError when docker fails."""
    import docker

    try:
        client = client or docker.from_env()
    except Exception as e:
        raise StageError(f"docker: {e}") from e

    uid = uuid.uuid4().hex[:12]
    containers = []
    out = {}
    try:
        middlebox = client.containers.run(
            images[OPENGFW_IMAGE],
            name=f"qg-middlebox-{uid}",
            command=[
                "sh",
                "-c",
                "iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE && "
                "iptables -A OUTPUT -p icmp --icmp-type redirect -j DROP && "
                "exec opengfw -c /etc/opengfw/config.toml /etc/opengfw/rules.yaml",
            ],
            detach=True,
            cap_add=["NET_ADMIN", "SYS_ADMIN"],
            sysctls={
                "net.ipv4.ip_forward": "1",
            },
            volumes={os.path.abspath(config_dir): {"bind": "/etc/opengfw", "mode": "ro"}},
            network_mode="bridge",
            labels={"org.circumvolve.quic-glamour": "middlebox"},
        )
        containers.append(middlebox)
        wait_filtering(middlebox)
        mb_ip = _ip(middlebox)

        for i, (label, spec) in enumerate(specs):
            archive = _tar({"spec.json": spec})
            server = client.containers.create(
                images[HARNESS_IMAGE],
                name=f"qg-server-{uid}-{i}",
                command=["glamour-loop", "server", "--spec", "/spec.json",
                         "--listen", f"0.0.0.0:{SERVER_PORT}", "--sni", forbidden_domain],
                network_mode="bridge",
                labels={"org.circumvolve.quic-glamour": "server"},
            )
            containers.append(server)
            server.put_archive("/", archive)
            server.start()
            wait_ready(server, label)
            srv_ip = _ip(server)

            cl = client.containers.create(
                images[HARNESS_IMAGE],
                name=f"qg-client-{uid}-{i}",
                command=[
                    "sh",
                    "-c",
                    f"ip route add {srv_ip}/32 via {mb_ip} && "
                    f"exec glamour-loop client --spec /spec.json --server {srv_ip}:{SERVER_PORT} "
                    f"--sni {forbidden_domain} --runs {runs} --bytes {transfer_bytes} --timeout {run_timeout_s}s",
                ],
                cap_add=["NET_ADMIN"],
                sysctls={"net.ipv4.conf.all.accept_redirects": "0"},
                network_mode="bridge",
                labels={"org.circumvolve.quic-glamour": "client"},
            )
            containers.append(cl)
            cl.put_archive("/", archive)
            cl.start()
            status = cl.wait(timeout=runs * (run_timeout_s + 5) + 30)
            stdout = cl.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
            stderr = cl.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")
            results = parse_runs(stdout)
            code = status.get("StatusCode")
            # glamour-loop client exits 0, or 1 when a run failed; anything
            # else, a missing trial, or a server or middlebox that died, is
            # the stage failing, never the spec.
            if code not in (0, 1) or len(results) != runs:
                raise StageError(f"{label}: the client exited {code} after {len(results)} of {runs} runs: "
                                 f"{stderr.strip()[-2000:]}")
            for c, role in ((server, "server"), (middlebox, "middlebox")):
                c.reload()
                if c.status != "running":
                    raise StageError(f"{label}: the {role} container stopped ({c.status})")
            out[label] = {"runs": results, "success_rate": success_rate(results, runs), "stderr": stderr[-2000:]}
            if proceed is not None and not proceed(label, out[label]):
                break
        return out
    except StageError:
        raise
    except Exception as e:
        raise StageError(f"docker: {e}") from e
    finally:
        for c in reversed(containers):
            try:
                c.remove(force=True)
            except Exception as e:
                logger.warning("removing %s: %s", getattr(c, "name", c), e)
