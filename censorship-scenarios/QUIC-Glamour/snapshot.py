"""A run's snapshot: everything a score depends on, frozen at run start.

A run evaluates only from its own snapshot, so nothing in the checkout or
on the docker host can change under it, and its result cache needs no
tool identities in its keys: a result holds for the run it was made in,
and a new run scores every candidate again.

<run_dir>/snapshot/
  settings.json        the run's scenario_config, its only settings
  bin/glamour          the glamour CLI the run compiles with
  bin/glamour-loop     the harness the run's loopback stage runs
  scenario.json        the scenario's base
  positive_control.json  the known-good spec's bytes, markers stripped
  opengfw/             OpenGFW's TOML config and its rules for the domain
  manifest.json        the SHA-256 of every file, and the image IDs
  baseline.json        the empty spec's loopback wire bytes, measured once

The snapshot is built in a temporary directory, image IDs included for an
OpenGFW run, and renamed into place with its manifest complete, under a
lock on <run_dir>/snapshot.lock: an interrupted build publishes nothing,
and parallel evaluations at run start create one snapshot. The baseline
is measured on first use, once, under the same lock.
"""

import fcntl
import hashlib
import json
import os
import shutil
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Callable, Dict

import glamour_spec as gs
import opengfw

HERE = os.path.dirname(os.path.abspath(__file__))


class RunExists(Exception):
    """A new run's directory already holds a run."""


class NoRun(Exception):
    """There is no snapshot where a run should be."""


def run_dir(s) -> str:
    """The run's directory: run_dir from its config, else runs/<run_id>."""
    return os.path.abspath(s.path(s.run_dir) if s.run_dir else os.path.join(HERE, "runs", s.run_id))


@contextmanager
def _locked(directory: str):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "snapshot.lock"), "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_json(path: str, value) -> None:
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


class Snapshot:
    def __init__(self, directory: str):
        from evaluator import settings_from_dict

        self.run_dir = directory = os.path.abspath(directory)
        self.dir = os.path.join(directory, "snapshot")
        if not os.path.exists(os.path.join(self.dir, "manifest.json")):
            raise NoRun(f"no run snapshot in {directory}")
        with open(os.path.join(self.dir, "settings.json"), encoding="utf-8") as f:
            self.settings = settings_from_dict(json.load(f))
        self.glamour = os.path.join(self.dir, "bin", "glamour")
        self.harness = os.path.join(self.dir, "bin", "glamour-loop")
        self.opengfw_config = os.path.join(self.dir, "opengfw")
        with open(os.path.join(self.dir, "scenario.json"), encoding="utf-8") as f:
            self.base = json.load(f)
        with open(os.path.join(self.dir, "positive_control.json"), "rb") as f:
            self.positive = f.read()

    def manifest(self) -> dict:
        with open(os.path.join(self.dir, "manifest.json"), encoding="utf-8") as f:
            return json.load(f)

    def cache(self) -> gs.ResultCache:
        return gs.ResultCache(os.path.join(self.run_dir, "cache"), self.settings.vantage)

    def images(self) -> Dict[str, str]:
        """The image IDs the run froze; a loopback run froze none."""
        ids = self.manifest()["images"]
        if not ids:
            raise opengfw.StageError("this run froze no docker images")
        return ids

    def baseline(self, measure: Callable[[], dict]) -> float:
        """The empty spec's wire bytes for the run: measured by measure()
        the first time, under the run's lock, and the same for every
        evaluation after."""
        path = os.path.join(self.dir, "baseline.json")
        with _locked(self.run_dir):
            if not os.path.exists(path):
                _write_json(path, measure())
        with open(path, encoding="utf-8") as f:
            return json.load(f)["wire_bytes"]


def _build(dst: str, s, freeze_images: bool) -> None:
    os.makedirs(os.path.join(dst, "bin"))
    for src, name in ((s.glamour_bin, "glamour"), (s.harness_bin, "glamour-loop")):
        shutil.copy2(s.path(src), os.path.join(dst, "bin", name))
        os.chmod(os.path.join(dst, "bin", name), 0o755)
    shutil.copyfile(os.path.join(HERE, "scenarios", s.scenario + ".json"), os.path.join(dst, "scenario.json"))
    with open(s.path(s.positive_control), encoding="utf-8") as f:
        positive = gs.strip_markers(f.read()).encode()
    with open(os.path.join(dst, "positive_control.json"), "wb") as f:
        f.write(positive)
    opengfw.render_config(os.path.join(dst, "opengfw"), s.forbidden_domain)
    _write_json(os.path.join(dst, "settings.json"), asdict(s))
    images = None
    if freeze_images:
        # The harness image must be built from this Dockerfile and hold
        # this glamour-loop's linux build, the copies kept here, and
        # OpenGFW's be built from its Dockerfile.
        if not os.path.exists(opengfw.HARNESS_BINARY):
            raise opengfw.StageError("no linux glamour-loop in evaluator_setup/harness; run build.sh")
        shutil.copy2(opengfw.HARNESS_BINARY, os.path.join(dst, "bin", "glamour-loop-linux"))
        shutil.copy2(opengfw.HARNESS_DOCKERFILE, os.path.join(dst, "Dockerfile.harness"))
        # A missing harness image is built from these copies, not the
        # checkout, so it holds what the label hashes.
        build = os.path.join(dst, "harness-build")
        os.makedirs(build)
        shutil.copy2(os.path.join(dst, "Dockerfile.harness"), os.path.join(build, "Dockerfile.harness"))
        shutil.copy2(os.path.join(dst, "bin", "glamour-loop-linux"), os.path.join(build, "glamour-loop"))
        images = opengfw.image_ids({
            opengfw.HARNESS_IMAGE: opengfw.harness_source(os.path.join(dst, "Dockerfile.harness"),
                                                          os.path.join(dst, "bin", "glamour-loop-linux")),
            opengfw.OPENGFW_IMAGE: _sha256(opengfw.OPENGFW_DOCKERFILE),
        }, harness_context=build)
    files = {}
    for root, _, names in os.walk(dst):
        for n in names:
            p = os.path.join(root, n)
            files[os.path.relpath(p, dst)] = _sha256(p)
    _write_json(os.path.join(dst, "manifest.json"), {
        "id": uuid.uuid4().hex,
        "created": datetime.now(timezone.utc).isoformat(),
        "files": files,
        "images": images,
    })


def _publish(directory: str, s, freeze_images: bool) -> None:
    tmp = tempfile.mkdtemp(dir=directory, prefix=".snapshot-")
    try:
        _build(tmp, s, freeze_images)
        os.rename(tmp, os.path.join(directory, "snapshot"))
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def create(s, freeze_images: bool) -> Snapshot:
    """Freezes a new run's snapshot from the checkout and settings s; an
    OpenGFW run freezes its image IDs too. Refuses a directory that already
    holds a run."""
    directory = run_dir(s)
    with _locked(directory):
        if os.path.exists(os.path.join(directory, "snapshot")):
            raise RunExists(f"{directory} already holds a run")
        _publish(directory, s, freeze_images)
    return Snapshot(directory)


def ensure(s) -> Snapshot:
    """The run's snapshot, created from settings s if the run has none yet,
    freezing image IDs for an OpenGFW run. Its settings are the run's from
    then on, whatever s says later."""
    directory = run_dir(s)
    with _locked(directory):
        if not os.path.exists(os.path.join(directory, "snapshot", "manifest.json")):
            _publish(directory, s, s.fitness == "opengfw")
    return Snapshot(directory)


def open_run(directory: str) -> Snapshot:
    """The snapshot of the run in directory, which must exist."""
    return Snapshot(directory)
