"""A run's snapshot: everything a score depends on, frozen at run start.

A run evaluates only from its own snapshot, so nothing in the checkout or
on the docker host can change under it, and its result cache needs no
tool identities in its keys: a result holds for the run it was made in,
and a new run scores every candidate again.

<run_dir>/snapshot/
  settings.json        the run's scenario_config
  bin/glamour          the glamour CLI the run compiles with
  bin/glamour-loop     the harness the run's loopback stage runs
  scenario.json        the scenario's base
  positive_control.json  the known-good spec's bytes, markers stripped
  opengfw/             OpenGFW's TOML config and its rules for the domain
  images.json          the OpenGFW and harness image IDs, by tag
  manifest.json        the SHA-256 of every file, and the image IDs

images.json is frozen apart, on the first OpenGFW batch unless
run_search.py froze it at start, so a run of the loopback stage needs no
docker. Both steps run under a lock on <run_dir>/snapshot.lock, so
parallel evaluations at run start create one snapshot.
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
from typing import Dict

import glamour_spec as gs
import opengfw

HERE = os.path.dirname(os.path.abspath(__file__))


def run_dir(s) -> str:
    """The run's directory: run_dir from its config, else runs/<run_id>."""
    return s.path(s.run_dir) if s.run_dir else os.path.join(HERE, "runs", s.run_id)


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


class Snapshot:
    def __init__(self, directory: str, settings):
        self.run_dir = directory
        self.dir = os.path.join(directory, "snapshot")
        self.settings = settings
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
        """The run's image IDs, resolved from their tags once per run."""
        path = os.path.join(self.dir, "images.json")
        with _locked(self.run_dir):
            if not os.path.exists(path):
                ids = opengfw.image_ids()
                _write_json(path, ids)
                m = self.manifest()
                m["images"] = ids
                _write_json(os.path.join(self.dir, "manifest.json"), m)
        with open(path, encoding="utf-8") as f:
            return json.load(f)


def _write_json(path: str, value) -> None:
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def _build(dst: str, s) -> None:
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
    files = {}
    for root, _, names in os.walk(dst):
        for n in names:
            p = os.path.join(root, n)
            files[os.path.relpath(p, dst)] = _sha256(p)
    _write_json(os.path.join(dst, "manifest.json"), {
        "id": uuid.uuid4().hex,
        "created": datetime.now(timezone.utc).isoformat(),
        "files": files,
        "images": None,
    })


def ensure(s, freeze_images: bool = False) -> Snapshot:
    """The run's snapshot, created from the checkout and settings s if the
    run has none yet. Its settings are the run's from then on, whatever the
    config file says later."""
    from evaluator import settings_from_dict

    directory = run_dir(s)
    with _locked(directory):
        snap_dir = os.path.join(directory, "snapshot")
        if not os.path.exists(os.path.join(snap_dir, "manifest.json")):
            tmp = tempfile.mkdtemp(dir=directory, prefix=".snapshot-")
            try:
                _build(tmp, s)
                os.rename(tmp, snap_dir)
            except BaseException:
                shutil.rmtree(tmp, ignore_errors=True)
                raise
    with open(os.path.join(directory, "snapshot", "settings.json"), encoding="utf-8") as f:
        frozen = settings_from_dict(json.load(f))
    snap = Snapshot(directory, frozen)
    if freeze_images:
        snap.images()
    return snap
