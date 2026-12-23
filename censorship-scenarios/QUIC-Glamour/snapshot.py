"""A run's snapshot: everything a score depends on, frozen at run start.

A run evaluates only from its own snapshot, so nothing in the checkout or
on the docker host can change under it, and its result cache needs no
tool identities in its keys: a result holds for the run it was made in,
and a new run scores every candidate again.

<run_dir>/snapshot/
  settings.json        the run's scenario_config, its only settings, the
                       ladder's enabled rungs among them
  bin/glamour          the glamour CLI the run compiles with
  bin/<harness>        the run's harness (harnesses.py), glamour-loop or
                       glamour-eval, for the loopback stage
  bin/<harness>-linux  the same harness in the ladder's image
  scenario.json        the scenario's base
  rungs/<rung>.py      each enabled CensorLab rung's script, rendered with
                       the run's domain and onset
  opengfw/             OpenGFW's TOML config and its rules for the domain,
                       when the opengfw rung is enabled
  manifest.json        the run's harness, which must be the settings', the
                       SHA-256 of every file, each rung's backend and
                       script hash, and the image IDs
  baseline.json        the empty spec's loopback wire bytes, measured once
  live/                a live run's hosts file (hosts.yaml), framing
                       builtin for the passing control (positive.json), and
                       the harness for the vantage points and the test
                       server (<harness>)

The snapshot is built in a temporary directory, image IDs included for a
ladder run, and renamed into place with its manifest complete, under a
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
import harnesses
import ladder
import middlebox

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
            raw = json.load(f)
        try:
            # A live run whose frozen harness isn't the live one is refused
            # here too, whatever its config said.
            self.settings = settings_from_dict(raw)
        except ValueError as e:
            raise NoRun(f"the run in {directory} can't be used: {e}") from e
        self.harness_name = self.settings.harness
        # A run made before the harness was a setting is glamour-loop's.
        froze = self.manifest().get("harness", harnesses.GLAMOUR_LOOP.name)
        if froze != self.harness_name:
            raise NoRun(f"the run in {directory} froze {froze}, but its settings say {self.harness_name}: one run "
                        "uses one harness")
        self.glamour = os.path.join(self.dir, "bin", "glamour")
        self.harness = os.path.join(self.dir, "bin", self.harness_name)
        self.opengfw_config = os.path.join(self.dir, "opengfw")
        self.rungs_dir = os.path.join(self.dir, "rungs")
        with open(os.path.join(self.dir, "scenario.json"), encoding="utf-8") as f:
            self.base = json.load(f)

    def live_file(self, name: str) -> str:
        return os.path.join(self.dir, "live", name)

    def manifest(self) -> dict:
        with open(os.path.join(self.dir, "manifest.json"), encoding="utf-8") as f:
            return json.load(f)

    def cache(self) -> gs.ResultCache:
        return gs.ResultCache(os.path.join(self.run_dir, "cache"), self.settings.vantage)

    def images(self) -> Dict[str, str]:
        """The image IDs the run froze; a loopback run froze none."""
        ids = self.manifest()["images"]
        if not ids:
            raise middlebox.StageError("this run froze no docker images")
        return ids

    def rungs(self) -> list:
        """The rungs the run enabled when it started, in ladder order."""
        return list(self.manifest().get("rungs", {}).get("enabled", []))

    def backend(self, name: str):
        """The rung's middlebox and the snapshot directory it mounts,
        after checking the rung's frozen script against its pinned hash."""
        rung = ladder.RUNGS[name]
        if rung.backend == "opengfw":
            return middlebox.opengfw_backend(), self.opengfw_config
        pinned = self.manifest()["rungs"]["scripts"].get(name)
        try:
            got = _sha256(os.path.join(self.rungs_dir, rung.script))
        except OSError as e:
            raise middlebox.StageError(f"rung {name}'s frozen script can't be read: {e}") from e
        if pinned is None or got != pinned:
            raise middlebox.StageError(f"rung {name}'s script differs from the one its run pinned")
        return middlebox.censorlab_backend(rung.script), self.rungs_dir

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
    h = harnesses.get(s.harness)
    if not os.path.exists(s.harness_path()):
        raise NoRun(f"no {h.name} at {s.harness_path()}; run build.sh")
    for src, name in ((s.path(s.glamour_bin), "glamour"), (s.harness_path(), h.name)):
        shutil.copy2(src, os.path.join(dst, "bin", name))
        os.chmod(os.path.join(dst, "bin", name), 0o755)
    _is_harness(h, os.path.join(dst, "bin", h.name))
    shutil.copyfile(os.path.join(HERE, "scenarios", s.scenario + ".json"), os.path.join(dst, "scenario.json"))
    # Only a ladder or live run has rungs; a loopback run freezes none.
    enabled = [ladder.RUNGS[n] for n in s.rungs] if s.fitness in ("ladder", "live") else []
    scripts = {}
    for rung in enabled:
        if rung.backend == "opengfw":
            middlebox.render_config(os.path.join(dst, "opengfw"), s.forbidden_domain)
            continue
        path = os.path.join(dst, "rungs", rung.script)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(ladder.render_script(rung, s.forbidden_domain))
        scripts[rung.name] = _sha256(path)
    if s.fitness == "live":
        _freeze_live(dst, s)
    _write_json(os.path.join(dst, "settings.json"), asdict(s))
    images = None
    if freeze_images:
        # The harness image must be built from this Dockerfile and hold
        # this harness's linux build, the copies kept here; OpenGFW's
        # from its Dockerfile, and CensorLab's from the pinned commit.
        built, linux = middlebox.harness_binary(h), os.path.join(dst, "bin", h.name + "-linux")
        if not os.path.exists(built):
            raise middlebox.StageError(f"no linux {h.name} in evaluator_setup/harness; run build.sh")
        shutil.copy2(built, linux)
        _is_harness(h, linux)
        shutil.copy2(middlebox.HARNESS_DOCKERFILE, os.path.join(dst, "Dockerfile.harness"))
        # A missing harness image is built from these copies, not the
        # checkout, so it holds what the label hashes.
        build = os.path.join(dst, "harness-build")
        os.makedirs(build)
        shutil.copy2(os.path.join(dst, "Dockerfile.harness"), os.path.join(build, "Dockerfile.harness"))
        shutil.copy2(linux, os.path.join(build, h.name))
        sources = {h.image: middlebox.harness_source(os.path.join(dst, "Dockerfile.harness"), linux)}
        if any(r.backend == "opengfw" for r in enabled):
            sources[middlebox.OPENGFW_IMAGE] = _sha256(middlebox.OPENGFW_DOCKERFILE)
        if any(r.backend == "censorlab" for r in enabled):
            sources[middlebox.CENSORLAB_IMAGE] = middlebox.CENSORLAB_SOURCE
        images = middlebox.image_ids(sources, harness_context=build)
    files = {}
    for root, _, names in os.walk(dst):
        for n in names:
            p = os.path.join(root, n)
            files[os.path.relpath(p, dst)] = _sha256(p)
    _write_json(os.path.join(dst, "manifest.json"), {
        "id": uuid.uuid4().hex,
        "created": datetime.now(timezone.utc).isoformat(),
        "harness": h.name,
        "files": files,
        "images": images,
        "rungs": {
            "enabled": [r.name for r in enabled],
            "backends": {r.name: r.backend for r in enabled},
            "scripts": scripts,
            "censorlab": middlebox.CENSORLAB_SOURCE if scripts else None,
        },
    })


def _is_harness(h: harnesses.Harness, path: str) -> None:
    try:
        harnesses.check_binary(h, path)
    except ValueError as e:
        raise NoRun(str(e)) from e


def _freeze_live(dst: str, s) -> None:
    """A live run's hosts file, its passing control, which its harness must
    run, and its remote harness, copied so nothing outside the run changes
    under it."""
    import glob

    import evaluator
    import live

    h = harnesses.get(s.harness)

    ls = live.live_settings(s.live)
    d = os.path.join(dst, "live")
    os.makedirs(d)
    hosts = s.path(ls.hosts_file)
    if not os.path.exists(hosts):
        raise NoRun(f"a live run needs its hosts file {hosts} (see live-hosts.example.yaml)")
    shutil.copyfile(hosts, os.path.join(d, "hosts.yaml"))
    seeds = sorted(glob.glob(os.path.join(HERE, "seeds", ls.positive_control, "*.json")))
    if len(seeds) != 1:
        raise NoRun(f"the passing control {ls.positive_control!r} must name one framing builtin's seed")
    with open(seeds[0], encoding="utf-8") as f:
        text = f.read()
    if not gs.load_candidate(text).get("framing"):
        raise NoRun(f"the passing control {ls.positive_control!r} isn't a framing spec (§19.4)")
    positive = gs.strip_markers(text)
    # A control that can't pass with no censor would void every batch, in
    # country.
    why = evaluator.why_not_run(s, os.path.join(dst, "bin", h.name), positive.encode(), must_pass=True)
    if why:
        raise NoRun(f"the passing control {ls.positive_control!r} can't run on {h.name}: {why}")
    with open(os.path.join(d, "positive.json"), "w", encoding="utf-8") as f:
        f.write(positive)
    remote = s.path(ls.remote_bin or h.remote_bin)
    if not os.path.exists(remote):
        raise NoRun(f"no remote {h.name} at {remote}; run build.sh")
    size = os.path.getsize(remote)
    if size > h.max_remote_bytes:
        raise NoRun(f"{remote} is {size} bytes, over the {h.max_remote_bytes} a live run's deadlines allow for "
                    f"deploying {h.name} (harnesses.py)")
    shutil.copy2(remote, os.path.join(d, h.name))
    _is_harness(h, os.path.join(d, h.name))


def _publish(directory: str, s, freeze_images: bool) -> None:
    tmp = tempfile.mkdtemp(dir=directory, prefix=".snapshot-")
    try:
        _build(tmp, s, freeze_images)
        os.rename(tmp, os.path.join(directory, "snapshot"))
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def create(s, freeze_images: bool) -> Snapshot:
    """Freezes a new run's snapshot from the checkout and settings s; a
    ladder run freezes its image IDs too. Refuses a directory that already
    holds a run."""
    directory = run_dir(s)
    with _locked(directory):
        if os.path.exists(os.path.join(directory, "snapshot")):
            raise RunExists(f"{directory} already holds a run")
        _publish(directory, s, freeze_images)
    return Snapshot(directory)


def ensure(s) -> Snapshot:
    """The run's snapshot, created from settings s if the run has none yet,
    freezing image IDs for a ladder run. Its settings are the run's from
    then on, whatever s says later."""
    directory = run_dir(s)
    with _locked(directory):
        if not os.path.exists(os.path.join(directory, "snapshot", "manifest.json")):
            _publish(directory, s, s.fitness in ("ladder", "live"))
    return Snapshot(directory)


def open_run(directory: str) -> Snapshot:
    """The snapshot of the run in directory, which must exist."""
    return Snapshot(directory)
