import glob
import hashlib
import json
import os
import shlex
import subprocess
import sys
from types import SimpleNamespace
from unittest import mock

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import evaluator  # noqa: E402
import families  # noqa: E402
import glamour_spec as gs  # noqa: E402
import make_config  # noqa: E402
import opengfw  # noqa: E402
import snapshot  # noqa: E402

GLAMOUR = os.path.join(HERE, "bin", "glamour")
LOOP = os.path.join(HERE, "bin", "glamour-loop")
built = pytest.mark.skipif(not (os.path.exists(GLAMOUR) and os.path.exists(LOOP)), reason="run build.sh first")

RULES = [{"on": {"unit": "quic.initial", "dir": "out"}, "do": [{"tamper": {"field": "header.reserved_bits", "value": 3}}]}]


# Marker stripping and the candidate format.

def test_strip_markers_drops_only_marker_lines():
    text = '{\n# EVOLVE-BLOCK-START\n  "rules": [],\n  "x": "# EVOLVE-BLOCK-START inside"\n  # EVOLVE-BLOCK-END  \n}'
    assert gs.strip_markers(text) == '{\n  "rules": [],\n  "x": "# EVOLVE-BLOCK-START inside"\n}'


def test_format_candidate_round_trips():
    base = {"shaping": 1, "transport": {"tls": {"sni": "none"}}}
    text = gs.format_candidate(base, RULES + RULES, defs={"d": {"do": [{"drop": {}}]}}, name="n")
    lines = text.splitlines()
    assert lines.count(gs.MARKER_START) == 1 and lines.count(gs.MARKER_END) == 1
    inside = lines[lines.index(gs.MARKER_START) + 1:lines.index(gs.MARKER_END)]
    assert any('"rules": [' in l for l in inside) and any('"defs"' in l for l in inside)
    assert not any('"transport"' in l for l in inside)
    assert any(l.strip() == '{"tamper": {"field": "header.reserved_bits", "value": 3}}' for l in inside)
    spec = gs.load_candidate(text)
    assert spec == {"shaping": 1, "name": "n", "transport": base["transport"], "defs": {"d": {"do": [{"drop": {}}]}}, "rules": RULES + RULES}


def test_format_candidate_empty_rules():
    spec = gs.load_candidate(gs.format_candidate({"shaping": 1}, []))
    assert spec == {"shaping": 1, "rules": []}


def test_load_candidate_errors():
    with pytest.raises(gs.CandidateError, match="not JSON"):
        gs.load_candidate('{\n# EVOLVE-BLOCK-START\n "rules": [,]\n# EVOLVE-BLOCK-END\n}')
    with pytest.raises(gs.CandidateError, match="object"):
        gs.load_candidate("[1]")


# The base check.

def test_check_base():
    base = {"shaping": 1, "transport": {"tls": {"sni": "none"}}}
    assert gs.check_base({**base, "rules": RULES, "defs": {}, "name": "x"}, base) is None
    why = gs.check_base({"shaping": 1, "transport": {"tls": {"sni": "keep"}}, "framing": {}, "rules": RULES}, base)
    assert "framing was added" in why and "transport was changed" in why
    assert "key was removed" in gs.check_base({"shaping": 1}, {"shaping": 1, "key": {"kdf": "raw"}})
    assert gs.check_base({"shaping": 2}, {"shaping": 1}) is not None


def test_every_seed_matches_its_base():
    for path in glob.glob(os.path.join(HERE, "seeds", "*", "*.json")):
        with open(os.path.join(HERE, "scenarios", os.path.basename(os.path.dirname(path)) + ".json")) as f:
            base = json.load(f)
        with open(path) as f:
            assert gs.check_base(gs.load_candidate(f.read()), base) is None, path


# Compile results.

def test_parse_check_ok():
    line = json.dumps({"spec": "s", "ok": True, "class": "engine", "outer": "quic", "max_overhead": 0, "level": 4,
                       "uses": ["quic.initial", "tamper"], "hash": "a" * 64, "content_hash": "b" * 64,
                       "notes": ["n"], "warnings": []})
    r = gs.parse_check(line + "\n", 0)
    assert r.ok and r.cls == "engine" and r.level == 4 and r.uses == ["quic.initial", "tamper"]
    assert r.content_hash == "b" * 64 and r.notes == ["n"]


def test_parse_check_failures():
    r = gs.parse_check(json.dumps({"spec": "s", "ok": False, "error": "s: level 5 is above --max-level 4"}), 1)
    assert not r.ok and "above --max-level" in r.error
    r = gs.parse_check("", 2, "usage: glamour ...")
    assert not r.ok and "usage" in r.error
    r = gs.parse_check("not json", 1)
    assert not r.ok and "not json" in r.error
    # An ok object with a failing exit still fails.
    assert not gs.parse_check(json.dumps({"ok": True}), 1).ok
    # Two specs' objects aren't one spec's result.
    two = json.dumps({"ok": True}) + "\n" + json.dumps({"ok": True}) + "\n"
    assert not gs.parse_check(two, 0).ok


# The family mapping.

def test_family_of():
    assert families.family_of([]) == (0, [])
    assert families.family_name(families.family_of(["quic.datagram", "drop"])[0]) == "datagram_flow"
    assert families.family_name(families.family_of(["quic.initial", "split", "tls.sni.middle", "crypto", "insert"])[0]) == "engine_decoy"
    assert families.family_name(families.family_of(["quic.initial", "insert", "low_decoy_offset", "crypto"])[0]) == "low_decoy"
    assert families.family_of(["quic.datagram", "warp_drive"]) == (families.UNKNOWN, ["warp_drive"])


def test_family_table_is_fixed():
    names = [n for n, _ in families.FAMILIES]
    assert len(set(names)) == len(names) == families.NUM_FAMILIES
    entries = [e for _, es in families.FAMILIES for e in es]
    assert len(set(entries)) == len(entries), "an entry in two families"
    assert names[0] == "unshaped" and names[-1] == "unknown"


FORK_OPENEVOLVE = os.path.abspath(os.path.join(HERE, "..", "..", "openevolve"))


def in_fork_openevolve(code: str) -> None:
    """Runs code in a fresh interpreter with the fork's own OpenEvolve, the
    one the launcher runs, first on sys.path, so no OpenEvolve imported or
    installed elsewhere can stand in; fails if code fails or if another
    OpenEvolve was loaded."""
    prelude = (f"import sys, os\nsys.path.insert(0, {FORK_OPENEVOLVE!r})\nimport openevolve\n"
               f"assert os.path.realpath(openevolve.__file__).startswith(os.path.realpath({FORK_OPENEVOLVE!r}) + os.sep), "
               "openevolve.__file__\n")
    p = subprocess.run([sys.executable, "-c", prelude + code], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


def test_config_bins_family_by_its_index():
    in_fork_openevolve(
        "from openevolve.config import load_config\n"
        f"cfg = load_config({os.path.join(HERE, 'config.yaml')!r})\n"
        "assert cfg.database.feature_dimensions == ['success_rate', 'family'], cfg.database.feature_dimensions\n"
        f"assert cfg.database.feature_bins['family'] == {families.NUM_FAMILIES}\n"
        f"assert cfg.database.feature_bounds['family'] == [0, {families.NUM_FAMILIES}]\n"
        "assert cfg.database.feature_bounds['success_rate'] == [0, 1]\n")


@built
def test_family_table_covers_vocab():
    # Every entry the newest vocabulary has is classified, so no spec lands
    # in unknown, and the table names no entry the vocabulary lacks.
    out = subprocess.run([GLAMOUR, "vocab"], capture_output=True, text=True, check=True).stdout
    names = {e["name"] for e in json.loads(out)["x-glamour"]["entries"]}
    assert names, "no entries in the schema"
    assert sorted(names - set(families.FAMILY_OF)) == []
    assert sorted(set(families.FAMILY_OF) - names) == []


IMAGES = {"quic-glamour-opengfw:latest": "sha256:aaa", "quic-glamour-harness:latest": "sha256:bbb"}


@pytest.fixture(autouse=True)
def fake_images(request, tmp_path_factory):
    """Image IDs without docker, and a linux glamour-loop to freeze, except
    where those themselves are tested."""
    if request.node.name in ("test_opengfw_in_docker",) or request.node.name.startswith("test_image_ids"):
        yield
        return
    linux = tmp_path_factory.mktemp("harness") / "glamour-loop"
    linux.write_bytes(b"glamour-loop for linux")
    with mock.patch.object(opengfw, "image_ids", return_value=dict(IMAGES)) as m, \
            mock.patch.object(opengfw, "HARNESS_BINARY", str(linux)):
        yield m


def settings(tmp_path, run="run", **kw):
    """Settings for a run in tmp_path/run, whose checkout binaries are files
    with fixed contents in tmp_path."""
    for name in ("glamour", "loop"):
        p = tmp_path / name
        if not p.exists():
            p.write_bytes(name.encode())
    s = evaluator.Settings(run_dir=str(tmp_path / run), run_id=run,
                           glamour_bin=str(tmp_path / "glamour"), harness_bin=str(tmp_path / "loop"))
    for k, v in kw.items():
        setattr(s, k, v)
    return s


# The run's snapshot.

def test_snapshot_freezes_the_run(tmp_path, fake_images):
    s = settings(tmp_path, scenario="punycode-hex")
    snap = snapshot.ensure(s)
    assert snap.dir == str(tmp_path / "run" / "snapshot")
    with open(snap.glamour, "rb") as f:
        assert f.read() == b"glamour"
    with open(snap.harness, "rb") as f:
        assert f.read() == b"loop"
    assert os.access(snap.glamour, os.X_OK) and os.access(snap.harness, os.X_OK)
    assert snap.base == {"shaping": 1, "transport": {"tls": {"sni": "punycode_hex"}}}
    assert json.loads(snap.positive)["framing"] and gs.MARKER_START.encode() not in snap.positive
    with open(os.path.join(snap.opengfw_config, "rules.yaml")) as f:
        assert '"blocked.example"' in f.read()
    assert os.path.exists(os.path.join(snap.opengfw_config, "config.toml"))
    m = snap.manifest()
    assert m["images"] == IMAGES
    for rel in ("bin/glamour", "bin/glamour-loop", "scenario.json", "positive_control.json",
                "opengfw/rules.yaml", "opengfw/config.toml", "settings.json"):
        with open(os.path.join(snap.dir, rel), "rb") as f:
            assert m["files"][rel] == hashlib.sha256(f.read()).hexdigest(), rel
    assert snap.settings.scenario == "punycode-hex" and snap.settings.run_dir == str(tmp_path / "run")
    # A missing harness image would be built from the snapshot's own copies:
    # its build context, assembled before the snapshot's rename, holds them.
    build = fake_images.call_args.kwargs["harness_context"]
    assert os.path.basename(build) == "harness-build"
    kept = os.path.join(snap.dir, "harness-build")
    for name, copy in (("Dockerfile.harness", "Dockerfile.harness"), ("glamour-loop", "bin/glamour-loop-linux")):
        with open(os.path.join(kept, name), "rb") as f, open(os.path.join(snap.dir, copy), "rb") as g:
            assert f.read() == g.read(), name


def test_checkout_changes_dont_reach_a_running_run(tmp_path, fake_images):
    """A changed rule file, binary, control, scenario or setting, or a
    retagged image, in the checkout during a run: the run still evaluates
    from its snapshot."""
    pc = tmp_path / "pc.json"
    with open(os.path.join(HERE, evaluator.Settings().positive_control)) as f:
        pc.write_text(f.read())
    rules_dir = tmp_path / "opengfw"
    (rules_dir / "config").mkdir(parents=True)
    for n in ("rules.yaml", "config.toml"):
        with open(os.path.join(opengfw.OPENGFW_SETUP, "config", n)) as f:
            (rules_dir / "config" / n).write_text(f.read())
    with mock.patch.object(opengfw, "OPENGFW_SETUP", str(rules_dir)):
        first = snapshot.ensure(settings(tmp_path, positive_control=str(pc)))
        before = {rel: h for rel, h in first.manifest()["files"].items()}
        first_images = first.images()

        (rules_dir / "config" / "rules.yaml").write_text("- name: changed\n  action: allow\n  expr: true\n")
        pc.write_text(pc.read_text().replace('"shaping": 1', '"shaping": 1, "outer": "opaque"', 1))
        (tmp_path / "glamour").write_bytes(b"glamour v2")
        (tmp_path / "loop").write_bytes(b"loop v2")
        fake_images.return_value = {**IMAGES, "quic-glamour-opengfw:latest": "sha256:retagged"}
        again = snapshot.ensure(settings(tmp_path, positive_control=str(pc), fitness="loopback", opengfw_runs=9))

    assert again.manifest()["files"] == before
    assert again.images() == first_images == IMAGES
    assert again.settings.fitness == "opengfw" and again.settings.opengfw_runs == 3
    with open(os.path.join(again.opengfw_config, "rules.yaml")) as f:
        assert "blocked.example" in f.read()

    # And evaluations use the snapshot's binaries, control, config and images.
    fake, batch = Fake(), FakeBatch()
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", batch):
        evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert {a[0] for a in fake.calls} == {again.glamour, again.harness}
    (specs,) = batch.batches
    assert specs[1][1] == again.positive and "outer" not in json.loads(specs[1][1])
    assert batch.images == [IMAGES] and batch.config_dirs == [again.opengfw_config]


def test_scenario_base_is_the_snapshots(tmp_path):
    import shutil

    co = tmp_path / "checkout"
    shutil.copytree(os.path.join(HERE, "scenarios"), co / "scenarios")
    pc = os.path.join(HERE, evaluator.Settings().positive_control)
    with mock.patch.object(snapshot, "HERE", str(co)), mock.patch.object(evaluator, "HERE", str(co)):
        snapshot.ensure(settings(tmp_path, positive_control=pc))
        (co / "scenarios" / "rules-only.json").write_text('{"shaping": 1, "transport": {"tls": {"sni": "none"}}}')
        with mock.patch("subprocess.run", Fake()), mock.patch.object(opengfw, "run_batch", FakeBatch()):
            r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, positive_control=pc))
    assert r.artifacts["stage"] == "opengfw", r.artifacts


def _ensure_in_process(args):
    tmp, q = args
    sys.path.insert(0, HERE)
    import evaluator as ev
    import snapshot as sn

    s = ev.Settings(run_dir=os.path.join(tmp, "run"), glamour_bin=os.path.join(tmp, "glamour"),
                    harness_bin=os.path.join(tmp, "loop"), fitness="loopback")
    return sn.ensure(s).manifest()["id"]


def test_parallel_evaluations_create_one_snapshot(tmp_path):
    import multiprocessing

    settings(tmp_path)  # the checkout binaries
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(6) as pool:
        ids = pool.map(_ensure_in_process, [(str(tmp_path), None)] * 12)
    assert len(set(ids)) == 1
    leftovers = [n for n in os.listdir(tmp_path / "run") if n.startswith(".snapshot-")]
    assert leftovers == []


def test_a_new_run_scores_again(tmp_path):
    fake, batch = Fake(), FakeBatch()
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", batch):
        r1 = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="one"))
        r1b = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="one"))
        r2 = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="two"))
    assert "cached" not in r1.artifacts and "cached" in r1b.artifacts and "cached" not in r2.artifacts
    assert len(batch.batches) == 2


def test_interrupted_creation_publishes_nothing(tmp_path, fake_images):
    # Killed while freezing the image IDs, the last step: no snapshot, no
    # temporary left, and the next attempt publishes a complete manifest.
    fake_images.side_effect = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        snapshot.ensure(settings(tmp_path))
    assert sorted(os.listdir(tmp_path / "run")) == ["snapshot.lock"]
    with pytest.raises(snapshot.NoRun):
        snapshot.open_run(str(tmp_path / "run"))
    fake_images.side_effect = None
    snap = snapshot.ensure(settings(tmp_path))
    assert snap.manifest()["images"] == IMAGES == snap.images()
    assert not os.path.exists(os.path.join(snap.dir, "images.json"))
    # And the run, once made, never asks docker again.
    fake_images.side_effect = opengfw.StageError("no daemon")
    assert snapshot.open_run(snap.run_dir).images() == IMAGES


def test_a_loopback_run_freezes_no_images(tmp_path, fake_images):
    snap = snapshot.ensure(settings(tmp_path, fitness="loopback"))
    assert snap.manifest()["images"] is None and not fake_images.called
    with pytest.raises(opengfw.StageError, match="froze no docker images"):
        snap.images()


def test_create_refuses_an_existing_run(tmp_path):
    s = settings(tmp_path)
    first = snapshot.create(s, freeze_images=False)
    with pytest.raises(snapshot.RunExists):
        snapshot.create(settings(tmp_path, scenario="punycode-hex"), freeze_images=False)
    assert snapshot.open_run(first.run_dir).manifest() == first.manifest()


def test_concurrent_first_evaluations_share_one_baseline(tmp_path):
    import threading
    import time

    snapshot.ensure(settings(tmp_path))
    measured = []

    def measure():
        measured.append(1)
        time.sleep(0.2)
        return {"wire_bytes": 100_000.0 + len(measured)}

    snap = snapshot.open_run(str(tmp_path / "run"))
    got = []
    threads = [threading.Thread(target=lambda: got.append(snapshot.open_run(snap.run_dir).baseline(measure)))
               for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(measured) == 1 and got == [100_001.0] * 8
    with open(os.path.join(snap.dir, "baseline.json")) as f:
        assert json.load(f)["wire_bytes"] == 100_001.0


def test_baseline_is_measured_once_per_run(tmp_path):
    fake = Fake()
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", FakeBatch()):
        evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES), settings(tmp_path))
    empties = fake.empties
    assert empties == 3


def test_evaluator_needs_a_run(tmp_path, monkeypatch):
    monkeypatch.delenv(evaluator.RUN_ENV, raising=False)
    r = evaluator.evaluate(candidate(tmp_path))
    assert r.artifacts["stage"] == "void" and "no run" in r.artifacts["error"] and r.metrics["combined_score"] == 0
    monkeypatch.setenv(evaluator.RUN_ENV, str(tmp_path / "gone"))
    r = evaluator.evaluate(candidate(tmp_path))
    assert r.artifacts["stage"] == "void" and "no run snapshot" in r.artifacts["error"]


def test_only_a_runs_code_copy_adopts_its_run(tmp_path, monkeypatch):
    monkeypatch.delenv(evaluator.RUN_ENV, raising=False)
    snapshot.ensure(settings(tmp_path))
    # An evaluator beside a run, but not in its code/, isn't that run's.
    (tmp_path / "run" / "elsewhere").mkdir()
    monkeypatch.setattr(evaluator, "HERE", str(tmp_path / "run" / "elsewhere"))
    with pytest.raises(snapshot.NoRun):
        evaluator.launch_run()
    monkeypatch.setattr(evaluator, "HERE", str(tmp_path / "run" / "code"))
    assert evaluator.launch_run() == str(tmp_path / "run")


def test_evaluator_reads_only_the_runs_settings(tmp_path, monkeypatch):
    snapshot.ensure(settings(tmp_path, fitness="loopback"))
    # The live YAML says something else, or is gone: it doesn't matter.
    bad = tmp_path / "live.yaml"
    bad.write_text("scenario_config:\n  scenario: punycode-hex\n  fitness: opengfw\n  transfer_bytes: 1\n")
    monkeypatch.setenv("QUIC_GLAMOUR_CONFIG", str(bad))
    monkeypatch.setenv(evaluator.RUN_ENV, str(tmp_path / "run"))
    with mock.patch("subprocess.run", Fake(cand_wire=100_000)), mock.patch.object(opengfw, "run_batch") as og:
        r = evaluator.evaluate(candidate(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 1.0 and not og.called
    bad.unlink()
    with mock.patch("subprocess.run", Fake(cand_wire=100_000)):
        r = evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES))
    assert r.artifacts["stage"] == "loopback"


# The cache.

def test_cache_key():
    assert gs.cache_key("h" * 64, "opengfw") == gs.cache_key("h" * 64, "opengfw")
    assert gs.cache_key("h" * 64, "opengfw") != gs.cache_key("h" * 64, "loopback")
    assert gs.cache_key("h" * 64, "opengfw") != gs.cache_key("i" * 64, "opengfw")


def test_cache_scope_names_are_injective(tmp_path):
    parts = ["run/eu", "run_eu", "run%2Feu", "run.eu", ".", "..", "", "_", "=", "run eu", "Trial", "trial", "TRIAL",
             "%54rial", "é", "É"]
    names = [os.path.relpath(gs.ResultCache(str(tmp_path), p).dir, str(tmp_path)) for p in parts]
    assert len(set(names)) == len(parts)
    # Case-insensitively too, as on macOS and Windows.
    assert len({n.lower() for n in names}) == len(parts)
    for p in parts:
        assert os.path.dirname(gs.ResultCache(str(tmp_path), p).dir) == str(tmp_path), p
    a = gs.ResultCache(str(tmp_path), "run/eu")
    a.put("k", {"x": 1})
    assert gs.ResultCache(str(tmp_path), "run_eu").get("k") is None
    assert a.get("k") == {"x": 1}
    b = gs.ResultCache(str(tmp_path), "Trial")
    b.put("k", {"x": 2})
    assert gs.ResultCache(str(tmp_path), "trial").get("k") is None


def test_cache_is_per_vantage(tmp_path):
    a = gs.ResultCache(str(tmp_path), "docker-opengfw")
    a.put("k", {"metrics": {"combined_score": 1}})
    assert a.get("k") == {"metrics": {"combined_score": 1}}
    assert gs.ResultCache(str(tmp_path), "cn-vps-1").get("k") is None


# Scoring.

def test_score():
    w = gs.Weights(note_penalty=0.1, overhead_weight=0.05, overhead_free=0.01)
    assert gs.score(0, 0, 0, w) == 0
    assert gs.score(1, 0, 0.005, w) == 1
    assert gs.score(0.5, 0, 0, w) == 0.5
    assert gs.score(1, 2, 0, w) == pytest.approx(0.81)
    assert gs.score(1, 0, 0.11, w) == pytest.approx(1 - 0.05 * 0.1)
    assert gs.score(1, 0, 5, w) == pytest.approx(0.95)
    assert gs.score(0.02, 0, 5, w) == 0
    assert gs.overhead_ratio(110, 100) == pytest.approx(0.1)
    assert gs.overhead_ratio(1, 0) == 0


# evaluate(), with the CLI, harness and docker mocked.


def candidate(tmp_path, base=None, rules=RULES):
    p = tmp_path / "c.json"
    p.write_text(gs.format_candidate(base or {"shaping": 1}, rules, name="c"))
    return str(p)


CHECK_OK = {"spec": "s", "ok": True, "class": "engine", "outer": "quic", "max_overhead": 0, "level": 4,
            "uses": ["header.reserved_bits", "quic.initial", "tamper"], "hash": "a" * 64, "content_hash": "c" * 64,
            "notes": [], "warnings": []}


def loop_run(wire, stage="done"):
    return {"stage": stage, "byte_exact": stage == "done", "wire_bytes": wire, "bytes_sent": 65536}


class Fake:
    """Stands in for subprocess.run: glamour check and glamour-loop."""

    def __init__(self, check=CHECK_OK, cand_wire=110_000, base_wire=100_000, cand_stage="done"):
        self.check, self.cand_wire, self.base_wire, self.cand_stage = check, cand_wire, base_wire, cand_stage
        self.calls, self.empties = [], 0

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        if argv[1] == "check":
            assert argv[2:5] == ["--max-level", "6", "--json"]
            with open(argv[5], "rb") as f:
                self.checked = f.read()
            out = dict(self.check)
            if out.get("ok"):
                # As glamour does: the hash covers the name, the content
                # hash doesn't.
                spec = json.loads(self.checked)
                out["hash"] = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()
                spec.pop("name", None)
                out["content_hash"] = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()
            return SimpleNamespace(stdout=json.dumps(out) + "\n", returncode=0 if out.get("ok") else 1, stderr="")
        assert argv[1] == "loopback"
        with open(argv[argv.index("--spec") + 1]) as f:
            empty = json.load(f) == {"shaping": 1}
        if empty:
            self.empties += 1
            r = loop_run(self.base_wire)
        else:
            stages = self.cand_stage if isinstance(self.cand_stage, list) else [self.cand_stage]
            self.n = getattr(self, "n", 0) + 1
            r = loop_run(self.cand_wire, stages[(self.n - 1) % len(stages)])
        return SimpleNamespace(stdout=json.dumps(r) + "\n", returncode=0 if r["stage"] == "done" else 1, stderr="")

    def count(self, cmd):
        return sum(1 for a in self.calls if a[1] == cmd)


CUT = {"stage": "handshake", "byte_exact": False, "wire_bytes": 11088, "wire_bytes_out": 11088, "wire_bytes_in": 0,
       "error": "timeout: no recent network activity"}
DONE = {"stage": "done", "byte_exact": True, "wire_bytes": 140000, "wire_bytes_out": 71000, "wire_bytes_in": 69000}


def og_result(rate, k=3, fail=CUT):
    ok = round(rate * k)
    return {"runs": [DONE] * ok + [fail] * (k - ok), "success_rate": rate, "stderr": ""}


class FakeBatch:
    """Stands in for opengfw.run_batch: the controls' and candidate's
    results by label, honoring proceed as the real one does."""

    def __init__(self, candidate=2 / 3, negative=None, positive=None):
        self.candidate = candidate
        self.results = {evaluator.NEGATIVE: negative or og_result(0.0), evaluator.POSITIVE: positive or og_result(1.0)}
        self.batches, self.executed, self.images, self.config_dirs = [], [], [], []

    def __call__(self, specs, images, config_dir, domain, runs, nbytes, timeout, proceed=None, client=None):
        self.images.append(images)
        self.config_dirs.append(config_dir)
        self.batches.append(specs)
        out = {}
        for label, _ in specs:
            self.executed.append(label)
            out[label] = self.results.get(label) or getattr(self, "candidate_result", None) or og_result(self.candidate)
            if proceed is not None and not proceed(label, out[label]):
                break
        return out

    def ran(self, label):
        return [l for l in self.executed if l == label]


def test_evaluate_scores_opengfw(tmp_path):
    fake, batch = Fake(), FakeBatch()
    path = candidate(tmp_path)
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", batch):
        r = evaluator.evaluate(path, settings(tmp_path))
        assert r.artifacts["stage"] == "opengfw"
        assert r.metrics["success_rate"] == pytest.approx(2 / 3)
        assert r.metrics["overhead_ratio"] == pytest.approx(0.1)
        assert r.metrics["combined_score"] == pytest.approx(2 / 3 - 0.05 * 0.09)
        assert r.metrics["family"] == families.FAMILY_OF["tamper"]
        assert r.artifacts["family"] == "engine_tamper"
        # One path for the controls and the candidate, controls first.
        (specs,) = batch.batches
        assert [l for l, _ in specs] == [evaluator.NEGATIVE, evaluator.POSITIVE, evaluator.CANDIDATE]
        assert specs[0][1] == evaluator.EMPTY_SPEC
        assert json.loads(specs[1][1])["framing"]
        with open(path) as f:
            assert specs[2][1] == gs.strip_markers(f.read()).encode()

        # The same content again, under another name: cached, nothing runs.
        calls = len(fake.calls)
        p = tmp_path / "renamed.json"
        p.write_text(gs.format_candidate({"shaping": 1}, RULES, name="other"))
        r2 = evaluator.evaluate(str(p), settings(tmp_path))
        assert r2.metrics == r.metrics and "cached" in r2.artifacts
        assert len(batch.batches) == 1 and fake.count("loopback") == 3 + 3 and len(fake.calls) == calls + 1


def test_controls_run_with_every_candidate(tmp_path):
    fake, batch = Fake(), FakeBatch()
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", batch):
        evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES), settings(tmp_path))
    assert len(batch.batches) == 2
    for specs in batch.batches:
        assert [l for l, _ in specs] == [evaluator.NEGATIVE, evaluator.POSITIVE, evaluator.CANDIDATE]


def test_loopback_fitness_never_stands_in_for_opengfw(tmp_path):
    import shutil

    fake, batch = Fake(cand_wire=100_000), FakeBatch(candidate=0.0)
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", batch):
        smoke = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="smoke", fitness="loopback"))
        assert smoke.metrics["combined_score"] == 1.0 and not batch.batches
        # The smoke run's settings are frozen: a config now saying opengfw
        # doesn't change the run.
        again = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="smoke"))
        assert "cached" in again.artifacts and not batch.batches
        # Its results, copied into an OpenGFW run's cache, aren't that run's.
        snapshot.ensure(settings(tmp_path, run="real"))
        shutil.copytree(tmp_path / "smoke" / "cache", tmp_path / "real" / "cache")
        real = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="real"))
    assert "cached" not in real.artifacts and real.metrics["combined_score"] == 0.0
    assert len(batch.batches) == 1


@pytest.mark.parametrize("stage, whose", [
    ("args", "infra"), ("compile", "infra"), ("listen", "infra"), ("dial", "infra"), ("none", "infra"),
    ("serve", "spec"), ("handshake", "spec"), ("transfer", "spec"),
])
def test_harness_stages_are_classified(tmp_path, stage, whose):
    with mock.patch("subprocess.run", Fake(cand_stage=stage)), mock.patch.object(opengfw, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    if whose == "infra":
        assert r.artifacts["stage"] == "void" and stage in r.artifacts["error"]
    else:
        assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0
    # Only the candidate's own failures are cached.
    with mock.patch("subprocess.run", Fake()), mock.patch.object(opengfw, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert ("cached" in r.artifacts) == (whose == "spec")


def test_every_harness_stage_is_classified():
    with open(os.path.join(HERE, "harness", "main.go")) as f:
        src = f.read()
    import re

    stages = set(re.findall(r'^\tStage\w+\s+= "(\w+)"$', src, re.M))
    assert stages and stages == set(evaluator.STAGES)


@pytest.mark.parametrize("label", ["negative control", "positive control", "candidate"])
@pytest.mark.parametrize("stage", ["dial", "args", "listen"])
def test_infra_stage_in_a_batch_is_void(tmp_path, label, stage):
    bad = og_result(0.0, fail={"stage": stage, "error": "socket: too many open files"})
    batch = FakeBatch()
    if label == evaluator.CANDIDATE:
        batch.candidate_result = bad
    else:
        batch.results[label] = bad
    with mock.patch("subprocess.run", Fake()), mock.patch.object(opengfw, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        assert r.artifacts["stage"] == "void" and stage in r.artifacts["error"] and r.metrics["combined_score"] == 0
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "cached" not in r.artifacts


def test_loopback_needs_no_docker(tmp_path, fake_images):
    snapshot.ensure(settings(tmp_path))
    # Docker goes down after the run froze its images.
    fake_images.side_effect = opengfw.StageError("no daemon")
    down = mock.Mock(side_effect=opengfw.StageError("docker: no daemon"))
    with mock.patch("subprocess.run", Fake(cand_stage="handshake")), mock.patch.object(opengfw, "run_batch", down):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0 and not down.called
    with mock.patch("subprocess.run", Fake()), mock.patch.object(opengfw, "run_batch", down):
        r = evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "no daemon" in r.artifacts["error"]
    # A loopback run needs docker at no point, creation included.
    with mock.patch("subprocess.run", Fake(cand_wire=100_000)):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="smoke", fitness="loopback"))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 1.0
    assert snapshot.open_run(str(tmp_path / "smoke")).manifest()["images"] is None


@pytest.mark.parametrize("negative, why", [
    (og_result(1 / 3), "censor"),
    (og_result(0.0, fail={**CUT, "wire_bytes_out": 0, "wire_bytes": 0}), "censor"),
    (og_result(0.0, fail={**CUT, "error": "read udp: connection refused"}), "censor"),
    (og_result(0.0, fail={**CUT, "wire_bytes_in": 120}), "censor"),
    (og_result(0.0, fail={"stage": "none", "error": "exit 1"}), "failed at none"),
    ({"runs": [CUT, CUT], "success_rate": 0.0, "stderr": ""}, "censor"),
])
def test_negative_control_must_be_cut_by_the_censor(tmp_path, negative, why):
    fake, batch = Fake(), FakeBatch(negative=negative)
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        assert r.artifacts["stage"] == "void" and why in r.artifacts["error"]
        assert r.metrics["combined_score"] == 0
        assert not batch.ran(evaluator.POSITIVE) and not batch.ran(evaluator.CANDIDATE)
        # Not cached: the next evaluation runs a batch again.
        batch.results[evaluator.NEGATIVE] = og_result(0.0)
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "opengfw" and len(batch.batches) == 2


def test_positive_control_must_pass(tmp_path):
    fake, batch = Fake(), FakeBatch(positive=og_result(2 / 3))
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "known-good" in r.artifacts["error"]
    assert r.metrics["combined_score"] == 0 and not batch.ran(evaluator.CANDIDATE)


def test_censored():
    assert evaluator.censored(CUT)
    assert evaluator.censored({**CUT, "error": "context deadline exceeded"})
    assert not evaluator.censored({**CUT, "stage": "transfer"})
    assert not evaluator.censored({**CUT, "wire_bytes_out": 0})
    assert not evaluator.censored({**CUT, "wire_bytes_in": 1})
    assert not evaluator.censored({**CUT, "error": "connection refused"})
    assert not evaluator.censored({**CUT, "error": ""})


def test_evaluate_compile_error_scores_zero(tmp_path):
    fake = Fake(check={"spec": "s", "ok": False, "error": "s: level 5 is above --max-level 4"})
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics["combined_score"] == 0 and r.artifacts["stage"] == "compile"
    assert "above --max-level" in r.artifacts["error"]
    assert fake.count("loopback") == 0 and not og.called


def test_evaluate_refuses_base_change(tmp_path):
    fake = Fake()
    with mock.patch("subprocess.run", fake):
        r = evaluator.evaluate(candidate(tmp_path, base={"shaping": 1, "transport": {"tls": {"sni": "none"}}}), settings(tmp_path))
    assert r.artifacts["stage"] == "base" and "transport was added" in r.artifacts["error"]
    assert fake.calls == []


def test_evaluate_parse_error(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('{\n# EVOLVE-BLOCK-START\n  "rules": [\n# EVOLVE-BLOCK-END\n}')
    r = evaluator.evaluate(str(p), settings(tmp_path))
    assert r.artifacts["stage"] == "parse" and r.metrics["combined_score"] == 0


@pytest.mark.parametrize("text", [
    '{"shaping": 1,\n# EVOLVE-BLOCK-START\n  "rules": [],\n  "rules": [{"on": {"unit": "quic.initial"}, "do": []}]\n# EVOLVE-BLOCK-END\n}',
    '{"shaping": 1, "shaping": 1,\n# EVOLVE-BLOCK-START\n  "rules": []\n# EVOLVE-BLOCK-END\n}',
    '{"shaping": 1,\n# EVOLVE-BLOCK-START\n  "rules": [{"on": {"unit": "quic.initial", "unit": "quic.datagram"}, "do": []}]\n# EVOLVE-BLOCK-END\n}',
])
def test_duplicate_keys_are_refused(tmp_path, text):
    p = tmp_path / "dup.json"
    p.write_text(text)
    fake = Fake()
    with mock.patch("subprocess.run", fake):
        r = evaluator.evaluate(str(p), settings(tmp_path))
    assert r.artifacts["stage"] == "parse" and "twice" in r.artifacts["error"]
    assert fake.calls == []


def test_compiles_the_candidates_own_bytes(tmp_path):
    text = ('{"name":"c",   "shaping" : 1,\n# EVOLVE-BLOCK-START\n'
            '  "rules": [{"do": [{"tamper": {"value": 3, "field": "header.reserved_bits"}}], "on": {"unit": "quic.initial", "dir": "out"}}]\n'
            '# EVOLVE-BLOCK-END\n}\n')
    p = tmp_path / "c.json"
    p.write_text(text)
    fake = Fake()
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", FakeBatch()):
        evaluator.evaluate(str(p), settings(tmp_path))
    assert fake.checked == gs.strip_markers(text).encode()


def test_evaluate_loopback_failure(tmp_path):
    fake = Fake(cand_stage="handshake")
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0
    assert r.metrics["family"] == families.FAMILY_OF["tamper"]
    assert not og.called


def test_evaluate_every_loopback_run_must_pass(tmp_path):
    fake = Fake(cand_stage=["done", "transfer", "done"])
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0
    assert "transfer (not byte-exact)" in r.artifacts["loopback"]
    assert not og.called


def test_evaluate_notes_count_against(tmp_path):
    fake = Fake(check={**CHECK_OK, "notes": ["rules[1] never fires"], "warnings": ["w"]}, cand_wire=100_000)
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", FakeBatch(candidate=1.0)):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics["combined_score"] == pytest.approx(0.81)
    assert "never fires" in r.artifacts["compile_notes"]


def test_evaluate_docker_failure_isnt_cached(tmp_path):
    fake = Fake()

    def broken(*a, **k):
        raise opengfw.StageError("docker: no daemon")

    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", broken):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "no daemon" in r.artifacts["error"]
    assert r.metrics["combined_score"] == 0
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "cached" not in r.artifacts and r.artifacts["stage"] == "opengfw"


def test_evaluate_loopback_fitness(tmp_path):
    fake = Fake(cand_wire=100_000)
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run_batch") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, fitness="loopback"))
    assert r.metrics["combined_score"] == 1.0 and not og.called


def test_evaluator_failure_has_explicit_zero(tmp_path):
    r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, scenario="no-such-scenario"))
    assert r.metrics["combined_score"] == 0.0 and r.artifacts["stage"] == "error"
    with mock.patch("subprocess.run", side_effect=RuntimeError("boom")):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics["combined_score"] == 0.0 and r.metrics["success_rate"] == 0.0


def broken_tool(cmd, how):
    """A Fake whose `cmd` (check or loopback) fails as `how` says."""
    fake = Fake()
    real = fake.__call__

    def call(argv, **kw):
        if argv[1] != cmd or (cmd == "loopback" and "rules" not in open(argv[argv.index("--spec") + 1]).read()):
            return real(argv, **kw)
        fake.calls.append(argv)
        if how == "hang":
            raise subprocess.TimeoutExpired(argv, 35)
        if how == "missing":
            raise FileNotFoundError(argv[0])
        if how == "crash":
            return SimpleNamespace(stdout="", returncode=-11, stderr="SIGSEGV")
        if how == "usage":
            return SimpleNamespace(stdout="", returncode=2, stderr="usage: ...")
        if how == "killed after a result":
            r = json.dumps(loop_run(1, "handshake")) if cmd == "loopback" else json.dumps(CHECK_OK)
            return SimpleNamespace(stdout=r + "\n", returncode=137, stderr="")
        raise AssertionError(how)

    return fake, call


@pytest.mark.parametrize("cmd", ["loopback", "check"])
@pytest.mark.parametrize("how", ["hang", "missing", "crash", "usage", "killed after a result"])
def test_infrastructure_failures_are_void_and_uncached(tmp_path, cmd, how):
    fake, call = broken_tool(cmd, how)
    with mock.patch("subprocess.run", call), mock.patch.object(opengfw, "run_batch", FakeBatch()) as batch:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "isn't scored or cached" in r.artifacts["error"], r.artifacts
    assert r.metrics["combined_score"] == 0 and not batch.batches
    # A retry with the tool working runs the candidate again and scores it.
    with mock.patch("subprocess.run", Fake()), mock.patch.object(opengfw, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "cached" not in r.artifacts and r.artifacts["stage"] == "opengfw"


def test_candidate_failure_reported_by_the_harness_is_cached(tmp_path):
    with mock.patch("subprocess.run", Fake(cand_stage="handshake")):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback"
    with mock.patch("subprocess.run", Fake()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "cached" in r.artifacts and r.artifacts["stage"] == "loopback"


def test_opengfw_infrastructure_failure_is_void(tmp_path):
    def broken(*a, **k):
        raise opengfw.StageError("candidate: the client exited 137 after 1 of 3 runs")

    with mock.patch("subprocess.run", Fake()), mock.patch.object(opengfw, "run_batch", broken):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "137" in r.artifacts["error"] and r.metrics["combined_score"] == 0


def test_run_dirs_are_unique(tmp_path):
    import run_search

    dirs = {run_search.run_dir(str(tmp_path), "rules-only", "cn") for _ in range(20)}
    assert len(dirs) == 20 and all(os.path.isdir(d) for d in dirs)


def test_launch_uses_only_the_run(tmp_path, monkeypatch):
    import run_search

    out = tmp_path / "run"
    out.mkdir()
    (out / "config.yaml").write_text(f"database:\n  seed_programs_paths: [{out}/seeds/00-empty.json]\n")
    monkeypatch.setenv("QUIC_GLAMOUR_CONFIG", "/checkout/config.yaml")
    cmd, env = run_search.launch(str(out), 5)
    assert cmd[2] == f"{out}/seeds/00-empty.json" and cmd[3] == f"{out}/code/evaluator.py"
    assert cmd[cmd.index("--config") + 1] == f"{out}/config.yaml" and cmd[-2:] == ["--iterations", "5"]
    assert env[evaluator.RUN_ENV] == str(out) and "QUIC_GLAMOUR_CONFIG" not in env


def test_relative_run_paths_become_absolute(tmp_path, monkeypatch):
    import run_search

    monkeypatch.chdir(tmp_path)
    out = run_search.run_dir("runs", "rules-only", "cn")
    assert os.path.isabs(out) and out.startswith(str(tmp_path))
    rel = os.path.relpath(out, tmp_path)
    with open(os.path.join(out, "config.yaml"), "w") as f:
        f.write(f"database:\n  seed_programs_paths: [{out}/seeds/00-empty.json]\n")
    cmd, env = run_search.launch(rel)
    assert env[evaluator.RUN_ENV] == out and cmd[3] == f"{out}/code/evaluator.py"
    # A run named relatively is opened absolutely, and its batches mount
    # absolute paths.
    snapshot.ensure(settings(tmp_path, run="r"))
    monkeypatch.setenv(evaluator.RUN_ENV, "r")
    assert evaluator.launch_run() == str(tmp_path / "r")
    snap = snapshot.open_run("r")
    assert os.path.isabs(snap.run_dir) and os.path.isabs(snap.opengfw_config)
    client, _ = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    batch(client, [("a", b"{}")], 2, config_dir="r/snapshot/opengfw")
    (source,) = client.containers.run.call_args.kwargs["volumes"]
    assert source == str(tmp_path / "r" / "snapshot" / "opengfw")


def test_seeds_are_scored_by_the_runs_own_evaluator(tmp_path):
    run = tmp_path / "run"
    (run / "code").mkdir(parents=True)
    (run / "code" / "evaluator.py").write_text(
        "import os\nfrom types import SimpleNamespace\n"
        "def evaluate(p):\n"
        "    return SimpleNamespace(metrics={'combined_score': 0.25, 'success_rate': 0.5},\n"
        "                           artifacts={'family': 'frozen', 'stage': os.environ['QUIC_GLAMOUR_RUN']})\n")
    seed = tmp_path / "s.json"
    seed.write_text("{}")
    (r,) = make_config.score_seeds(str(run), [str(seed)])
    assert r == {"seed": "s", "score": 0.25, "success_rate": 0.5, "family": "frozen", "stage": str(run), "error": ""}


def _checkout_copy(tmp_path):
    """A copy of this scenario's checkout, to edit during a run."""
    import shutil

    root = tmp_path / "censorship-scenarios"
    co = root / "QUIC-Glamour"
    shutil.copytree(HERE, co, ignore=shutil.ignore_patterns("runs", "cache", "harness", "tests", "__pycache__",
                                                           "evaluator_setup", ".pytest_cache"))
    os.symlink(os.path.join(HERE, "..", "QUIC-SNI-Blocking"), root / "QUIC-SNI-Blocking")
    os.symlink(os.path.join(HERE, "..", "..", "openevolve"), tmp_path / "openevolve")
    return co


@built
def test_a_run_is_its_directory(tmp_path):
    co = _checkout_copy(tmp_path)
    out = tmp_path / "run"
    env = {k: v for k, v in os.environ.items() if k not in ("QUIC_GLAMOUR_CONFIG", "OPENEVOLVE_CONFIG_PATH", evaluator.RUN_ENV)}
    py = sys.executable
    subprocess.run([py, str(co / "make_config.py"), "--out", str(out), "--fitness", "loopback", "--score-seeds"],
                   check=True, capture_output=True, env=env)
    manifest = (out / "snapshot" / "manifest.json").read_text()
    seed = out / "seeds" / "04-builtin-initial-decoy.json"
    seed_bytes = seed.read_bytes()
    assert sorted(os.listdir(out / "code")) == sorted(make_config.CODE)
    scored = json.loads((out / "seed_results.json").read_text())
    assert len(scored) == 9 and all(r["stage"] == "loopback" for r in scored), scored
    import yaml

    cfg = yaml.safe_load((out / "config.yaml").read_text())
    assert all(p.startswith(str(out / "seeds")) for p in cfg["database"]["seed_programs_paths"])
    assert cfg["scenario_config"]["run_dir"] == str(out)
    # OpenEvolve's prompt templates are the run's copy, every one of them.
    assert cfg["prompt"]["template_dir"] == str(out / "prompts")
    assert sorted(os.listdir(out / "prompts")) == sorted(os.listdir(make_config.OPENEVOLVE_PROMPTS))
    # And the fork's own OpenEvolve, loading the run's config, serves the
    # run's copy: a template marked in the run comes back marked.
    marked = out / "prompts" / "diff_user.txt"
    marked.write_text(marked.read_text() + "\nRUN-COPY-MARKER\n")
    in_fork_openevolve(
        "from openevolve.config import load_config\n"
        "from openevolve.prompt.sampler import PromptSampler\n"
        f"cfg = load_config({str(out / 'config.yaml')!r})\n"
        f"assert cfg.prompt.template_dir == {str(out / 'prompts')!r}, cfg.prompt.template_dir\n"
        "t = PromptSampler(cfg.prompt).template_manager.get_template('diff_user')\n"
        "assert 'RUN-COPY-MARKER' in t\n")

    # The checkout changes mid-run: its config, its seeds, its evaluator.
    (co / "config.yaml").write_text("scenario_config:\n  scenario: punycode-hex\n  fitness: opengfw\n")
    (co / "seeds" / "rules-only" / "04-builtin-initial-decoy.json").write_text("not json")
    (co / "evaluator.py").write_text("def evaluate(p):\n    raise SystemExit('the checkout evaluator ran')\n")

    # A second make_config doesn't reuse the run.
    again = subprocess.run([py, str(co / "make_config.py"), "--out", str(out), "--fitness", "opengfw"],
                           capture_output=True, text=True, env=env)
    assert again.returncode != 0 and "isn't empty" in again.stderr
    assert (out / "snapshot" / "manifest.json").read_text() == manifest
    assert yaml.safe_load((out / "config.yaml").read_text()) == cfg

    # The run's evaluator, as OpenEvolve loads it, from elsewhere, finds its
    # run by its own place and scores with the run's settings and seeds.
    code = ("import json, sys, importlib.util\n"
            f"spec = importlib.util.spec_from_file_location('evaluator', {str(out / 'code' / 'evaluator.py')!r})\n"
            "m = importlib.util.module_from_spec(spec); sys.modules['evaluator'] = m; spec.loader.exec_module(m)\n"
            f"r = m.evaluate({str(seed)!r})\n"
            "print(json.dumps({'metrics': r.metrics, 'artifacts': r.artifacts}))\n")
    p = subprocess.run([py, "-c", code], capture_output=True, text=True, env=env, cwd=str(tmp_path), check=True)
    r = json.loads(p.stdout.strip().splitlines()[-1])
    assert r["artifacts"]["stage"] == "loopback" and r["metrics"]["combined_score"] > 0.9, r
    assert seed.read_bytes() == seed_bytes


def test_load_settings(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("scenario_config:\n  scenario: punycode-hex\n  max_level: '4'\n  weights: {note_penalty: 0.2}\n")
    s = evaluator.load_settings(str(p))
    assert s.scenario == "punycode-hex" and s.max_level == 4 and s.weights.note_penalty == 0.2
    p.write_text("scenario_config:\n  transfer_bytes: 1000\n")
    with pytest.raises(ValueError):
        evaluator.load_settings(str(p))


# The OpenGFW stage, with docker mocked.

def test_parse_runs_and_success_rate():
    out = 'listening\n{"stage":"done","byte_exact":true}\n{"stage":"done","byte_exact":false}\n{"x":1}\n{"stage":"handshake"}\n'
    runs = gs.parse_runs(out)
    assert len(runs) == 3
    assert opengfw.success_rate(runs, 3) == pytest.approx(1 / 3)
    assert opengfw.success_rate(runs[:1], 4) == 0.25


def test_render_config_has_the_domain(tmp_path):
    opengfw.render_config(str(tmp_path / "cfg"), "blocked.example")
    with open(tmp_path / "cfg" / "rules.yaml") as f:
        assert '"blocked.example"' in f.read()
    assert (tmp_path / "cfg" / "config.toml").exists()


def docker_client(client_logs, ips, exit_code=1, stopped=(), ready=True, dies=(), filtering=True):
    """A mock docker client: run makes the middlebox, create the servers
    and clients, each with the next IP; servers print their ready line
    unless ready is False; clients print client_logs in turn and exit with
    exit_code; the kinds in stopped have stopped running, and those in dies
    stop during the trials (seen at their last reload)."""
    client = mock.MagicMock()
    made = []
    ip = iter(ips)
    logs = iter(client_logs)
    # Reloads before the post-trial check: the server's ready check and
    # address, the middlebox's filtering check and address.
    alive = {"server": 2, "middlebox": 2}

    def container(kind):
        c = mock.MagicMock(name=kind)
        c.attrs = {"NetworkSettings": {"Networks": {"bridge": {"IPAddress": next(ip)}}}}
        c.kind = kind
        c.status = "exited" if kind in stopped else "running"
        if kind in dies:
            reloads = []

            def reload():
                reloads.append(1)
                c.status = "running" if len(reloads) <= alive[kind] else "exited"

            c.reload.side_effect = reload
        if kind == "middlebox":
            c.exec_run.return_value = (0 if filtering else 1, b"")
            c.logs.return_value = b"opengfw: no queue"
        if kind == "server":
            line = b"ready 0.0.0.0:4433\n" if ready else b""
            c.logs.side_effect = lambda stdout, stderr: line if stdout else b"bind: address in use"
        if kind == "client":
            out = next(logs)
            c.wait.return_value = {"StatusCode": exit_code}
            c.logs.side_effect = lambda stdout, stderr: out if stdout else b""
        made.append(c)
        return c

    client.containers.run.side_effect = lambda *a, **k: container("middlebox")
    client.containers.create.side_effect = lambda *a, **k: container("server" if "server" in k["command"] else "client")
    return client, made


def batch(client, specs, runs, config_dir="/snap/opengfw", **kw):
    return opengfw.run_batch(specs, IMAGES, config_dir, "blocked.example", runs, 65536, 5, client=client, **kw)


def test_opengfw_batch_shares_one_middlebox(tmp_path):
    logs = [b'{"stage":"handshake","error":"timeout"}\n{"stage":"handshake","error":"timeout"}\n',
            b'{"stage":"done","byte_exact":true}\n{"stage":"handshake","error":"timeout"}\n']
    client, made = docker_client(logs, ["10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"])
    seen = []
    cfg = tmp_path / "cfg"
    opengfw.render_config(str(cfg), "blocked.example")
    r = batch(client, [("a", b'{"shaping":1}'), ("b", b'{"shaping":1,"rules":[]}')], 2, config_dir=str(cfg),
              proceed=lambda l, res: seen.append(l) or True)
    assert seen == ["a", "b"] and r["a"]["success_rate"] == 0 and r["b"]["success_rate"] == 0.5
    assert client.containers.run.call_count == 1
    mb = client.containers.run.call_args
    # By image ID, never by tag, with the snapshot's config, left in place.
    assert mb.args[0] == IMAGES[opengfw.OPENGFW_IMAGE]
    assert all(c.args[0] == IMAGES[opengfw.HARNESS_IMAGE] for c in client.containers.create.call_args_list)
    assert mb.kwargs["volumes"] == {str(cfg): {"bind": "/etc/opengfw", "mode": "ro"}}
    assert (cfg / "rules.yaml").exists()
    assert mb.kwargs["sysctls"]["net.ipv4.ip_forward"] == "1"
    cmds = [c.kwargs["command"] for c in client.containers.create.call_args_list]
    assert "ip route add 10.0.0.3/32 via 10.0.0.2" in cmds[1][2] and "--server 10.0.0.3:4433" in cmds[1][2] and "--runs 2" in cmds[1][2]
    assert "ip route add 10.0.0.5/32 via 10.0.0.2" in cmds[3][2]
    for c in made:
        c.remove.assert_called_once_with(force=True)


def test_opengfw_batch_stops_when_told():
    logs = [b'{"stage":"done","byte_exact":true}\n']
    client, made = docker_client(logs, ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    r = batch(client, [("a", b"{}"), ("b", b"{}")], 1, proceed=lambda l, res: False)
    assert list(r) == ["a"] and client.containers.create.call_count == 2
    for c in made:
        c.remove.assert_called_once_with(force=True)


TWO = b'{"stage":"done","byte_exact":true}\n{"stage":"handshake","error":"timeout"}\n'
ONE = b'{"stage":"done","byte_exact":true}\n'


@pytest.mark.parametrize("logs, kw, why", [
    (ONE, {"exit_code": 137}, "exited 137 after 1 of 2"),
    (TWO, {"exit_code": 137}, "exited 137 after 2 of 2"),
    (ONE, {"exit_code": 1}, "after 1 of 2"),
    (ONE, {"exit_code": 0}, "after 1 of 2"),
    (TWO + ONE, {"exit_code": 0}, "after 3 of 2"),
    (TWO, {"dies": ("server",)}, "server container stopped"),
    (TWO, {"dies": ("middlebox",)}, "middlebox container stopped"),
    # A server that printed its ready line and exited isn't ready.
    (TWO, {"stopped": ("server",)}, "server never got ready \\(exited\\)"),
])
def test_opengfw_batch_needs_every_trial_and_container(logs, kw, why):
    client, made = docker_client([logs], ["10.0.0.2", "10.0.0.3", "10.0.0.4"], **kw)
    with pytest.raises(opengfw.StageError, match=why):
        batch(client, [("a", b"{}")], 2)
    for c in made:
        c.remove.assert_called_once_with(force=True)


def test_opengfw_batch_accepts_normal_exits():
    for code in (0, 1):
        client, _ = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"], exit_code=code)
        assert batch(client, [("a", b"{}")], 2)["a"]["success_rate"] == 0.5


def test_clients_wait_for_their_server():
    # Each client is created only after its server printed its ready line.
    logs = [TWO, TWO]
    client, made = docker_client(logs, ["10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"])
    order = []
    create = client.containers.create.side_effect

    def tracked(*a, **k):
        c = create(*a, **k)
        if c.kind == "server":
            logs_fn = c.logs.side_effect

            def server_logs(stdout, stderr):
                if stdout:
                    order.append("ready-check")
                return logs_fn(stdout, stderr)

            c.logs.side_effect = server_logs
        else:
            order.append("client")
        return c

    client.containers.create.side_effect = tracked
    batch(client, [("a", b"{}"), ("b", b"{}")], 2)
    assert order == ["ready-check", "client", "ready-check", "client"]


@pytest.mark.parametrize("stopped", [(), ("server",)])
def test_a_server_that_never_gets_ready_is_the_stage_failing(stopped):
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"], ready=False, stopped=stopped)
    # A server that exited fails at once; one still starting, at the bound.
    bound = 30 if stopped else 0.3
    start = time.monotonic()
    with mock.patch.object(opengfw, "READY_TIMEOUT_S", bound), \
            pytest.raises(opengfw.StageError, match="server never got ready.*address in use"):
        batch(client, [("a", b"{}")], 2)
    assert time.monotonic() - start < 5
    assert [c.kind for c in made] == ["middlebox", "server"], "no client starts"
    for c in made:
        c.remove.assert_called_once_with(force=True)


SOURCES = {opengfw.OPENGFW_IMAGE: "f" * 64, opengfw.HARNESS_IMAGE: "h" * 64}


def labeled_client(labels):
    client = mock.MagicMock()
    client.images.get.side_effect = lambda tag: SimpleNamespace(id="id-" + tag, labels={opengfw.SOURCE_LABEL: labels[tag]})
    return client


def test_image_ids():
    client = labeled_client(SOURCES)
    with mock.patch.object(opengfw, "ensure_images") as ensure:
        ids = opengfw.image_ids(SOURCES, client, harness_context="/snap/harness-build")
    ensure.assert_called_once_with(client, SOURCES, "/snap/harness-build")
    assert ids == {opengfw.OPENGFW_IMAGE: "id-" + opengfw.OPENGFW_IMAGE, opengfw.HARNESS_IMAGE: "id-" + opengfw.HARNESS_IMAGE}
    client.images.get.side_effect = RuntimeError("gone")
    with mock.patch.object(opengfw, "ensure_images"), pytest.raises(opengfw.StageError, match="gone"):
        opengfw.image_ids(SOURCES, client)


@pytest.mark.parametrize("tag", [opengfw.HARNESS_IMAGE, opengfw.OPENGFW_IMAGE])
def test_image_ids_refuses_an_image_built_from_other_sources(tag):
    client = labeled_client({**SOURCES, tag: "0" * 64})
    with mock.patch.object(opengfw, "ensure_images"), pytest.raises(opengfw.StageError, match=f"{tag}.*run build.sh"):
        opengfw.image_ids(SOURCES, client)
    unlabeled = mock.MagicMock()
    unlabeled.images.get.side_effect = lambda t: SimpleNamespace(id="x", labels=None)
    with mock.patch.object(opengfw, "ensure_images"), pytest.raises(opengfw.StageError, match="run build.sh"):
        opengfw.image_ids(SOURCES, unlabeled)


def test_image_ids_builds_missing_images_labeled():
    import docker

    client = mock.MagicMock()
    client.images.get.side_effect = docker.errors.ImageNotFound("no")
    opengfw.ensure_images(client, SOURCES)
    labels = {c.kwargs["tag"]: c.kwargs["labels"][opengfw.SOURCE_LABEL] for c in client.images.build.call_args_list}
    assert labels == SOURCES


def test_image_ids_the_snapshot_wants(tmp_path):
    # The harness image's label must be the hash of the linux glamour-loop
    # the snapshot keeps, OpenGFW's that of its Dockerfile.
    linux = tmp_path / "glamour-loop-linux"
    linux.write_bytes(b"linux build")
    got = {}
    with mock.patch.object(opengfw, "HARNESS_BINARY", str(linux)), \
            mock.patch.object(opengfw, "image_ids", side_effect=lambda s, harness_context=None: got.update(s) or dict(IMAGES)):
        snap = snapshot.ensure(settings(tmp_path))
    with open(snap.dir + "/bin/glamour-loop-linux", "rb") as f:
        assert f.read() == b"linux build"
    # The harness label covers its Dockerfile too, as kept in the snapshot.
    dockerfile_sha = opengfw.sha256_file(opengfw.HARNESS_DOCKERFILE)
    binary_sha = hashlib.sha256(b"linux build").hexdigest()
    assert got == {opengfw.HARNESS_IMAGE: hashlib.sha256(f"{dockerfile_sha} {binary_sha}".encode()).hexdigest(),
                   opengfw.OPENGFW_IMAGE: opengfw.sha256_file(opengfw.OPENGFW_DOCKERFILE)}
    files = snap.manifest()["files"]
    assert files["bin/glamour-loop-linux"] == binary_sha and files["Dockerfile.harness"] == dockerfile_sha
    # With no linux build at all, an OpenGFW run isn't created.
    with mock.patch.object(opengfw, "HARNESS_BINARY", str(tmp_path / "none")), \
            pytest.raises(opengfw.StageError, match="run build.sh"):
        snapshot.ensure(settings(tmp_path, run="other"))


def _run_build_sh(tmp_path, daemon_arch, platform=None):
    """Runs a copy of build.sh in a scratch tree, with fake go and docker
    that record what they were asked: returns the docker builds' argument
    lists, the GOARCH of the linux build and the tree."""
    import shutil
    import stat

    root = tmp_path / "tree"
    co = root / "QUIC-Glamour"
    (co / "harness").mkdir(parents=True)
    (co / "evaluator_setup" / "harness").mkdir(parents=True)
    shutil.copy2(os.path.join(HERE, "build.sh"), co / "build.sh")
    shutil.copy2(opengfw.HARNESS_DOCKERFILE, co / "evaluator_setup" / "harness" / "Dockerfile.harness")
    og = root / "QUIC-SNI-Blocking" / "evaluator_setup" / "opengfw"
    og.mkdir(parents=True)
    shutil.copy2(opengfw.OPENGFW_DOCKERFILE, og / "Dockerfile.opengfw")
    fake = tmp_path / "fakebin"
    fake.mkdir()
    log = tmp_path / "log"
    qlog = shlex.quote(str(log))
    (fake / "go").write_text('#!/bin/sh\n'
                             'while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
                             f'echo "go GOOS=${{GOOS:-}} GOARCH=${{GOARCH:-}} $out" >> {qlog}\n'
                             'printf "binary for %s" "${GOARCH:-host}" > "$out"\n')
    (fake / "docker").write_text('#!/bin/sh\n'
                                 f'if [ "$1" = version ]; then echo {daemon_arch}; exit 0; fi\n'
                                 'printf "docker" >> ' f'{qlog}\n'
                                 f'for a in "$@"; do printf " [%s]" "$a" >> {qlog}; done\n'
                                 f'echo >> {qlog}\n')
    for f in ("go", "docker"):
        (fake / f).chmod((fake / f).stat().st_mode | stat.S_IEXEC)
    env = {k: v for k, v in os.environ.items() if k not in ("DOCKER_DEFAULT_PLATFORM", "GLAMOUR", "SKIP_DOCKER")}
    env["PATH"] = f"{fake}:{env['PATH']}"
    if platform:
        env["DOCKER_DEFAULT_PLATFORM"] = platform
    p = subprocess.run(["sh", str(co / "build.sh")], capture_output=True, text=True, env=env)
    lines = log.read_text().splitlines() if log.exists() else []
    builds = [l.split(" [")[1:] for l in lines if l.startswith("docker")]
    builds = [[a.rstrip("]") for a in b] for b in builds]
    goarch = [l.split("GOARCH=")[1].split()[0] for l in lines if l.startswith("go GOOS=linux")]
    return p, builds, goarch, co, og


@pytest.mark.parametrize("daemon, platform, want_platform, want_arch", [
    ("arm64", None, "linux/arm64", "arm64"),
    ("amd64", None, "linux/amd64", "amd64"),
    ("arm64", "linux/amd64", "linux/amd64", "amd64"),
    ("amd64", "linux/arm64/v8", "linux/arm64/v8", "arm64"),
])
def test_build_sh_builds_the_harness_for_one_platform(tmp_path, daemon, platform, want_platform, want_arch):
    p, builds, goarch, co, og = _run_build_sh(tmp_path, daemon, platform)
    assert p.returncode == 0, p.stderr
    assert goarch == [want_arch]
    harness = next(b for b in builds if "quic-glamour-harness:latest" in b)
    assert harness[harness.index("--platform") + 1] == want_platform


def test_build_sh_refuses_an_unsupported_platform(tmp_path):
    p, builds, _, _, _ = _run_build_sh(tmp_path, "amd64", "linux/riscv64")
    assert p.returncode != 0 and "unsupported platform" in p.stderr and builds == []


def test_build_sh_labels_the_images_as_the_snapshot_checks(tmp_path):
    p, builds, _, co, og = _run_build_sh(tmp_path, "arm64")
    assert p.returncode == 0, p.stderr
    labels = {}
    for b in builds:
        tag = b[b.index("-t") + 1]
        key, value = b[b.index("--label") + 1].split("=", 1)
        assert key == opengfw.SOURCE_LABEL
        labels[tag] = value
    harness_dir = co / "evaluator_setup" / "harness"
    assert labels == {
        opengfw.HARNESS_IMAGE: opengfw.harness_source(str(harness_dir / "Dockerfile.harness"), str(harness_dir / "glamour-loop")),
        opengfw.OPENGFW_IMAGE: opengfw.sha256_file(str(og / "Dockerfile.opengfw")),
    }
    # A Dockerfile change alone changes the harness label.
    with open(harness_dir / "Dockerfile.harness", "a") as f:
        f.write("# changed\n")
    assert opengfw.harness_source(str(harness_dir / "Dockerfile.harness"), str(harness_dir / "glamour-loop")) != labels[opengfw.HARNESS_IMAGE]


@built
def test_fake_harness_exits_as_the_real_one(tmp_path):
    spec = tmp_path / "drop.json"
    spec.write_text('{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"drop":{}}]}]}')
    empty = tmp_path / "empty.json"
    empty.write_text('{"shaping":1}')
    fake = Fake(cand_stage="handshake")
    for path in (empty, spec):
        argv = [LOOP, "loopback", "--spec", str(path), "--timeout", "2s"]
        real = subprocess.run(argv, capture_output=True, text=True)
        stage = json.loads(real.stdout)["stage"]
        assert real.returncode == (0 if stage == "done" else 1)
        assert fake(argv).returncode == real.returncode, path


def test_make_seeds_keeps_outputs_when_loading_fails(tmp_path):
    import make_seeds

    for d in ("scenarios", "seeds"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "old.json").write_text("{}")
    with pytest.raises(FileNotFoundError):
        make_seeds.write(str(tmp_path), str(tmp_path / "no-specs"), "blocked.example")
    assert (tmp_path / "scenarios" / "old.json").exists() and (tmp_path / "seeds" / "old.json").exists()


def test_opengfw_docker_errors_are_stage_errors():
    client = mock.MagicMock()
    client.containers.run.side_effect = RuntimeError("boom")
    with pytest.raises(opengfw.StageError, match="boom"):
        batch(client, [("a", b"{}")], 1)


# Prompt generation.

def test_system_message(tmp_path):
    vocab = '{"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "{vocab}"}'
    with mock.patch.object(make_config, "vocab", return_value=vocab):
        args = SimpleNamespace(scenario="dual-client-hello", country="ru", max_level=5, fitness="opengfw",
                               run_id=None, score_seeds=False, seed_results=None)
        cfg, initial, _ = make_config.build(args)
    msg = cfg["prompt"]["system_message"]
    assert vocab in msg and "TSPU" in msg and "client level 5" in msg
    assert '"sni": "none"' in msg and "OpenGFW" in msg
    assert "fuzzer" not in msg and "{" + "censor}" not in msg
    sc = cfg["scenario_config"]
    assert sc["scenario"] == "dual-client-hello" and sc["max_level"] == 5 and sc["run_id"] != "dev"
    assert initial.endswith("00-cv-dual-client-hello.json") and cfg["database"]["seed_programs_paths"][0] == initial


def test_seed_results_in_prompt(tmp_path):
    res = tmp_path / "r.json"
    res.write_text(json.dumps([{"seed": "05-cv-reserved-bits", "score": 0, "success_rate": 0, "family": "engine_tamper",
                                "stage": "opengfw", "error": ""}]))
    with mock.patch.object(make_config, "vocab", return_value="{}"):
        args = SimpleNamespace(scenario="rules-only", country="cn", max_level=6, fitness="opengfw",
                               run_id="r", score_seeds=False, seed_results=str(res))
        cfg, _, _ = make_config.build(args)
    assert "| 05-cv-reserved-bits | 0.000 | 0.00 | engine_tamper | opengfw |" in cfg["prompt"]["system_message"]
    assert len(cfg["database"]["seed_programs_paths"]) == 9


# With the real binaries: every seed compiles at its scenario's level and
# completes a loopback transfer.

@built
def test_seeds_compile_and_transfer(tmp_path):
    for path in sorted(glob.glob(os.path.join(HERE, "seeds", "*", "*.json"))):
        scenario = os.path.basename(os.path.dirname(path))
        s = evaluator.Settings(scenario=scenario, fitness="loopback", run_dir=str(tmp_path / scenario), run_id="seeds", loopback_runs=1)
        r = evaluator.evaluate(path, s)
        assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] >= 0.85, (path, r.artifacts)
        assert r.metrics["level"] <= 6


@built
def test_vocab_is_compact():
    v = make_config.vocab(GLAMOUR, 6)
    assert "\n" not in v and " " not in v.split('"')[0] and json.loads(v)["$schema"]


# OpenGFW in docker, opt in with QUIC_GLAMOUR_DOCKER=1 after build.sh: it
# blocks the unshaped control and the CRYPTO split and passes §4.8's high
# decoy, as in the paper's OpenGFW column.

@built
@pytest.mark.skipif(os.environ.get("QUIC_GLAMOUR_DOCKER") != "1", reason="set QUIC_GLAMOUR_DOCKER=1")
def test_opengfw_in_docker(tmp_path):
    s = evaluator.Settings(run_dir=str(tmp_path / "run"), run_id="docker")
    seeds = os.path.join(HERE, "seeds", "rules-only")
    decoy = evaluator.evaluate(os.path.join(seeds, "08-cv-decoy-high-offset.json"), s)
    assert decoy.artifacts["stage"] == "opengfw" and decoy.metrics["success_rate"] == 1.0, decoy.artifacts
    split = evaluator.evaluate(os.path.join(seeds, "06-cv-crypto-split.json"), s)
    assert split.artifacts["stage"] == "opengfw" and split.metrics["success_rate"] == 0.0, split.artifacts


@pytest.mark.parametrize("stopped", [(), ("middlebox",)])
def test_controls_wait_for_the_middlebox_to_filter(stopped):
    # A middlebox that never installs its NFQUEUE rule, or exits, fails the
    # stage before any server or client starts.
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"], filtering=False, stopped=stopped)
    start = time.monotonic()
    with mock.patch.object(opengfw, "READY_TIMEOUT_S", 0.3), \
            pytest.raises(opengfw.StageError, match="middlebox"):
        batch(client, [("a", b"{}")], 2)
    assert time.monotonic() - start < 5
    assert [c.kind for c in made] == ["middlebox"], "nothing starts before the middlebox filters"
    made[0].remove.assert_called_once_with(force=True)


def test_middlebox_filtering_is_checked_before_the_first_server():
    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    batch(client, [("a", b"{}")], 2)
    made[0].exec_run.assert_called_with(["sh", "-c", "iptables-save | grep -q NFQUEUE"])


def test_logs_stay_in_the_run():
    # OpenEvolve logs under each search's own output directory.
    import yaml

    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")) as f:
        assert yaml.safe_load(f)["log_dir"] is None


def test_ensure_images_builds_the_harness_from_the_given_context():
    import docker

    client = mock.MagicMock()
    client.images.get.side_effect = docker.errors.ImageNotFound("missing")
    opengfw.ensure_images(client, SOURCES, "/snap/harness-build")
    paths = {c.kwargs["tag"]: c.kwargs["path"] for c in client.images.build.call_args_list}
    assert paths[opengfw.HARNESS_IMAGE] == "/snap/harness-build"
    assert paths[opengfw.OPENGFW_IMAGE] == opengfw.OPENGFW_SETUP
