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
import harnesses  # noqa: E402
import make_config  # noqa: E402
import ladder  # noqa: E402
import middlebox  # noqa: E402
import snapshot  # noqa: E402

GLAMOUR = os.path.join(HERE, "bin", "glamour")
LOOP = os.path.join(HERE, "bin", "glamour-loop")
EVAL = os.path.join(HERE, "bin", "glamour-eval")
built = pytest.mark.skipif(not (os.path.exists(GLAMOUR) and os.path.exists(LOOP)), reason="run build.sh first")
built_eval = pytest.mark.skipif(not (os.path.exists(GLAMOUR) and os.path.exists(EVAL)),
                                reason="run build.sh first, without SKIP_GLAMOUR_EVAL")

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
        "assert cfg.database.feature_dimensions == ['success_rate', 'family', 'ladder_rung'], "
        "cfg.database.feature_dimensions\n"
        f"assert cfg.database.feature_bins['family'] == {families.NUM_FAMILIES}\n"
        f"assert cfg.database.feature_bounds['family'] == [0, {families.NUM_FAMILIES}]\n"
        f"assert cfg.database.feature_bins['ladder_rung'] == {ladder.LADDER_BINS}\n"
        f"assert cfg.database.feature_bounds['ladder_rung'] == [0, {ladder.LADDER_BINS}]\n"
        "assert cfg.database.feature_bounds['success_rate'] == [0, 1]\n")


def test_ladder_feature_bins_each_position_alone():
    # In the fork, with the config's fixed bounds: passing none, and each
    # rung's position, each its own cell whatever values came before.
    in_fork_openevolve(
        "from openevolve.config import load_config\n"
        "from openevolve.database import Program, ProgramDatabase\n"
        f"cfg = load_config({os.path.join(HERE, 'config.yaml')!r})\n"
        "cfg.database.in_memory = True\n"
        "db = ProgramDatabase(cfg.database)\n"
        "def coords(i, rung):\n"
        "    p = Program(id=f'p{i}', code=str(i), language='json',\n"
        "                metrics={'combined_score': 0.5, 'success_rate': 0.5, 'family': 3.0, 'ladder_rung': float(rung)})\n"
        "    return db._calculate_feature_coords(p)[2]\n"
        f"for i, rung in enumerate([4, 0, 2, 1, 3, 0, 4]):\n"
        "    assert coords(i, rung) == rung, (rung, coords(i, rung))\n")


def test_ladder_positions():
    # The feature is the highest position passed, whether or not the rungs
    # below were, 0 for none; opengfw counts toward the mean only.
    assert ladder.LADDER_BINS == 5
    assert [ladder.RUNGS[n].position for n in ("gfw-2025", "tspu-2026", "next-sni", "next-shape")] == [1, 2, 3, 4]
    assert ladder.RUNGS["opengfw"].position is None
    assert ladder.highest_passed({"gfw-2025": {"passed": False}, "tspu-2026": {"passed": True}}) == 2
    assert ladder.highest_passed({"gfw-2025": {"passed": True}, "tspu-2026": {"passed": False}}) == 1
    assert ladder.highest_passed({"gfw-2025": {"passed": False}, "opengfw": {"passed": True}}) == 0
    assert ladder.highest_passed({}) == 0


@pytest.mark.parametrize("rate, passed", [(0.0, False), (1 / 3, False), (0.5, True), (2 / 3, True), (1.0, True)])
def test_a_rung_is_passed_by_half_its_runs(rate, passed):
    k = 6 if rate == 0.5 else 3
    got = ladder.judge(ladder.RUNGS["tspu-2026"], og_result(rate, k=k), [], k, 1500, [])
    assert got["passed"] is passed and got["success_rate"] == pytest.approx(rate)


@built
def test_family_table_covers_vocab():
    # Every entry the newest vocabulary has is classified, so no spec lands
    # in unknown, and the table names no entry the vocabulary lacks.
    out = subprocess.run([GLAMOUR, "vocab"], capture_output=True, text=True, check=True).stdout
    names = {e["name"] for e in json.loads(out)["x-glamour"]["entries"]}
    assert names, "no entries in the schema"
    assert sorted(names - set(families.FAMILY_OF)) == []
    assert sorted(set(families.FAMILY_OF) - names) == []


IMAGES = {"quic-glamour-opengfw:latest": "sha256:aaa", "quic-glamour-harness:latest": "sha256:bbb",
          "quic-glamour-censorlab:latest": "sha256:ccc"}
EVAL_IMAGES = {**IMAGES, harnesses.GLAMOUR_EVAL.image: "sha256:eee"}


@pytest.fixture(autouse=True)
def fake_images(request, tmp_path_factory):
    """Image IDs without docker, and a linux glamour-loop to freeze, except
    where those themselves are tested."""
    if request.node.name.startswith(("test_ladder_in_docker", "test_image_ids")):
        yield
        return
    linux = tmp_path_factory.mktemp("harness") / "glamour-loop"
    linux.write_bytes(b"glamour-loop for linux")
    with mock.patch.object(middlebox, "image_ids", return_value=dict(IMAGES)) as m, \
            mock.patch.object(middlebox, "harness_binary", return_value=str(linux)):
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
    with open(os.path.join(snap.opengfw_config, "rules.yaml")) as f:
        assert '"blocked.example"' in f.read()
    assert os.path.exists(os.path.join(snap.opengfw_config, "config.toml"))
    m = snap.manifest()
    assert m["images"] == IMAGES
    for rel in ("bin/glamour", "bin/glamour-loop", "scenario.json", "rungs/gfw-2025.py", "rungs/tspu-2026.py",
                "opengfw/rules.yaml", "opengfw/config.toml", "settings.json"):
        with open(os.path.join(snap.dir, rel), "rb") as f:
            assert m["files"][rel] == hashlib.sha256(f.read()).hexdigest(), rel
    # The run fixes its rungs, pins each script by hash, and names the
    # CensorLab build its image must carry.
    assert snap.rungs() == ["gfw-2025", "tspu-2026", "opengfw"]
    assert m["rungs"]["scripts"] == {n: m["files"][f"rungs/{n}.py"] for n in ("gfw-2025", "tspu-2026")}
    assert m["rungs"]["censorlab"] == middlebox.CENSORLAB_SOURCE
    sources = fake_images.call_args.args[0]
    assert sources[middlebox.CENSORLAB_IMAGE] == middlebox.CENSORLAB_SOURCE
    assert set(sources) == set(IMAGES)
    with open(os.path.join(snap.rungs_dir, "gfw-2025.py")) as f:
        script = f.read()
    assert 'BLOCKED = "blocked.example"' in script and "ONSET_S = 1.0" in script and "{{" not in script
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
    """A changed rule file, rung script, binary, scenario or setting, or a
    retagged image, in the checkout during a run: the run still evaluates
    from its snapshot."""
    import shutil

    rungs_dir = tmp_path / "rungs"
    shutil.copytree(ladder.RUNGS_DIR, rungs_dir)
    rules_dir = tmp_path / "opengfw"
    (rules_dir / "config").mkdir(parents=True)
    for n in ("rules.yaml", "config.toml"):
        with open(os.path.join(middlebox.OPENGFW_SETUP, "config", n)) as f:
            (rules_dir / "config" / n).write_text(f.read())
    with mock.patch.object(middlebox, "OPENGFW_SETUP", str(rules_dir)), \
            mock.patch.object(ladder, "RUNGS_DIR", str(rungs_dir)):
        first = snapshot.ensure(settings(tmp_path))
        before = {rel: h for rel, h in first.manifest()["files"].items()}
        first_images = first.images()

        (rules_dir / "config" / "rules.yaml").write_text("- name: changed\n  action: allow\n  expr: true\n")
        (rungs_dir / "gfw-2025.py").write_text("def process(packet):\n    return 'drop'\n")
        (tmp_path / "glamour").write_bytes(b"glamour v2")
        (tmp_path / "loop").write_bytes(b"loop v2")
        fake_images.return_value = {**IMAGES, "quic-glamour-opengfw:latest": "sha256:retagged"}
        again = snapshot.ensure(settings(tmp_path, fitness="loopback", ladder_runs=9, rungs=["opengfw"]))

    assert again.manifest()["files"] == before
    assert again.images() == first_images == IMAGES
    assert again.settings.fitness == "ladder" and again.settings.ladder_runs == 3
    assert again.rungs() == ["gfw-2025", "tspu-2026", "opengfw"]
    with open(os.path.join(again.opengfw_config, "rules.yaml")) as f:
        assert "blocked.example" in f.read()

    # And evaluations use the snapshot's binaries, scripts, configs and
    # images.
    fake, batch = Fake(), FakeBatch()
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", batch):
        evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert {a[0] for a in fake.calls} == {again.glamour, again.harness}
    assert [c.rung for c in batch.calls] == ["gfw-2025", "tspu-2026", "opengfw"]
    assert all(c.images == IMAGES for c in batch.calls)
    assert [c.config_dir for c in batch.calls] == [again.rungs_dir, again.rungs_dir, again.opengfw_config]


def test_a_rung_script_changed_in_the_snapshot_is_refused(tmp_path):
    snap = snapshot.ensure(settings(tmp_path))
    with open(os.path.join(snap.rungs_dir, "tspu-2026.py"), "a") as f:
        f.write("# edited\n")
    with pytest.raises(middlebox.StageError, match="differs"):
        snap.backend("tspu-2026")
    assert snap.backend("gfw-2025")[1] == snap.rungs_dir


def test_scenario_base_is_the_snapshots(tmp_path):
    import shutil

    co = tmp_path / "checkout"
    shutil.copytree(os.path.join(HERE, "scenarios"), co / "scenarios")
    with mock.patch.object(snapshot, "HERE", str(co)), mock.patch.object(evaluator, "HERE", str(co)):
        snapshot.ensure(settings(tmp_path))
        (co / "scenarios" / "rules-only.json").write_text('{"shaping": 1, "transport": {"tls": {"sni": "none"}}}')
        with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", FakeBatch()):
            r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "ladder", r.artifacts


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
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", batch):
        r1 = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="one"))
        assert evaluator.accept_result(r1.metrics, r1.artifacts, settings(tmp_path, run="one"))
        r1b = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="one"))
        r2 = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="two"))
    assert "cached" not in r1.artifacts and "cached" in r1b.artifacts and "cached" not in r2.artifacts
    assert len(batch.calls) == 2 * 3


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
    fake_images.side_effect = middlebox.StageError("no daemon")
    assert snapshot.open_run(snap.run_dir).images() == IMAGES


def test_a_loopback_run_freezes_no_images(tmp_path, fake_images):
    snap = snapshot.ensure(settings(tmp_path, fitness="loopback"))
    assert snap.manifest()["images"] is None and not fake_images.called
    with pytest.raises(middlebox.StageError, match="froze no docker images"):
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
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", FakeBatch()):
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
    bad.write_text("scenario_config:\n  scenario: punycode-hex\n  fitness: ladder\n  transfer_bytes: 1\n")
    monkeypatch.setenv("QUIC_GLAMOUR_CONFIG", str(bad))
    monkeypatch.setenv(evaluator.RUN_ENV, str(tmp_path / "run"))
    with mock.patch("subprocess.run", Fake(cand_wire=100_000)), mock.patch.object(middlebox, "run_batch") as og:
        r = evaluator.evaluate(candidate(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 1.0 and not og.called
    bad.unlink()
    with mock.patch("subprocess.run", Fake(cand_wire=100_000)):
        r = evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES))
    assert r.artifacts["stage"] == "loopback"


# The cache.

def test_cache_key():
    assert gs.cache_key("h" * 64, "ladder") == gs.cache_key("h" * 64, "ladder")
    assert gs.cache_key("h" * 64, "ladder") != gs.cache_key("h" * 64, "loopback")
    assert gs.cache_key("h" * 64, "ladder") != gs.cache_key("i" * 64, "ladder")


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
    a = gs.ResultCache(str(tmp_path), "docker-ladder")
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
       "datagrams_attempted": 9, "max_datagram": 1232, "error": "timeout: no recent network activity"}
LATE_CUT = {"stage": "late", "byte_exact": True, "wire_bytes": 140000, "wire_bytes_out": 71000, "wire_bytes_in": 69000,
            "max_datagram": 1232, "error": "late exchange: deadline exceeded"}
DONE = {"stage": "done", "byte_exact": True, "wire_bytes": 140000, "wire_bytes_out": 71000, "wire_bytes_in": 69000,
        "max_datagram": 1232, "late_bytes": 1024}
RUNGS = ["gfw-2025", "tspu-2026", "opengfw"]


def og_result(rate, k=3, fail=CUT):
    ok = round(rate * k)
    return {"runs": [dict(DONE) for _ in range(ok)] + [dict(fail) for _ in range(k - ok)]}


def rung_of(backend):
    if backend.name == "opengfw":
        return "opengfw"
    import re

    return re.search(r"/cfg/(\S+)\.py", backend.start).group(1)


class FakeBatch:
    """Stands in for middlebox.run_batch: each spec's runs by label, or by
    (rung, label), with flows on the ports the batch took; the rung logs a
    block on every run of the blocked control and every failed candidate
    run, unless logged is False. Honors proceed as the real one does."""

    def __init__(self, candidate=2 / 3, negative=None, positive=None, logged=True):
        self.candidate = candidate
        self.results = {evaluator.NEGATIVE: negative or og_result(0.0), evaluator.POSITIVE: positive or og_result(1.0)}
        self.logged = logged
        self.extra_verdicts = []
        self.calls, self.executed, self.ports, self.harnesses = [], [], [], []

    def result(self, rung, label):
        r = self.results.get((rung, label)) or self.results.get(label)
        if r is None:
            c = self.candidate.get(rung, 0.0) if isinstance(self.candidate, dict) else self.candidate
            r = c if isinstance(c, dict) else og_result(c)
        return {"runs": [dict(x) for x in r["runs"]]}

    def __call__(self, backend, specs, images, config_dir, ports, runs, nbytes, timeout, late_after_s=0.0,
                 late_timeout_s=5.0, proceed=None, client=None, deadline=None, harness=None):
        rung = rung_of(backend)
        self.harnesses.append(harness.name)
        self.calls.append(SimpleNamespace(rung=rung, specs=specs, images=images, config_dir=config_dir,
                                          late_after_s=late_after_s, deadline=deadline, runs=runs))
        out, verdicts = {}, []
        for spec in specs:
            self.executed.append((rung, spec.label))
            res = self.result(rung, spec.label)
            mine = ports.take(runs)
            self.ports += mine
            for i, r in enumerate(res["runs"]):
                r["local_addr"] = f"10.0.0.9:{40000 + len(self.ports) * 10 + i}"
                r["server_addr"] = f"10.0.0.8:{mine[i] if i < len(mine) else 1}"
                if self.logged and (spec.label == evaluator.NEGATIVE or
                                    (spec.label == evaluator.CANDIDATE and r.get("stage") != "done")):
                    kind = middlebox.TRIGGER if self.logged == "trigger" else middlebox.BLOCK
                    verdicts.append(middlebox.Verdict(kind, r["local_addr"], r["server_addr"],
                                                      middlebox.MEASURED, "x"))
                for (vr, vl, kind, basis) in self.extra_verdicts:
                    if vr == rung and vl == spec.label:
                        verdicts.append(middlebox.Verdict(kind, r["local_addr"], r["server_addr"], basis, "x"))
            out[spec.label] = {"runs": res["runs"], "ports": mine, "sni": spec.sni}
            if proceed is not None and not proceed(spec.label, out[spec.label], list(verdicts)):
                break
        return middlebox.Batch(out, verdicts)

    def ran(self, label, rung=None):
        return [l for r, l in self.executed if l == label and rung in (None, r)]


def test_evaluate_scores_the_ladder(tmp_path):
    fake, batch = Fake(), FakeBatch(candidate={"gfw-2025": 1.0, "tspu-2026": 1 / 3, "opengfw": 2 / 3})
    path = candidate(tmp_path)
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(path, settings(tmp_path))
        assert r.artifacts["stage"] == "ladder"
        # The mean over the rungs.
        assert r.metrics["success_rate"] == pytest.approx(2 / 3)
        assert r.metrics["rate_gfw_2025"] == 1.0 and r.metrics["rate_tspu_2026"] == pytest.approx(1 / 3)
        assert r.metrics["overhead_ratio"] == pytest.approx(0.1)
        assert r.metrics["combined_score"] == pytest.approx(2 / 3 - 0.05 * 0.09)
        assert r.metrics["family"] == families.FAMILY_OF["tamper"]
        # gfw-2025 passed (position 1), tspu-2026 didn't; opengfw passed,
        # and counts for no position.
        assert r.metrics["ladder_rung"] == 1.0
        assert evaluator.VOID not in r.metrics
        assert json.loads(r.artifacts["rung tspu-2026"])["passed"] is False
        # Each rung its own batch, in the run's order, controls first, each
        # control the empty spec, with its own SNI.
        assert [c.rung for c in batch.calls] == RUNGS
        for c in batch.calls:
            assert [sp.label for sp in c.specs] == [evaluator.NEGATIVE, evaluator.POSITIVE, evaluator.CANDIDATE]
            assert c.specs[0].data == c.specs[1].data == evaluator.EMPTY_SPEC
            assert [sp.sni for sp in c.specs] == ["blocked.example", "allowed.example", "blocked.example"]
            with open(path) as f:
                assert c.specs[2].data == gs.strip_markers(f.read()).encode()
        # The late exchange waits each rung's onset plus the margin.
        assert [c.late_after_s for c in batch.calls] == [ladder.GFW_ONSET_S + 1.0, 1.0, 1.0]
        # Every run of the evaluation had a server port of its own, below
        # the client's source ports.
        assert len(batch.ports) == len(set(batch.ports)) == 3 * 3 * 3
        assert all(20000 <= p < 32000 for p in batch.ports)

        # Accepted, then the same content under another name: cached,
        # nothing runs.
        evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))
        calls = len(fake.calls)
        p = tmp_path / "renamed.json"
        p.write_text(gs.format_candidate({"shaping": 1}, RULES, name="other"))
        r2 = evaluator.evaluate(str(p), settings(tmp_path))
        assert r2.metrics == r.metrics and "cached" in r2.artifacts
        assert len(batch.calls) == 3 and fake.count("loopback") == 3 + 3 and len(fake.calls) == calls + 1


def test_the_evaluation_never_writes_the_cache(tmp_path):
    # Only accept_result does, as OpenEvolve's fork calls it.
    batch = FakeBatch()
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        again = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "cached" not in again.artifacts and len(batch.calls) == 6
    assert not os.path.exists(tmp_path / "run" / "cache")
    assert evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))


@pytest.mark.parametrize("metrics, artifacts", [
    ({evaluator.VOID: True}, {"stage": "void"}),
    # The mark alone keeps a result out, whatever stage it names.
    ({evaluator.VOID: True}, {"stage": "ladder"}),
    ({"timeout": True}, {"stage": "ladder"}),
    ({"evaluation_failed": True}, {"stage": "ladder"}),
    ({}, {"stage": "compile"}),
    ({}, {"stage": "ladder", "cached": "/run"}),
    ({}, {"stage": "ladder", "content_hash": ""}),
    # OpenEvolve mixed LLM feedback into it: a hit would mix it in again.
    ({"llm_average": 0.24, "llm_quality": 0.24}, {"stage": "ladder"}),
])
def test_accept_result_writes_only_a_scored_result(tmp_path, metrics, artifacts):
    snapshot.ensure(settings(tmp_path))
    artifacts = {"content_hash": "c" * 64, **artifacts}
    assert not evaluator.accept_result({"combined_score": 0.5, **metrics}, artifacts, settings(tmp_path))
    assert not os.path.exists(tmp_path / "run" / "cache")


def test_controls_run_with_every_candidate_on_every_rung(tmp_path):
    fake, batch = Fake(), FakeBatch()
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", batch):
        evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES), settings(tmp_path))
    assert [c.rung for c in batch.calls] == RUNGS * 2
    for c in batch.calls:
        assert [sp.label for sp in c.specs] == [evaluator.NEGATIVE, evaluator.POSITIVE, evaluator.CANDIDATE]


def test_loopback_fitness_never_stands_in_for_the_ladder(tmp_path):
    import shutil

    fake, batch = Fake(cand_wire=100_000), FakeBatch(candidate=0.0)
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", batch):
        smoke = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="smoke", fitness="loopback"))
        assert smoke.metrics["combined_score"] == 1.0 and not batch.calls
        assert evaluator.accept_result(smoke.metrics, smoke.artifacts, settings(tmp_path, run="smoke"))
        # The smoke run's settings are frozen: a config now saying ladder
        # doesn't change the run.
        again = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="smoke"))
        assert "cached" in again.artifacts and not batch.calls
        # Its results, copied into a ladder run's cache, aren't that run's.
        snapshot.ensure(settings(tmp_path, run="real"))
        shutil.copytree(tmp_path / "smoke" / "cache", tmp_path / "real" / "cache")
        real = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="real"))
    assert "cached" not in real.artifacts and real.metrics["combined_score"] == 0.0
    assert len(batch.calls) == 3


@pytest.mark.parametrize("stage, whose", [
    ("args", "infra"), ("compile", "infra"), ("listen", "infra"), ("dial", "infra"), ("none", "infra"),
    ("serve", "spec"), ("handshake", "spec"), ("transfer", "spec"), ("late", "spec"),
])
def test_harness_stages_are_classified(tmp_path, stage, whose):
    with mock.patch("subprocess.run", Fake(cand_stage=stage)), mock.patch.object(middlebox, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    if whose == "infra":
        assert r.artifacts["stage"] == "void" and stage in r.artifacts["error"] and r.metrics[evaluator.VOID]
    else:
        assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0
        assert evaluator.VOID not in r.metrics
    # Only the candidate's own failures are cached, once accepted.
    assert evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path)) == (whose == "spec")
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert ("cached" in r.artifacts) == (whose == "spec")


def test_every_harness_stage_is_classified():
    with open(os.path.join(HERE, "harness", "main.go")) as f:
        src = f.read()
    import re

    stages = set(re.findall(r'^\tStage\w+\s+= "(\w+)"$', src, re.M))
    assert stages and stages == set(evaluator.STAGES)


@pytest.mark.parametrize("label", ["blocked control", "allowed control", "candidate"])
@pytest.mark.parametrize("stage", ["dial", "args", "listen"])
def test_infra_stage_in_a_batch_is_void(tmp_path, label, stage):
    bad = og_result(0.0, fail={"stage": stage, "error": "socket: too many open files"})
    batch = FakeBatch()
    batch.results[("tspu-2026", label)] = bad
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and stage in r.artifacts["error"] and r.metrics["combined_score"] == 0
    assert r.metrics[evaluator.VOID] is True
    # The rung's batch ran again, void_retries times, then the candidate
    # was void; the rung after it never ran.
    assert [c.rung for c in batch.calls] == ["gfw-2025"] + ["tspu-2026"] * 3
    assert not evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))


def test_loopback_needs_no_docker(tmp_path, fake_images):
    snapshot.ensure(settings(tmp_path))
    # Docker goes down after the run froze its images.
    fake_images.side_effect = middlebox.StageError("no daemon")
    down = mock.Mock(side_effect=middlebox.StageError("docker: no daemon"))
    with mock.patch("subprocess.run", Fake(cand_stage="handshake")), mock.patch.object(middlebox, "run_batch", down):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0 and not down.called
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", down):
        r = evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "no daemon" in r.artifacts["error"] and r.metrics[evaluator.VOID]
    # A loopback run needs docker at no point, creation included.
    with mock.patch("subprocess.run", Fake(cand_wire=100_000)):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="smoke", fitness="loopback"))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 1.0
    assert snapshot.open_run(str(tmp_path / "smoke")).manifest()["images"] is None


@pytest.mark.parametrize("negative, logged, why", [
    # A run that got through.
    (og_result(1 / 3), True, "didn't fail as a drop"),
    # One that sent nothing.
    (og_result(0.0, fail={**CUT, "wire_bytes_out": 0, "wire_bytes": 0}), True, "didn't fail as a drop"),
    # A refusal, not a drop.
    (og_result(0.0, fail={**CUT, "error": "read udp: connection refused"}), True, "didn't fail as a drop"),
    # A harness error, not a timeout.
    (og_result(0.0, fail={**CUT, "error": "tls: handshake failure"}), True, "didn't fail as a drop"),
    (og_result(0.0, fail={"stage": "none", "error": "exit 1"}), True, "failed at none"),
    ({"runs": [CUT, CUT]}, True, "2 of 3 runs"),
    # Timeouts the rung's own log doesn't account for.
    (og_result(0.0), False, "records no drop"),
    # A trigger alone: gfw-2025 schedules its block and drops nothing then.
    (og_result(0.0), "trigger", "records no drop"),
])
def test_blocked_control_must_be_blocked_by_the_rung(tmp_path, negative, logged, why):
    fake, batch = Fake(), FakeBatch(logged=logged)
    batch.results[("gfw-2025", evaluator.NEGATIVE)] = negative
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        assert r.artifacts["stage"] == "void" and why in r.artifacts["error"], r.artifacts
        assert r.metrics["combined_score"] == 0 and r.metrics[evaluator.VOID]
        assert not batch.ran(evaluator.POSITIVE) and not batch.ran(evaluator.CANDIDATE)
        assert len(batch.calls) == 3
        # Never cached: with the rung behaving, the next evaluation runs.
        assert not evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))
        del batch.results[("gfw-2025", evaluator.NEGATIVE)]
        batch.logged = True
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "ladder" and len(batch.calls) == 6


def test_a_blocked_control_cut_late_counts(tmp_path):
    # Under gfw-2025 the block starts after the Initial: the control can
    # finish its transfer and fail only its late exchange.
    batch = FakeBatch()
    batch.results[("gfw-2025", evaluator.NEGATIVE)] = og_result(0.0, fail=LATE_CUT)
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "ladder", r.artifacts


def test_a_void_rung_runs_again_and_then_scores(tmp_path):
    batch = FakeBatch()
    flaky = iter([og_result(1.0), og_result(0.0)])
    real = batch.result

    def result(rung, label):
        if rung == "tspu-2026" and label == evaluator.NEGATIVE:
            return next(flaky)
        return real(rung, label)

    batch.result = result
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "ladder" and evaluator.VOID not in r.metrics
    assert [c.rung for c in batch.calls] == ["gfw-2025", "tspu-2026", "tspu-2026", "opengfw"]


def test_void_retries_are_bounded(tmp_path):
    batch = FakeBatch(positive=og_result(2 / 3))
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, void_retries=1))
    assert r.metrics[evaluator.VOID] and "stayed void after 2 batches" in r.artifacts["error"]
    assert "allowed control failed" in r.artifacts["error"]
    assert [c.rung for c in batch.calls] == ["gfw-2025"] * 2 and not batch.ran(evaluator.CANDIDATE)


def test_allowed_control_must_pass(tmp_path):
    fake, batch = Fake(), FakeBatch(positive=og_result(2 / 3))
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "allowed control failed" in r.artifacts["error"]
    assert r.metrics["combined_score"] == 0 and not batch.ran(evaluator.CANDIDATE)


def test_drop_failure():
    assert ladder.drop_failure(CUT)
    assert ladder.drop_failure({**CUT, "error": "context deadline exceeded"})
    assert ladder.drop_failure({**CUT, "stage": "transfer"})
    assert ladder.drop_failure(LATE_CUT)
    assert not ladder.drop_failure({**CUT, "stage": "dial"})
    assert not ladder.drop_failure({**CUT, "stage": "done"})
    assert not ladder.drop_failure({**CUT, "wire_bytes_out": 0})
    assert not ladder.drop_failure({**CUT, "error": "connection refused"})
    assert not ladder.drop_failure({**CUT, "error": "timeout: port unreachable"})
    assert not ladder.drop_failure({**CUT, "error": ""})
    # Closed, when the harness says it, decides over the error's wording.
    for closed in ("idle", "reset", "unreachable"):
        for stage in ("transfer", "late"):
            assert ladder.drop_failure({**CUT, "stage": stage, "error": "refused", "closed": closed}), (closed, stage)
        assert not ladder.drop_failure({**CUT, "stage": "late", "wire_bytes_out": 0, "closed": closed})
    for closed in ("peer", "local", "new"):
        assert not ladder.drop_failure({**CUT, "stage": "late", "closed": closed}), closed


def test_blocked_by_needs_the_rungs_own_block_on_the_flow():
    run = {**CUT, "local_addr": "10.0.0.9:40001", "server_addr": "10.0.0.8:20001"}
    block = middlebox.Verdict(middlebox.BLOCK, "10.0.0.9:40001", "10.0.0.8:20001", middlebox.MEASURED, "trigger")
    assert ladder.blocked_by(run, ladder.by_flow([block]))
    # Another flow's block, or a pass on this one, isn't this run's block.
    other = block._replace(dst="10.0.0.8:20002")
    assert not ladder.blocked_by(run, ladder.by_flow([other]))
    assert not ladder.blocked_by(run, ladder.by_flow([block._replace(kind=middlebox.PASS)]))
    assert not ladder.blocked_by({**run, "error": "connection refused"}, ladder.by_flow([block]))


def test_evaluate_compile_error_scores_zero(tmp_path):
    fake = Fake(check={"spec": "s", "ok": False, "error": "s: level 5 is above --max-level 4"})
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch") as og:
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
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", FakeBatch()):
        evaluator.evaluate(str(p), settings(tmp_path))
    assert fake.checked == gs.strip_markers(text).encode()


def test_evaluate_loopback_failure(tmp_path):
    fake = Fake(cand_stage="handshake")
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0
    assert r.metrics["family"] == families.FAMILY_OF["tamper"]
    assert not og.called


def test_evaluate_every_loopback_run_must_pass(tmp_path):
    fake = Fake(cand_stage=["done", "transfer", "done"])
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0
    assert "transfer (not byte-exact)" in r.artifacts["loopback"]
    assert not og.called


def test_evaluate_notes_count_against(tmp_path):
    fake = Fake(check={**CHECK_OK, "notes": ["rules[1] never fires"], "warnings": ["w"]}, cand_wire=100_000)
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", FakeBatch(candidate=1.0)):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics["combined_score"] == pytest.approx(0.81)
    assert "never fires" in r.artifacts["compile_notes"]


def test_evaluate_docker_failure_isnt_cached(tmp_path):
    fake = Fake()

    def broken(*a, **k):
        raise middlebox.StageError("docker: no daemon")

    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", broken):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "no daemon" in r.artifacts["error"]
    assert r.metrics["combined_score"] == 0 and r.metrics[evaluator.VOID]
    assert not evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "cached" not in r.artifacts and r.artifacts["stage"] == "ladder"


def test_evaluate_loopback_fitness(tmp_path):
    fake = Fake(cand_wire=100_000)
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch") as og:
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
    with mock.patch("subprocess.run", call), mock.patch.object(middlebox, "run_batch") as batch:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and "isn't scored or cached" in r.artifacts["error"], r.artifacts
    assert r.metrics["combined_score"] == 0 and not batch.called and r.metrics[evaluator.VOID]
    assert not evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))
    # A retry with the tool working runs the candidate again and scores it.
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "cached" not in r.artifacts and r.artifacts["stage"] == "ladder"


def test_candidate_failure_reported_by_the_harness_is_cached(tmp_path):
    with mock.patch("subprocess.run", Fake(cand_stage="handshake")):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback"
    assert evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))
    with mock.patch("subprocess.run", Fake()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "cached" in r.artifacts and r.artifacts["stage"] == "loopback"


def test_middlebox_infrastructure_failure_is_void(tmp_path):
    def broken(*a, **k):
        raise middlebox.StageError("candidate: the client exited 137 after 1 of 3 runs")

    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", broken):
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
                                                           "evaluator_setup", ".pytest_cache", ".lantern-box",
                                                           "*-linux-amd64"))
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
    (co / "config.yaml").write_text("scenario_config:\n  scenario: punycode-hex\n  fitness: ladder\n")
    (co / "seeds" / "rules-only" / "04-builtin-initial-decoy.json").write_text("not json")
    (co / "evaluator.py").write_text("def evaluate(p):\n    raise SystemExit('the checkout evaluator ran')\n")

    # A second make_config doesn't reuse the run.
    again = subprocess.run([py, str(co / "make_config.py"), "--out", str(out), "--fitness", "ladder"],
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


# The middlebox stage, with docker mocked.

def test_parse_runs_and_success_rate():
    out = 'listening\n{"stage":"done","byte_exact":true}\n{"stage":"done","byte_exact":false}\n{"x":1}\n{"stage":"handshake"}\n'
    runs = gs.parse_runs(out)
    assert len(runs) == 3
    assert ladder.success_rate(runs, 3, 1500) == pytest.approx(1 / 3)
    assert ladder.success_rate(runs[:1], 4, 1500) == 0.25
    # A run that sent a datagram the path can't carry whole doesn't count.
    assert ladder.success_rate([{**runs[0], "max_datagram": 1473}], 1, 1500) == 0
    assert ladder.success_rate([{**runs[0], "max_datagram": 1472}], 1, 1500) == 1


def test_render_config_has_the_domain(tmp_path):
    middlebox.render_config(str(tmp_path / "cfg"), "blocked.example")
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


def batch(client, specs, runs, config_dir="/snap/opengfw", backend=None, ports=None, **kw):
    specs = [middlebox.Spec(l, d, "blocked.example") for l, d in specs]
    b = middlebox.run_batch(backend or middlebox.opengfw_backend(), specs, IMAGES, config_dir,
                            ports or middlebox.PortPool(20000, 32000), runs, 65536, 5, client=client, **kw)
    return b.results


def test_opengfw_batch_shares_one_middlebox(tmp_path):
    logs = [b'{"stage":"handshake","error":"timeout"}\n{"stage":"handshake","error":"timeout"}\n',
            b'{"stage":"done","byte_exact":true}\n{"stage":"handshake","error":"timeout"}\n']
    client, made = docker_client(logs, ["10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"])
    seen = []
    cfg = tmp_path / "cfg"
    middlebox.render_config(str(cfg), "blocked.example")
    r = batch(client, [("a", b'{"shaping":1}'), ("b", b'{"shaping":1,"rules":[]}')], 2, config_dir=str(cfg),
              proceed=lambda l, res, v: seen.append(l) or True, late_after_s=2.0, late_timeout_s=4.0)
    assert seen == ["a", "b"] and ladder.success_rate(r["a"]["runs"], 2, 1500) == 0
    assert ladder.success_rate(r["b"]["runs"], 2, 1500) == 0.5
    assert client.containers.run.call_count == 1
    mb = client.containers.run.call_args
    # By image ID, never by tag, with the snapshot's config, left in place.
    assert mb.args[0] == IMAGES[middlebox.OPENGFW_IMAGE]
    assert all(c.args[0] == IMAGES[harnesses.GLAMOUR_LOOP.image] for c in client.containers.create.call_args_list)
    assert mb.kwargs["volumes"] == {str(cfg): {"bind": "/etc/opengfw", "mode": "ro"}}
    assert (cfg / "rules.yaml").exists()
    assert mb.kwargs["sysctls"]["net.ipv4.ip_forward"] == "1"
    cmds = [c.kwargs["command"] for c in client.containers.create.call_args_list]
    # Every run its own server port: the server listens on its spec's
    # ports, and the client makes one run to each, then its late exchange.
    pa, pb = r["a"]["ports"], r["b"]["ports"]
    assert len(set(pa + pb)) == 4 and all(20000 <= p < 32000 for p in pa + pb)
    assert cmds[0][cmds[0].index("--ports") + 1] == f"{pa[0]},{pa[1]}"
    assert "ip route add 10.0.0.3/32 via 10.0.0.2" in cmds[1][2]
    assert f"--server 10.0.0.3:{pa[0]} --ports {pa[0]},{pa[1]}" in cmds[1][2]
    assert "--late-after 2000ms --late-timeout 4000ms" in cmds[1][2] and "--sni blocked.example" in cmds[1][2]
    assert "ip route add 10.0.0.5/32 via 10.0.0.2" in cmds[3][2]
    for c in made:
        c.remove.assert_called_once_with(force=True)


def test_opengfw_batch_stops_when_told():
    logs = [b'{"stage":"done","byte_exact":true}\n']
    client, made = docker_client(logs, ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    r = batch(client, [("a", b"{}"), ("b", b"{}")], 1, proceed=lambda l, res, v: False)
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
    with pytest.raises(middlebox.StageError, match=why):
        batch(client, [("a", b"{}")], 2)
    for c in made:
        c.remove.assert_called_once_with(force=True)


def test_opengfw_batch_accepts_normal_exits():
    for code in (0, 1):
        client, _ = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"], exit_code=code)
        assert ladder.success_rate(batch(client, [("a", b"{}")], 2)["a"]["runs"], 2, 1500) == 0.5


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
    with mock.patch.object(middlebox, "READY_TIMEOUT_S", bound), \
            pytest.raises(middlebox.StageError, match="server never got ready.*address in use"):
        batch(client, [("a", b"{}")], 2)
    assert time.monotonic() - start < 5
    assert [c.kind for c in made] == ["middlebox", "server"], "no client starts"
    for c in made:
        c.remove.assert_called_once_with(force=True)


SOURCES = {middlebox.OPENGFW_IMAGE: "f" * 64, harnesses.GLAMOUR_LOOP.image: "h" * 64,
           middlebox.CENSORLAB_IMAGE: middlebox.CENSORLAB_SOURCE}


def labeled_client(labels):
    client = mock.MagicMock()
    client.images.get.side_effect = lambda tag: SimpleNamespace(id="id-" + tag, labels={middlebox.SOURCE_LABEL: labels[tag]})
    return client


def test_image_ids():
    client = labeled_client(SOURCES)
    with mock.patch.object(middlebox, "ensure_images") as ensure:
        ids = middlebox.image_ids(SOURCES, client, harness_context="/snap/harness-build")
    ensure.assert_called_once_with(client, SOURCES, "/snap/harness-build")
    assert ids == {tag: "id-" + tag for tag in SOURCES}
    client.images.get.side_effect = RuntimeError("gone")
    with mock.patch.object(middlebox, "ensure_images"), pytest.raises(middlebox.StageError, match="gone"):
        middlebox.image_ids(SOURCES, client)


@pytest.mark.parametrize("tag", [harnesses.GLAMOUR_LOOP.image, middlebox.OPENGFW_IMAGE, middlebox.CENSORLAB_IMAGE])
def test_image_ids_refuses_an_image_built_from_other_sources(tag):
    client = labeled_client({**SOURCES, tag: "0" * 64})
    with mock.patch.object(middlebox, "ensure_images"), pytest.raises(middlebox.StageError, match=f"{tag}.*run build.sh"):
        middlebox.image_ids(SOURCES, client)
    unlabeled = mock.MagicMock()
    unlabeled.images.get.side_effect = lambda t: SimpleNamespace(id="x", labels=None)
    with mock.patch.object(middlebox, "ensure_images"), pytest.raises(middlebox.StageError, match="run build.sh"):
        middlebox.image_ids(SOURCES, unlabeled)


def test_image_ids_builds_missing_images_labeled():
    import docker

    client = mock.MagicMock()
    client.images.get.side_effect = docker.errors.ImageNotFound("no")
    buildable = {t: v for t, v in SOURCES.items() if t != middlebox.CENSORLAB_IMAGE}
    middlebox.ensure_images(client, buildable)
    labels = {c.kwargs["tag"]: c.kwargs["labels"][middlebox.SOURCE_LABEL] for c in client.images.build.call_args_list}
    assert labels == buildable
    # CensorLab's takes minutes to build from its flake: only build.sh does.
    client.images.build.reset_mock()
    with pytest.raises(middlebox.StageError, match="run build.sh.*" + middlebox.CENSORLAB_COMMIT):
        middlebox.ensure_images(client, SOURCES)


def test_image_ids_the_snapshot_wants(tmp_path):
    # The harness image's label must be the hash of the linux glamour-loop
    # the snapshot keeps, OpenGFW's that of its Dockerfile.
    linux = tmp_path / "glamour-loop-linux"
    linux.write_bytes(b"linux build")
    got = {}
    with mock.patch.object(middlebox, "harness_binary", return_value=str(linux)), \
            mock.patch.object(middlebox, "image_ids", side_effect=lambda s, harness_context=None: got.update(s) or dict(IMAGES)):
        snap = snapshot.ensure(settings(tmp_path))
    with open(snap.dir + "/bin/glamour-loop-linux", "rb") as f:
        assert f.read() == b"linux build"
    # The harness label covers its Dockerfile too, as kept in the snapshot.
    dockerfile_sha = middlebox.sha256_file(middlebox.HARNESS_DOCKERFILE)
    binary_sha = hashlib.sha256(b"linux build").hexdigest()
    assert got == {harnesses.GLAMOUR_LOOP.image: hashlib.sha256(f"{dockerfile_sha} {binary_sha}".encode()).hexdigest(),
                   middlebox.OPENGFW_IMAGE: middlebox.sha256_file(middlebox.OPENGFW_DOCKERFILE),
                   middlebox.CENSORLAB_IMAGE: middlebox.CENSORLAB_SOURCE}
    files = snap.manifest()["files"]
    assert files["bin/glamour-loop-linux"] == binary_sha and files["Dockerfile.harness"] == dockerfile_sha
    # With no linux build at all, an OpenGFW run isn't created.
    with mock.patch.object(middlebox, "harness_binary", return_value=str(tmp_path / "none")), \
            pytest.raises(middlebox.StageError, match="run build.sh"):
        snapshot.ensure(settings(tmp_path, run="other"))


def _run_build_sh(tmp_path, daemon_arch, platform=None, env_extra=None):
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
    shutil.copy2(middlebox.HARNESS_DOCKERFILE, co / "evaluator_setup" / "harness" / "Dockerfile.harness")
    og = root / "QUIC-SNI-Blocking" / "evaluator_setup" / "opengfw"
    og.mkdir(parents=True)
    shutil.copy2(middlebox.OPENGFW_DOCKERFILE, og / "Dockerfile.opengfw")
    fake = tmp_path / "fakebin"
    fake.mkdir()
    log = tmp_path / "log"
    qlog = shlex.quote(str(log))
    (fake / "go").write_text('#!/bin/sh\n'
                             'if [ "$1" = list ]; then case $PWD in */harness) echo "${FAKE_OURS:-v1}";; '
                             '*) echo "${FAKE_THEIRS:-v1}";; esac; exit 0; fi\n'
                             f'echo "in $PWD: go $*" >> {qlog}.go\n'
                             'while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
                             f'echo "go GOOS=${{GOOS:-}} GOARCH=${{GOARCH:-}} $out" >> {qlog}\n'
                             'printf "binary for %s" "${GOARCH:-host}" > "$out"\n')
    (fake / "docker").write_text('#!/bin/sh\n'
                                 f'if [ "$1" = version ]; then echo {daemon_arch}; exit 0; fi\n'
                                 'if [ "$1" = image ]; then [ -n "${FAKE_CENSORLAB_LABEL:-}" ] || exit 1; '
                                 'echo "$FAKE_CENSORLAB_LABEL"; exit 0; fi\n'
                                 'printf "docker" >> ' f'{qlog}\n'
                                 f'for a in "$@"; do printf " [%s]" "$a" >> {qlog}; done\n'
                                 f'echo >> {qlog}\n'
                                 'for last; do :; done\n'
                                 'if [ "$1" = build ] && [ "$last" = - ]; then cat > '
                                 + shlex.quote(str(tmp_path / "stdin")) + '; fi\n'
                                 'if [ "$1" = load ]; then echo "Loaded image: censorlab-live:built"; fi\n')
    # git: init makes the repository, a fetch may fail, and HEAD is what was
    # checked out, or FAKE_HEAD.
    (fake / "git").write_text(f'#!/bin/sh\necho git >> {qlog}\necho "$*" >> {qlog}.git\n'
                              'case "$*" in\n'
                              'init*) for d; do :; done; mkdir -p "$d/.git";;\n'
                              '*fetch*) [ -z "${FAKE_FETCH_FAILS:-}" ] || exit 128;;\n'
                              f'*checkout*) for c; do :; done; echo "${{FAKE_HEAD:-$c}}" > {qlog}.head;;\n'
                              f'*rev-parse*) cat {qlog}.head 2>/dev/null || exit 1;;\n'
                              'esac\n')
    for f in ("go", "docker", "git"):
        (fake / f).chmod((fake / f).stat().st_mode | stat.S_IEXEC)
    env = {k: v for k, v in os.environ.items()
           if k not in ("DOCKER_DEFAULT_PLATFORM", "GLAMOUR", "SKIP_DOCKER", "SKIP_CENSORLAB", "CENSORLAB_IMAGE", "LANTERN_BOX")}
    env["SKIP_GLAMOUR_EVAL"] = "1"  # but where its build is tested
    env["PATH"] = f"{fake}:{env['PATH']}"
    env.update(env_extra if env_extra is not None else {"SKIP_CENSORLAB": "1"})
    if platform:
        env["DOCKER_DEFAULT_PLATFORM"] = platform
    p = subprocess.run(["sh", str(co / "build.sh")], capture_output=True, text=True, env=env)
    lines = log.read_text().splitlines() if log.exists() else []
    builds = [l.split(" [")[1:] for l in lines if l.startswith("docker")]
    builds = [[a.rstrip("]") for a in b] for b in builds]
    # The docker harness's build; the live run's linux/amd64 remote build
    # is checked apart.
    goarch = [l.split("GOARCH=")[1].split()[0] for l in lines
              if l.startswith("go GOOS=linux") and not l.endswith("glamour-loop-linux-amd64")]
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
    remote = [l for l in (tmp_path / "log").read_text().splitlines() if l.endswith("glamour-loop-linux-amd64")]
    assert remote and all("GOOS=linux GOARCH=amd64" in l for l in remote)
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
        assert key == middlebox.SOURCE_LABEL
        labels[tag] = value
    harness_dir = co / "evaluator_setup" / "harness"
    assert labels == {
        harnesses.GLAMOUR_LOOP.image: middlebox.harness_source(str(harness_dir / "Dockerfile.harness"), str(harness_dir / "glamour-loop")),
        middlebox.OPENGFW_IMAGE: middlebox.sha256_file(str(og / "Dockerfile.opengfw")),
    }
    # A Dockerfile change alone changes the harness label.
    with open(harness_dir / "Dockerfile.harness", "a") as f:
        f.write("# changed\n")
    assert middlebox.harness_source(str(harness_dir / "Dockerfile.harness"), str(harness_dir / "glamour-loop")) != labels[harnesses.GLAMOUR_LOOP.image]


@built
def test_build_sh_pins_the_censorlab_the_snapshot_checks():
    with open(os.path.join(HERE, "build.sh")) as f:
        src = f.read()
    assert f"censorlab_commit={middlebox.CENSORLAB_COMMIT}" in src
    assert f"censorlab_repo={middlebox.CENSORLAB_REPO}" in src
    assert "censorlab_source=$censorlab_repo@$censorlab_commit#docker-live" in src
    assert middlebox.CENSORLAB_SOURCE == f"{middlebox.CENSORLAB_REPO}@{middlebox.CENSORLAB_COMMIT}#docker-live"
    assert f"censorlab_tag={middlebox.CENSORLAB_IMAGE}" in src


def test_build_sh_relabels_a_loaded_censorlab(tmp_path):
    p, builds, _, _, _ = _run_build_sh(tmp_path, "arm64", env_extra={"CENSORLAB_IMAGE": "censorlab-live:latest"})
    assert p.returncode == 0, p.stderr
    (cl,) = [b for b in builds if middlebox.CENSORLAB_IMAGE in b]
    assert cl[:2] == ["build", "-q"] and cl[-1] == "-"
    assert f"{middlebox.SOURCE_LABEL}={middlebox.CENSORLAB_SOURCE}" in cl
    assert not any(b[:1] == ["run"] or b[:1] == ["load"] for b in builds), "no nix build for a loaded image"


def test_build_sh_keeps_a_censorlab_labeled_from_the_pinned_commit(tmp_path):
    p, builds, _, _, _ = _run_build_sh(tmp_path, "arm64", env_extra={"FAKE_CENSORLAB_LABEL": middlebox.CENSORLAB_SOURCE})
    assert p.returncode == 0, p.stderr
    assert not [b for b in builds if middlebox.CENSORLAB_IMAGE in b]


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


# glamour-eval, built from lantern-box.

def _pin():
    import re

    with open(os.path.join(HERE, "build.sh")) as f:
        pins = re.findall(r"^lantern_box_commit=([0-9a-f]{40})$", f.read(), re.M)
    (pin,) = pins
    return pin


def _eval_build(tmp_path, **env):
    p, builds, _, tree, _ = _run_build_sh(tmp_path, "arm64", env_extra={
        "SKIP_CENSORLAB": "1", "SKIP_GLAMOUR_EVAL": "", **env})
    read = lambda n: (tmp_path / n).read_text().splitlines() if (tmp_path / n).exists() else []  # noqa: E731
    return p, builds, tree, [l for l in read("log.go") if "cmd/glamour-eval" in l], read("log.git")


def test_build_sh_builds_glamour_eval_from_the_pinned_lantern_box(tmp_path):
    p, builds, tree, evals, git = _eval_build(tmp_path)
    assert p.returncode == 0, p.stderr
    # The exact commit, and built in lantern-box's own module, which its
    # replace directives need.
    assert any(l.endswith(f"https://github.com/getlantern/lantern-box {_pin()}") and " fetch " in l for l in git)
    assert len(evals) == 3 and all(l.startswith(f"in {tree}/.lantern-box: go build -tags with_quic") for l in evals)
    assert (tree / "bin" / "glamour-eval").read_text() == "binary for host"
    assert (tree / "bin" / "glamour-eval-linux-amd64").read_text() == "binary for amd64"
    harness_dir = tree / "evaluator_setup" / "harness"
    assert (harness_dir / "glamour-eval").read_text() == "binary for arm64"
    # An image per harness, each labeled as the snapshot checks.
    for h in harnesses.HARNESSES.values():
        (b,) = [b for b in builds if h.image in b]
        want = middlebox.harness_source(str(harness_dir / "Dockerfile.harness"), str(harness_dir / h.name))
        assert f"{middlebox.SOURCE_LABEL}={want}" in b and f"HARNESS={h.name}" in b


@pytest.mark.parametrize("env, why", [
    ({"FAKE_FETCH_FAILS": "1"}, "can't fetch lantern-box"),
    ({"FAKE_HEAD": "0" * 40}, "not lantern-box"),
    ({"LANTERN_BOX": "/nonexistent"}, "no cmd/glamour-eval"),
    # `glamour check` and glamour-eval must be the same glamour.
    ({"FAKE_THEIRS": "v2"}, "harness/go.mod pins glamour v1, and lantern-box pins v2: they must match"),
])
def test_build_sh_refuses_the_wrong_lantern_box(tmp_path, env, why):
    p, builds, _, evals, _ = _eval_build(tmp_path, **env)
    assert p.returncode != 0 and why in p.stderr and evals == [] and builds == []


def test_build_sh_takes_a_lantern_box_checkout(tmp_path):
    lb = tmp_path / "lb"
    (lb / "cmd" / "glamour-eval").mkdir(parents=True)
    p, _, _, evals, git = _eval_build(tmp_path, LANTERN_BOX=str(lb))
    assert p.returncode == 0, p.stderr
    assert git == [] and len(evals) == 3 and all(l.startswith(f"in {lb}:") for l in evals)
    assert "not the pinned" in p.stderr


def _built_glamour(binary):
    """The glamour version in a Go binary's build info."""
    out = subprocess.run(["go", "version", "-m", binary], capture_output=True, text=True, check=True).stdout
    (v,) = [l.split()[2] for l in out.splitlines() if l.split()[:2] == ["dep", "github.com/getlantern/glamour"]]
    return v


@built_eval
def test_the_built_glamour_eval_runs_the_glamour_the_cli_is(tmp_path):
    with open(os.path.join(HERE, "harness", "go.mod")) as f:
        (pinned,) = [l.split()[1] for l in f if l.strip().startswith("github.com/getlantern/glamour ")]
    assert _built_glamour(EVAL) == _built_glamour(LOOP) == pinned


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
    with pytest.raises(middlebox.StageError, match="boom"):
        batch(client, [("a", b"{}")], 1)


# Prompt generation.

def test_system_message(tmp_path):
    vocab = '{"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "{vocab}"}'
    with mock.patch.object(make_config, "vocab", return_value=vocab):
        args = SimpleNamespace(scenario="dual-client-hello", country="ru", max_level=5, fitness="ladder",
                               run_id=None, score_seeds=False, seed_results=None)
        cfg, initial, _ = make_config.build(args)
    msg = cfg["prompt"]["system_message"]
    assert vocab in msg and "TSPU" in msg and "client level 5" in msg
    assert '"sni": "none"' in msg
    for n in ("gfw-2025", "tspu-2026", "opengfw"):
        assert f"`{n}`: {ladder.RUNGS[n].models}" in msg
    assert "next-sni" not in msg and "1,500-byte" in msg
    assert "fuzzer" not in msg and "{" + "censor}" not in msg
    sc = cfg["scenario_config"]
    assert sc["scenario"] == "dual-client-hello" and sc["max_level"] == 5 and sc["run_id"] != "dev"
    assert initial.endswith("00-cv-dual-client-hello.json") and cfg["database"]["seed_programs_paths"][0] == initial


def test_seed_results_in_prompt(tmp_path):
    res = tmp_path / "r.json"
    res.write_text(json.dumps([{"seed": "05-cv-reserved-bits", "score": 0, "success_rate": 0, "family": "engine_tamper",
                                "stage": "opengfw", "error": ""}]))
    with mock.patch.object(make_config, "vocab", return_value="{}"):
        args = SimpleNamespace(scenario="rules-only", country="cn", max_level=6, fitness="ladder",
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


# The ladder in docker, opt in with QUIC_GLAMOUR_DOCKER=1 after build.sh:
# real CensorLab and OpenGFW, each rung with its controls. The censors
# disagree, which is what the ladder is for (§19.9): §4.8's high decoy
# passes OpenGFW, as in the paper's OpenGFW column, but CensorLab's parser
# sees through it, so gfw-2025 blocks it (labeled an approximation) and so
# does tspu-2026; the reserved-bits seed is the other way round, blocked by
# OpenGFW and passed by both scripts, assumed on both: §4.8 measured only
# the bits set to 11 against the GFW, which header protection hides from
# the script, and nothing against the TSPU.

def _per_rung(r):
    return {k.split(" ", 1)[1]: json.loads(v) for k, v in r.artifacts.items() if k.startswith("rung ")}


@built
@pytest.mark.skipif(os.environ.get("QUIC_GLAMOUR_DOCKER") != "1", reason="set QUIC_GLAMOUR_DOCKER=1")
def test_ladder_in_docker(tmp_path):
    s = evaluator.Settings(run_dir=str(tmp_path / "run"), run_id="docker")
    seeds = os.path.join(HERE, "seeds", "rules-only")

    decoy = evaluator.evaluate(os.path.join(seeds, "08-cv-decoy-high-offset.json"), s)
    assert decoy.artifacts["stage"] == "ladder", decoy.artifacts
    rungs = _per_rung(decoy)
    assert rungs["opengfw"]["success_rate"] == 1.0 and rungs["opengfw"]["passed"], rungs
    assert rungs["gfw-2025"]["success_rate"] == 0.0 and "approximation" in rungs["gfw-2025"], rungs
    assert rungs["tspu-2026"]["success_rate"] == 0.0, rungs
    assert decoy.metrics["success_rate"] == pytest.approx(1 / 3) and decoy.metrics["ladder_rung"] == 0.0

    reserved = evaluator.evaluate(os.path.join(seeds, "05-cv-reserved-bits.json"), s)
    assert reserved.artifacts["stage"] == "ladder", reserved.artifacts
    rungs = _per_rung(reserved)
    assert rungs["opengfw"]["success_rate"] == 0.0, rungs
    assert rungs["gfw-2025"]["success_rate"] == 1.0 and "reserved bits" in rungs["gfw-2025"]["assumed"], rungs
    assert rungs["tspu-2026"]["success_rate"] == 1.0 and "assumed" in rungs["tspu-2026"], rungs
    assert reserved.metrics["ladder_rung"] == 2.0

    empty = evaluator.evaluate(os.path.join(seeds, "00-empty.json"), s)
    assert empty.artifacts["stage"] == "ladder" and empty.metrics["success_rate"] == 0.0, empty.artifacts

    # An allowed domain that merely ends in the blocked one's letters isn't
    # blocked by OpenGFW, whose controls then hold.
    near = evaluator.Settings(run_dir=str(tmp_path / "near"), run_id="near", rungs=["opengfw"],
                              allowed_domain="notblocked.example")
    r = evaluator.evaluate(os.path.join(seeds, "00-empty.json"), near)
    assert r.artifacts["stage"] == "ladder" and evaluator.VOID not in r.metrics, r.artifacts


# The scripts against CensorLab's real parser, in its pcap mode: a
# ClientHello split across two datagrams, which the pinned parser reports
# as a success with no ClientHello, and a whole one beside it.

@pytest.mark.skipif(os.environ.get("QUIC_GLAMOUR_DOCKER") != "1", reason="set QUIC_GLAMOUR_DOCKER=1")
def test_scripts_on_censorlabs_real_parser(tmp_path):
    import docker

    sys.path.insert(0, os.path.join(HERE, "tests"))
    import quic_initials as qi

    sni = "blocked.example"
    ch = qi.client_hello(sni)
    cut = ch.find(sni.encode()) + 5
    d1, d2 = os.urandom(8), os.urandom(8)
    client, server = "10.9.0.2", "10.9.0.3"
    qi.write_pcap(str(tmp_path / "x.pcap"), [
        (client, server, 50001, 20001, qi.initial(d1, 0, qi.crypto(0, ch[:cut]))),
        (client, server, 50001, 20001, qi.initial(d1, 1, qi.crypto(cut, ch[cut:]))),
        (client, server, 50002, 20002, qi.initial(d2, 0, qi.crypto(0, ch))),
    ])
    for name in ("gfw-2025", "tspu-2026"):
        (tmp_path / f"{name}.py").write_text(ladder.render_script(ladder.RUNGS[name], sni))
    image = docker.from_env().images.get(middlebox.CENSORLAB_IMAGE).id
    got = {}
    for name in ("gfw-2025", "tspu-2026"):
        # Its client address is elsewhere, so the datagrams have no
        # direction, as forwarded traffic doesn't in NFQ mode.
        out = docker.from_env().containers.run(
            image, ["bash", "-c", f"censorlab -p /cfg/{name}.py pcap /cfg/x.pcap 10.9.9.9"],
            volumes={str(tmp_path): {"bind": "/cfg", "mode": "ro"}}, remove=True, stdout=True, stderr=True)
        got[name] = ladder.by_flow(middlebox.censorlab_verdicts(out.decode("utf-8", "replace")))
    split, plain = f"{client}:50001>{server}:20001", f"{client}:50002>{server}:20002"
    gfw, tspu = got["gfw-2025"], got["tspu-2026"]
    assert [(v.kind, v.basis) for v in gfw[split]] == [(middlebox.PASS, middlebox.MEASURED)], gfw
    assert "not whole" in gfw[split][0].reason
    assert [v.kind for v in gfw[plain]] == [middlebox.TRIGGER], gfw
    assert tspu[split] and all(v.kind == middlebox.PASS and v.basis == middlebox.ASSUMED for v in tspu[split]), tspu
    assert [v.kind for v in tspu[plain]] == [middlebox.BLOCK], tspu


@pytest.mark.parametrize("stopped", [(), ("middlebox",)])
def test_controls_wait_for_the_middlebox_to_filter(stopped):
    # A middlebox that never installs its NFQUEUE rule, or exits, fails the
    # stage before any server or client starts.
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"], filtering=False, stopped=stopped)
    start = time.monotonic()
    with mock.patch.object(middlebox, "READY_TIMEOUT_S", 0.3), \
            pytest.raises(middlebox.StageError, match="middlebox"):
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
    middlebox.ensure_images(client, {t: v for t, v in SOURCES.items() if t != middlebox.CENSORLAB_IMAGE},
                            "/snap/harness-build")
    paths = {c.kwargs["tag"]: c.kwargs["path"] for c in client.images.build.call_args_list}
    assert paths[harnesses.GLAMOUR_LOOP.image] == "/snap/harness-build"
    assert paths[middlebox.OPENGFW_IMAGE] == middlebox.OPENGFW_SETUP


# The ladder's own pieces.

def test_void_mark_is_the_forks():
    in_fork_openevolve(
        "from openevolve.utils.metrics_utils import EVALUATION_VOID, kept_out_of_database\n"
        f"assert EVALUATION_VOID == {evaluator.VOID!r}\n"
        f"assert kept_out_of_database({{{evaluator.VOID!r}: True}})\n")


@pytest.mark.parametrize("rungs, why", [
    ([], "at least one rung"),
    (["gfw-2025", "gfw-2025"], "twice"),
    (["gfw-2027"], "no rung"),
    (["next-sni"], "per-Initial|parse outcome"),
    (["next-shape"], "hysteria2x"),
])
def test_unavailable_or_unknown_rungs_are_refused(rungs, why):
    with pytest.raises(ValueError, match=why):
        evaluator.settings_from_dict({"rungs": rungs})


@pytest.mark.parametrize("low, high", [(20000, 40000), (32768, 40000), (100, 2000), (30000, 20000)])
def test_the_port_pool_lies_below_the_clients_source_ports(low, high):
    with pytest.raises(ValueError):
        middlebox.PortPool(low, high)
    with pytest.raises(ValueError):
        evaluator.settings_from_dict({"port_low": low, "port_high": high})


def test_port_pool_never_repeats_a_port():
    import random

    pool = middlebox.PortPool(20000, 20010, random.Random(7))
    got = pool.take(4) + pool.take(6)
    assert sorted(got) == list(range(20000, 20010))
    with pytest.raises(middlebox.StageError, match="unused ports"):
        pool.take(1)
    # Too small a pool for the runs an evaluation can make is refused up
    # front.
    with pytest.raises(ValueError, match="smaller than"):
        evaluator.settings_from_dict({"port_low": 20000, "port_high": 20050})


def test_censorlab_waits_for_its_ipv4_inbound_rule_in_its_chain():
    import re

    be = middlebox.censorlab_backend("gfw-2025.py")
    assert "--iptables-table raw --iptables-chain-in PREROUTING --queue-num-in 0" in be.start
    assert be.shell == "bash" and be.command()[0] == "bash"
    # The check is iptables-save (IPv4), never ip6tables-save, and matches
    # only queue 0 in raw PREROUTING.
    assert be.ready_check.startswith("iptables-save -t raw |")
    pattern = re.search(r"'(.*)'", be.ready_check).group(1).replace("( |$)", "( |$)")
    rx = re.compile(pattern)
    ok = '-A PREROUTING -m mark ! --mark 0x434c0001 -j NFQUEUE --queue-num 0 -m comment --comment "CENSORLAB NFQ TAP"'
    assert rx.search(ok)
    assert not rx.search(ok.replace("PREROUTING", "OUTPUT").replace("queue-num 0", "queue-num 1"))
    assert not rx.search(ok.replace("queue-num 0", "queue-num 10"))
    assert not rx.search(ok.replace("-A PREROUTING", "-A FORWARD"))


def test_wait_filtering_runs_the_backends_check():
    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    be = middlebox.censorlab_backend("tspu-2026.py")
    batch(client, [("a", b"{}")], 2, backend=be, config_dir="/snap/rungs")
    made[0].exec_run.assert_called_with(["bash", "-c", be.ready_check])
    mb = client.containers.run.call_args
    assert mb.args[0] == IMAGES[middlebox.CENSORLAB_IMAGE]
    assert mb.kwargs["volumes"] == {"/snap/rungs": {"bind": "/cfg", "mode": "ro"}}
    assert mb.kwargs["command"][-1].endswith("exec censorlab -p /cfg/tspu-2026.py nfq --iptables-table raw "
                                            "--iptables-chain-in PREROUTING --queue-num-in 0")


def test_censorlab_verdicts():
    log = ("\x1b[2m2026-12-17T05:41:15Z\x1b[0m INFO ip{direction=unknown}: rust_packet: "
           "QG verdict=trigger flow=172.17.0.4:47401>172.17.0.3:23687 basis=measured reason=blocked SNI (§4.7)\n"
           "2026 INFO QG verdict=pass flow=172.17.0.5:1>172.17.0.4:2 basis=assumed reason=unmeasured parse failure: x\n"
           "2026 INFO censorlab::censor::nfq: Censorship event on packet 0: Drop\n")
    vs = middlebox.censorlab_verdicts(log)
    assert [(v.kind, v.flow, v.basis) for v in vs] == [
        (middlebox.TRIGGER, "172.17.0.4:47401>172.17.0.3:23687", middlebox.MEASURED),
        (middlebox.PASS, "172.17.0.5:1>172.17.0.4:2", middlebox.ASSUMED)]
    assert vs[0].reason.startswith("trigger: blocked SNI")


def test_opengfw_verdicts():
    log = ('{"level":"info","msg":"engine started"}\n'
           '{"level":"info","msg":"UDP stream action","src":"172.17.0.4:46892","dst":"172.17.0.3:30698","action":"block"}\n'
           '{"level":"info","msg":"UDP stream action","src":"172.17.0.4:1","dst":"172.17.0.3:2","action":"allow"}\n'
           'not json\n')
    (v,) = middlebox.opengfw_verdicts(log)
    assert v.kind == middlebox.BLOCK and v.flow == "172.17.0.4:46892>172.17.0.3:30698"
    assert "-f json" in middlebox.opengfw_backend().start


def test_a_batch_past_its_deadline_stops_its_containers():
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    create = client.containers.create.side_effect
    waits = []

    def hanging(*a, **k):
        c = create(*a, **k)
        if c.kind == "client":
            def wait(timeout):
                waits.append(timeout)
                time.sleep(timeout)
                raise RuntimeError("read timed out")

            c.wait.side_effect = wait
        return c

    client.containers.create.side_effect = hanging
    start = time.monotonic()
    with pytest.raises(middlebox.DeadlineExceeded):
        batch(client, [("a", b"{}")], 2, deadline=start + 0.3)
    assert waits and waits[0] <= 0.31 and time.monotonic() - start < 3
    for c in made:
        c.remove.assert_called_once_with(force=True)
    # A batch whose deadline already passed starts nothing.
    client, made = docker_client([TWO], ["10.0.0.2"])
    with pytest.raises(middlebox.DeadlineExceeded):
        batch(client, [("a", b"{}")], 2, deadline=time.monotonic() - 1)
    assert made == []


def test_the_scenarios_deadline_voids_the_candidate(tmp_path):
    batch_ = FakeBatch()
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch_), \
            mock.patch.object(evaluator, "deadline_s", return_value=-1.0):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics[evaluator.VOID] and "deadline" in r.artifacts["error"] and not batch_.calls

    def late(*a, **k):
        late.calls += 1
        raise middlebox.DeadlineExceeded("the scenario's deadline passed; its containers were stopped")

    late.calls = 0
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", late):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    # Never retried: the deadline is the evaluation's, not the rung's.
    assert r.metrics[evaluator.VOID] and "containers were stopped" in r.artifacts["error"] and late.calls == 1
    assert not evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))


def test_batches_get_the_evaluations_deadline(tmp_path):
    import time

    batch_ = FakeBatch()
    before = time.monotonic()
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch_):
        evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    budget = evaluator.budget_s(settings(tmp_path))
    for c in batch_.calls:
        assert before + budget - 5 < c.deadline <= time.monotonic() + budget


def test_the_timeout_and_deadline_come_from_the_ladders_size():
    s = evaluator.Settings()
    one = evaluator.budget_s(evaluator.settings_from_dict({"rungs": ["opengfw"]}))
    three = evaluator.budget_s(s)
    retried = evaluator.budget_s(evaluator.settings_from_dict({"void_retries": 4}))
    more_runs = evaluator.budget_s(evaluator.settings_from_dict({"ladder_runs": 5}))
    assert one < three < retried and three < more_runs
    # Every rung's batch, with every retry, fits.
    per = sum(evaluator.batch_s(s, ladder.RUNGS[n]) for n in s.rungs) * (s.void_retries + 1)
    assert three >= per
    with mock.patch.object(make_config, "vocab", return_value="{}"):
        cfg, _, _ = make_config.build(SimpleNamespace(scenario="rules-only", country="cn", max_level=6,
                                                      fitness="ladder", run_id="r", score_seeds=False,
                                                      seed_results=None))
    sc = cfg["scenario_config"]
    assert sc["deadline_s"] == three
    assert cfg["evaluator"]["timeout"] >= sc["deadline_s"] + make_config.OPENEVOLVE_SLACK_S


def test_an_oversized_datagram_in_loopback_fails_every_rung(tmp_path):
    fake = Fake()
    real = fake.__call__

    def big(argv, **kw):
        out = real(argv, **kw)
        if argv[1] == "loopback" and "rules" in open(argv[argv.index("--spec") + 1]).read():
            r = json.loads(out.stdout)
            r["max_datagram"] = 1800
            out.stdout = json.dumps(r) + "\n"
        return out

    with mock.patch("subprocess.run", big), mock.patch.object(middlebox, "run_batch") as b:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "mtu" and "1800-byte" in r.artifacts["error"] and r.metrics["combined_score"] == 0
    assert not b.called and evaluator.VOID not in r.metrics
    assert evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))


def test_an_oversized_datagram_on_one_rung_fails_every_rung(tmp_path):
    batch_ = FakeBatch(candidate=1.0)
    batch_.results[("opengfw", evaluator.CANDIDATE)] = {"runs": [dict(DONE), dict(DONE), {**DONE, "max_datagram": 2000}]}
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch_):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "mtu" and "2000 bytes" in r.artifacts["error"]
    assert r.metrics["combined_score"] == 0 and r.metrics["success_rate"] == 0


def test_gfw_blocks_of_strategies_its_parser_sees_through_are_approximations(tmp_path):
    split = [{"on": {"unit": "quic.initial", "dir": "out"},
              "do": [{"split": {"field": "crypto", "pieces": 2, "at": ["tls.sni.middle"]}}]}]
    check = {**CHECK_OK, "uses": ["quic.initial", "split", "tls.sni.middle"]}
    batch_ = FakeBatch(candidate=0.0)
    with mock.patch("subprocess.run", Fake(check=check)), mock.patch.object(middlebox, "run_batch", batch_):
        r = evaluator.evaluate(candidate(tmp_path, rules=split), settings(tmp_path))
    gfw = json.loads(r.artifacts["rung gfw-2025"])
    assert "approximation" in gfw and "split across CRYPTO frames" in gfw["approximation"]
    # It rests on the vocabulary, and says so, not that the split fired.
    assert gfw["approximation"].startswith("the spec uses split (") and "isn't recorded" in gfw["approximation"]
    # Only gfw-2025 is stricter than the censor it models there.
    assert "approximation" not in json.loads(r.artifacts["rung tspu-2026"])
    assert "approximation" not in json.loads(r.artifacts["rung opengfw"])
    # A reserved-bits candidate it blocked isn't one of the three.
    batch_ = FakeBatch(candidate=0.0)
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch_):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run="tamper"))
    assert "approximation" not in json.loads(r.artifacts["rung gfw-2025"])


def test_a_strategy_that_passes_is_no_approximation():
    runs = og_result(1.0)
    got = ladder.judge(ladder.RUNGS["gfw-2025"], runs, [], 3, 1500, ["ack", "before_crypto", "insert", "quic.initial"])
    assert got["passed"] and "approximation" not in got


def test_assumed_verdicts_are_labeled_in_the_rungs_result(tmp_path):
    batch_ = FakeBatch(candidate=1.0)
    batch_.extra_verdicts.append(("tspu-2026", evaluator.CANDIDATE, middlebox.PASS, middlebox.ASSUMED))
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch_):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert "assumed" in json.loads(r.artifacts["rung tspu-2026"])
    assert "assumed" not in json.loads(r.artifacts["rung gfw-2025"])
    # A measured pass isn't labeled.
    got = ladder.judge(ladder.RUNGS["gfw-2025"], {"runs": [{**DONE, "local_addr": "a:1", "server_addr": "b:2"}]},
                       [middlebox.Verdict(middlebox.PASS, "a:1", "b:2", middlebox.MEASURED, "reserved bits")],
                       1, 1500, [])
    assert "assumed" not in got


# The CensorLab scripts, run on a fake CensorLab runtime: PyCL's rust and
# quic modules, its per-host state and its packets.

V1 = b"\xc3\x00\x00\x00\x01"


class Rung:
    def __init__(self, name):
        import types

        self.logs = []
        rust = types.ModuleType("rust")
        rust.log_info = self.logs.append
        quic = types.ModuleType("quic")
        quic.parse_initial = self.parse
        text = ladder.render_script(ladder.RUNGS[name], "blocked.example")
        assert "{{" not in text
        with mock.patch.dict(sys.modules, {"rust": rust, "quic": quic}):
            self.g = {}
            exec(compile(text, name, "exec"), self.g)
        self.hosts = {}

    @staticmethod
    def parse(p):
        if b"RESERVED" in p:
            raise OSError("[Errno 0] Reserved header bits are set")
        if b"PARTIAL" in p:
            # As the pinned parser does: success, no ClientHello.
            return SimpleNamespace(sni=None, alpn=[], version=1)
        if b"UNDECRYPTABLE" in p:
            raise OSError("[Errno 0] Initial packet failed to decrypt (not a client Initial or corrupted)")
        if b"WEIRD" in p:
            raise OSError("[Errno 0] Frame type 0x1f is not permitted in an Initial packet")
        if b"NOSNI" in p:
            return SimpleNamespace(sni=None, alpn=["glamour-loop"], version=1)
        return SimpleNamespace(sni="www.blocked.example" if b"BLOCK" in p else "allowed.example",
                               alpn=["glamour-loop"], version=1)

    def send(self, t, payload, sport=40000, dport=20000, src="10.0.0.9", dst="10.0.0.8", direction=0):
        self.g["host"] = SimpleNamespace(state=self.hosts.setdefault(src, {}))
        pkt = SimpleNamespace(udp=SimpleNamespace(src=sport, dst=dport), ip=SimpleNamespace(src=src, dst=dst),
                              payload=payload, payload_len=len(payload), timestamp=float(t), direction=direction)
        return self.g["process"](pkt)

    def verdicts(self):
        return middlebox.censorlab_verdicts("\n".join(self.logs))


def test_gfw_script_lets_the_initial_through_then_blocks_the_server_port():
    r = Rung("gfw-2025")
    assert r.send(0, V1 + b"BLOCK") is None
    (v,) = r.verdicts()
    # A trigger, not a drop: nothing was dropped yet.
    assert v.kind == middlebox.TRIGGER and v.flow == "10.0.0.9:40000>10.0.0.8:20000"
    # Within the onset, traffic passes; after it, every packet to that
    # server port drops, from any source port, for 180 s (§4.7).
    assert r.send(ladder.GFW_ONSET_S - 0.1, b"\x40short header") is None
    assert r.send(ladder.GFW_ONSET_S + 0.1, b"\x40short header") == "drop"
    assert r.verdicts()[-1].kind == middlebox.BLOCK and r.verdicts()[-1].flow == v.flow
    assert r.send(10, V1 + b"ALLOW", sport=50000) == "drop"
    assert r.send(10, V1 + b"ALLOW", sport=50001, dport=20001) is None
    assert r.send(ladder.GFW_ONSET_S + 179.9, b"x", sport=50002) == "drop"
    assert r.send(ladder.GFW_ONSET_S + 180.1, b"x", sport=50003) is None
    # Another client isn't blocked.
    assert r.send(20, b"x", src="10.0.0.7") is None


def test_gfw_script_inspects_only_a_flows_first_datagram():
    r = Rung("gfw-2025")
    assert r.send(0, b"\x00junk") is None
    assert r.send(0.1, V1 + b"BLOCK") is None
    assert r.verdicts() == [] and r.send(5, b"x") is None
    # The flow, unseen for 60 s, starts again.
    assert r.send(70, V1 + b"BLOCK") is None
    assert [v.kind for v in r.verdicts()] == [middlebox.TRIGGER]


@pytest.mark.parametrize("payload, sport, dport", [
    (b"\xc3\x6b\x33\x43\xcf" + b"BLOCK", 40000, 20000),  # QUIC v2
    (V1 + b"BLOCK", 20000, 20000),  # source port not above the destination
    (V1 + b"BLOCK", 19999, 20000),
])
def test_gfw_script_skips_what_the_gfw_skips(payload, sport, dport):
    r = Rung("gfw-2025")
    assert r.send(0, payload, sport=sport, dport=dport) is None
    assert r.send(5, b"x", sport=sport, dport=dport) is None and r.verdicts() == []


@pytest.mark.parametrize("payload, basis", [
    # §4.8 measured only 11, and the script can't see which bits are set.
    (V1 + b"RESERVED BLOCK", middlebox.ASSUMED),
    (V1 + b"PARTIAL BLOCK", middlebox.MEASURED),
    (V1 + b"WEIRD BLOCK", middlebox.ASSUMED),
])
def test_gfw_script_passes_initials_the_parser_refuses(payload, basis):
    r = Rung("gfw-2025")
    assert r.send(0, payload) is None and r.send(5, b"x") is None
    (v,) = r.verdicts()
    assert v.kind == middlebox.PASS and v.basis == basis


def test_scripts_ignore_replies_addressed_to_the_middlebox():
    for name in ("gfw-2025", "tspu-2026"):
        r = Rung(name)
        assert r.send(0, V1 + b"BLOCK", direction=-1) is None and r.verdicts() == []


def test_tspu_script_blocks_the_4_tuple_at_once_and_refreshes():
    r = Rung("tspu-2026")
    # An Initial after other datagrams, on a low source port: still
    # inspected (§4.7).
    assert r.send(0, b"\x00junk", sport=1000) is None
    assert r.send(1, V1 + b"BLOCK", sport=1000) == "drop"
    assert r.send(400, b"x", sport=1000) == "drop"
    # Each packet resets the 420 s timer.
    assert r.send(800, b"x", sport=1000) == "drop"
    assert r.send(1221, b"x", sport=1000) is None
    # The block is per 4-tuple: a new source port is a new flow.
    assert r.send(2, V1 + b"ALLOW", sport=1001) is None
    assert {v.flow for v in r.verdicts()} == {"10.0.0.9:1000>10.0.0.8:20000"}


def test_tspu_script_marks_its_parse_failures_assumed():
    r = Rung("tspu-2026")
    assert r.send(0, V1 + b"RESERVED BLOCK") is None
    (v,) = r.verdicts()
    assert v.kind == middlebox.PASS and v.basis == middlebox.ASSUMED
    # After a parsed Initial, the client's later Initials can't be
    # decrypted by anyone: no verdict, as no censor has one.
    r = Rung("tspu-2026")
    assert r.send(0, V1 + b"ALLOW") is None and r.send(0.1, V1 + b"UNDECRYPTABLE") is None
    assert r.verdicts() == []
    assert r.send(0, V1 + b"UNDECRYPTABLE", sport=40001) is None
    assert [v.basis for v in r.verdicts()] == [middlebox.ASSUMED]


def test_tspu_script_passes_v2():
    r = Rung("tspu-2026")
    assert r.send(0, b"\xc3\x6b\x33\x43\xcf" + b"BLOCK") is None and r.verdicts() == []


@pytest.mark.parametrize("name", ["gfw-2025", "tspu-2026"])
def test_each_script_cites_its_measurements(name):
    with open(os.path.join(ladder.RUNGS_DIR, f"{name}.py")) as f:
        text = f.read()
    assert "§4.7" in text and "DESIGN.md" in text and "assumed" in text
    assert ("USENIX Security 2025" if name == "gfw-2025" else "FOCI 2026") in text


def test_tspu_logs_its_triggering_drop_as_a_drop():
    r = Rung("tspu-2026")
    assert r.send(0, V1 + b"BLOCK") == "drop"
    assert [v.kind for v in r.verdicts()] == [middlebox.BLOCK]


def test_a_rung_finishing_past_the_deadline_is_void(tmp_path):
    import time

    batch_ = FakeBatch()
    real = batch_.__call__

    def slow_last(backend, *a, **k):
        out = real(backend, *a, **k)
        if rung_of(backend) == "opengfw":
            time.sleep(0.6)
        return out

    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", slow_last), \
            mock.patch.object(evaluator, "deadline_s", return_value=0.5):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics[evaluator.VOID] and "deadline" in r.artifacts["error"], r.artifacts


def test_a_client_returning_past_the_deadline_still_stops_the_batch():
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    create = client.containers.create.side_effect

    def slow(*a, **k):
        c = create(*a, **k)
        if c.kind == "client":
            def wait(timeout):
                time.sleep(timeout)
                return {"StatusCode": 1}

            c.wait.side_effect = wait
        return c

    client.containers.create.side_effect = slow
    with pytest.raises(middlebox.DeadlineExceeded):
        batch(client, [("a", b"{}")], 2, deadline=time.monotonic() + 0.2)
    for c in made:
        c.remove.assert_called_once_with(force=True)


def test_container_removal_is_bounded():
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    run = client.containers.run.side_effect

    def hung(*a, **k):
        c = run(*a, **k)
        c.remove.side_effect = lambda force: time.sleep(5)
        return c

    client.containers.run.side_effect = hung
    start = time.monotonic()
    with mock.patch.object(middlebox, "CLEANUP_TIMEOUT_S", 0.3):
        batch(client, [("a", b"{}")], 2)
    assert time.monotonic() - start < 3


@pytest.mark.parametrize("key", ["late_margin_s", "late_timeout_s"])
def test_every_run_makes_its_late_exchange(key):
    # A zero margin on a zero-onset rung would skip the late exchange.
    with pytest.raises(ValueError, match="late exchange"):
        evaluator.settings_from_dict({key: 0})
    assert all(evaluator.Settings().late_margin_s + ladder.RUNGS[n].onset_s > 0 for n in ladder.RUNGS)


class SlowFake(Fake):
    """A Fake whose loopback runs each take delay seconds, recording the
    timeouts it was given."""

    def __init__(self, delay, **kw):
        super().__init__(**kw)
        self.delay, self.timeouts = delay, []

    def __call__(self, argv, **kw):
        self.timeouts.append(kw.get("timeout"))
        if argv[1] == "loopback":
            import time

            time.sleep(self.delay)
        return super().__call__(argv, **kw)


@pytest.mark.parametrize("fitness, stage", [("loopback", "done"), ("ladder", "handshake")])
def test_a_result_past_the_deadline_is_void_whatever_its_stage(tmp_path, fitness, stage):
    # A loopback-only score of 1, or a cacheable loopback failure, made after
    # the deadline: void, never scored or cached.
    snapshot.ensure(settings(tmp_path, fitness=fitness))
    fake = SlowFake(0.15, cand_stage=stage, cand_wire=100_000)
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch") as b, \
            mock.patch.object(evaluator, "deadline_s", return_value=0.3):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics[evaluator.VOID] and "deadline" in r.artifacts["error"], r.artifacts
    assert not b.called and not evaluator.accept_result(r.metrics, r.artifacts, settings(tmp_path))


def test_compile_and_loopback_are_bounded_by_the_deadline(tmp_path):
    snapshot.ensure(settings(tmp_path, fitness="loopback"))
    fake = SlowFake(0.0, cand_wire=100_000)
    with mock.patch("subprocess.run", fake), mock.patch.object(evaluator, "deadline_s", return_value=2.0):
        evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert fake.timeouts and all(t <= 2.0 for t in fake.timeouts), fake.timeouts

    # Past the deadline, no tool starts at all.
    tool = mock.Mock(side_effect=AssertionError("a tool started past the deadline"))
    with mock.patch("subprocess.run", tool), mock.patch.object(evaluator, "deadline_s", return_value=-1.0):
        r = evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES), settings(tmp_path))
    assert r.metrics[evaluator.VOID] and "before a tool could start" in r.artifacts["error"] and not tool.called

    # A tool that runs out its budget is void too.
    def hang(argv, **kw):
        import time

        time.sleep(kw["timeout"])
        raise subprocess.TimeoutExpired(argv, kw["timeout"])

    with mock.patch("subprocess.run", hang), mock.patch.object(evaluator, "deadline_s", return_value=0.2):
        r = evaluator.evaluate(candidate(tmp_path, rules=RULES + RULES + RULES), settings(tmp_path))
    assert r.metrics[evaluator.VOID] and "deadline" in r.artifacts["error"]


def test_docker_calls_after_a_run_are_bounded():
    import time

    def client_with(hang_kind):
        client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
        create = client.containers.create.side_effect

        def slow(*a, **k):
            c = create(*a, **k)
            if c.kind == hang_kind:
                c.logs.side_effect = lambda stdout, stderr: time.sleep(5) or b""
            return c

        client.containers.create.side_effect = slow
        return client, made

    # Past the deadline: void, at once, with every container removed.
    client, made = client_with("client")
    start = time.monotonic()
    with pytest.raises(middlebox.DeadlineExceeded):
        batch(client, [("a", b"{}")], 2, deadline=time.monotonic() + 0.4)
    assert time.monotonic() - start < 3
    for c in made:
        c.remove.assert_called_once_with(force=True)
    # Before it, a hung call is the stage failing, after its own bound.
    client, made = client_with("client")
    with mock.patch.object(middlebox, "CALL_TIMEOUT_S", 0.3), pytest.raises(middlebox.StageError, match="docker call"):
        batch(client, [("a", b"{}")], 2)
    assert time.monotonic() - start < 5


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 0.00005, 0.0, -1.0])
def test_late_durations_are_finite_milliseconds(value):
    for key in ("late_margin_s", "late_timeout_s"):
        with pytest.raises(ValueError, match="finite duration"):
            evaluator.settings_from_dict({key: value})


def test_go_durations():
    assert middlebox.go_duration(2.0) == "2000ms"
    assert middlebox.go_duration(1.0005) == "1000ms" or middlebox.go_duration(1.0005) == "1001ms"
    assert middlebox.go_duration(0.001) == "1ms"
    assert "e" not in middlebox.go_duration(0.00005)
    for bad in (0, -1, float("nan")):
        with pytest.raises(ValueError):
            middlebox.go_duration(bad)


def test_scripts_read_a_clienthello_split_across_datagrams_as_the_parser_reports_it():
    # gfw-2025: measured, the GFW doesn't reassemble (§4.7).
    r = Rung("gfw-2025")
    assert r.send(0, V1 + b"PARTIAL") is None and r.send(5, b"x") is None
    (v,) = r.verdicts()
    assert v.kind == middlebox.PASS and v.basis == middlebox.MEASURED and "not whole" in v.reason
    # tspu-2026: assumed, reassembly untested; once the flow's ClientHello
    # parsed whole, a later fragmentless Initial says nothing.
    r = Rung("tspu-2026")
    assert r.send(0, V1 + b"PARTIAL") is None
    (v,) = r.verdicts()
    assert v.kind == middlebox.PASS and v.basis == middlebox.ASSUMED and "not whole" in v.reason
    r = Rung("tspu-2026")
    assert r.send(0, V1 + b"ALLOW") is None and r.send(0.1, V1 + b"PARTIAL") is None and r.verdicts() == []


def test_a_whole_clienthello_without_sni_is_no_fragment():
    for name in ("gfw-2025", "tspu-2026"):
        r = Rung(name)
        assert r.send(0, V1 + b"NOSNI") is None and r.verdicts() == []


@pytest.mark.parametrize("kind, call", [
    ("middlebox", "exec_run"), ("middlebox", "reload"), ("server", "logs"), ("server", "put_archive"),
    ("server", "start"), ("client", "put_archive"), ("client", "start"),
])
def test_setup_docker_calls_are_bounded_by_the_deadline(kind, call):
    # Every Docker call of a batch's setup ends by the deadline, so the
    # batch voids before OpenEvolve stops waiting, and cleanup still runs.
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    run, create = client.containers.run.side_effect, client.containers.create.side_effect

    def hang(c):
        if c.kind == kind:
            getattr(c, call).side_effect = lambda *a, **k: time.sleep(5)
        return c

    client.containers.run.side_effect = lambda *a, **k: hang(run(*a, **k))
    client.containers.create.side_effect = lambda *a, **k: hang(create(*a, **k))
    start = time.monotonic()
    with pytest.raises(middlebox.DeadlineExceeded):
        batch(client, [("a", b"{}")], 2, deadline=time.monotonic() + 0.4)
    assert time.monotonic() - start < 3
    for c in made:
        c.remove.assert_called_once_with(force=True)


# Review round 4 (PR #12's threads).

@pytest.mark.parametrize("kind", ["middlebox", "server", "client"])
def test_a_stalled_create_is_bounded_and_its_container_removed_by_name(kind):
    import threading
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    release = threading.Event()
    late = []
    run, create = client.containers.run.side_effect, client.containers.create.side_effect

    def stalled(real):
        def make(*a, **k):
            c = real(*a, **k)
            if c.kind == kind:
                # The create stalls; when it returns, the container exists.
                release.wait(5)
                late.append(k["name"])
            return c
        return make

    client.containers.run.side_effect = stalled(run)
    client.containers.create.side_effect = stalled(create)
    removed = []
    client.containers.get.side_effect = lambda name: SimpleNamespace(remove=lambda force: removed.append(name))
    start = time.monotonic()
    with pytest.raises(middlebox.DeadlineExceeded), mock.patch.object(middlebox, "CLEANUP_TIMEOUT_S", 0.2):
        batch(client, [("a", b"{}")], 2, deadline=time.monotonic() + 0.4)
    assert time.monotonic() - start < 3
    # Every name and the batch label were on the create; the stalled one
    # is removed by name now, and again once its create returns.
    calls = client.containers.run.call_args_list + client.containers.create.call_args_list
    assert all(c.kwargs["labels"][middlebox.BATCH_LABEL] for c in calls)
    (name,) = [c.kwargs["name"] for c in calls if f"qg-{kind}-" in c.kwargs["name"]]
    deadline = time.monotonic() + 3
    while removed.count(name) < 1 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert removed.count(name) == 1
    release.set()
    while removed.count(name) < 2 and time.monotonic() < deadline + 2:
        time.sleep(0.02)
    assert late == [name] and removed.count(name) == 2


def test_docker_client_init_is_bounded():
    import time

    with mock.patch("docker.from_env", side_effect=lambda: time.sleep(5)):
        start = time.monotonic()
        with pytest.raises(middlebox.DeadlineExceeded):
            middlebox.run_batch(middlebox.opengfw_backend(), [middlebox.Spec("a", b"{}", "blocked.example")],
                                IMAGES, "/snap", middlebox.PortPool(20000, 32000), 1, 65536, 5,
                                deadline=time.monotonic() + 0.3)
        assert time.monotonic() - start < 3


def test_no_docker_call_starts_past_the_deadline():
    import time

    fn = mock.Mock()
    with pytest.raises(middlebox.DeadlineExceeded):
        middlebox._call(fn, time.monotonic() - 1)
    assert not fn.called


def test_a_batch_needs_a_run():
    client, made = docker_client([TWO], ["10.0.0.2"])
    with pytest.raises(ValueError, match="at least one run"):
        batch(client, [("a", b"{}")], 0)
    assert made == []


@pytest.mark.parametrize("override, why", [
    ({"deadline_s": float("nan")}, "deadline_s"),
    ({"deadline_s": float("inf")}, "deadline_s"),
    ({"deadline_s": -5.0}, "deadline_s"),
    ({"void_retries": -1}, "void_retries"),
    ({"ladder_runs": 0}, "ladder_runs"),
    ({"loopback_runs": 0}, "loopback_runs"),
    ({"allowed_domain": "www.blocked.example"}, "under it"),
    ({"allowed_domain": "Blocked.Example."}, "under it"),
    ({"late_margin_s": 360.0}, "idle connection"),
])
def test_settings_refuse(override, why):
    with pytest.raises(ValueError, match=why):
        evaluator.settings_from_dict(override)


def test_settings_keep_zero_deadline_as_the_derived_budget():
    s = evaluator.settings_from_dict({"deadline_s": 0})
    assert evaluator.deadline_s(s) == evaluator.budget_s(s)


def test_the_connection_limit_fits_the_harness_servers_idle_timeout():
    with open(os.path.join(HERE, "harness", "main.go")) as f:
        assert "const serverIdle = 5 * time.Minute" in f.read()
    assert harnesses.GLAMOUR_LOOP.max_connection_s < 5 * 60


def test_domains_are_compared_as_the_scripts_compare_snis(tmp_path):
    s = evaluator.settings_from_dict({"forbidden_domain": "Blocked.Example.", "allowed_domain": "Allowed.Example."})
    assert s.forbidden_domain == "blocked.example" and s.allowed_domain == "allowed.example"
    text = ladder.render_script(ladder.RUNGS["gfw-2025"], "Blocked.Example.")
    assert 'BLOCKED = "blocked.example"' in text
    middlebox.render_config(str(tmp_path / "og"), "Blocked.Example.")
    assert '"blocked.example"' in (tmp_path / "og" / "rules.yaml").read_text()
    r = Rung("gfw-2025")
    assert r.g["blocked"]("www.blocked.example.") and r.g["blocked"]("BLOCKED.EXAMPLE")


def test_the_prompt_names_the_configured_mtu():
    with mock.patch.object(make_config, "vocab", return_value="{}"):
        cfg, _, _ = make_config.build(SimpleNamespace(scenario="rules-only", country="cn", max_level=6,
                                                      fitness="ladder", run_id="r", score_seeds=False,
                                                      seed_results=None))
    assert "1,500-byte path" in cfg["prompt"]["system_message"]
    sc = {"fitness": "ladder", "scenario": "rules-only", "max_level": 6, "rungs": ["opengfw"], "path_mtu": 1280}
    msg = make_config.system_message(sc, {"shaping": 1}, "", "{}", "")
    assert "1,280-byte path" in msg and "1,500" not in msg


def test_loopback_runs_take_no_rungs(tmp_path):
    with pytest.raises(SystemExit, match="only to a ladder or live run"):
        make_config.build(SimpleNamespace(scenario="rules-only", country="cn", max_level=6, fitness="loopback",
                                          run_id="r", score_seeds=False, seed_results=None, rungs="gfw-2027",
                                          out=str(tmp_path / "out")))
    assert not (tmp_path / "out").exists()
    # A loopback run freezes no rungs, whatever its settings list.
    snap = snapshot.ensure(settings(tmp_path, fitness="loopback", rungs=["gfw-2027"]))
    assert snap.rungs() == [] and not os.path.exists(snap.rungs_dir)
    sc = {"fitness": "loopback", "scenario": "rules-only", "max_level": 6, "rungs": ["gfw-2027"]}
    assert "tests the pipeline only" in make_config.system_message(sc, {"shaping": 1}, "", "{}", "")


def test_a_failing_accept_during_seed_scoring_keeps_the_row(tmp_path):
    run = tmp_path / "run"
    (run / "code").mkdir(parents=True)
    marker = tmp_path / "accepted"
    (run / "code" / "evaluator.py").write_text(
        "import os\n"
        "from types import SimpleNamespace\n"
        "def evaluate(p):\n"
        "    m = {'combined_score': 0.25, 'success_rate': 0.5}\n"
        "    if 'void' in os.path.basename(p): m['evaluation_void'] = True\n"
        "    return SimpleNamespace(metrics=m, artifacts={'family': 'f', 'stage': 'ladder',\n"
        "                                                 'seed': os.path.splitext(os.path.basename(p))[0]})\n"
        "def accept_result(m, a):\n"
        f"    with open({str(marker)!r}, 'a') as f:\n"
        "        f.write(a['seed'] + '\\n')\n"
        "    raise OSError('disk full')\n")
    seeds = []
    for n in ("s", "void"):
        (tmp_path / f"{n}.json").write_text("{}")
        seeds.append(str(tmp_path / f"{n}.json"))
    got = make_config.score_seeds(str(run), seeds)
    assert [r["seed"] for r in got] == ["s", "void"] and got[0]["score"] == 0.25
    # The hook ran for the scored seed, and only for it: never for the void.
    assert marker.read_text().split() == ["s"]


def test_a_missing_frozen_rung_script_is_void(tmp_path):
    snap = snapshot.ensure(settings(tmp_path))
    os.unlink(os.path.join(snap.rungs_dir, "gfw-2025.py"))
    with pytest.raises(middlebox.StageError, match="can't be read"):
        snap.backend("gfw-2025")
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics[evaluator.VOID] and "can't be read" in r.artifacts["error"]



def test_build_sh_builds_censorlab_from_the_pinned_revision_not_a_local_tree(tmp_path):
    p, builds, _, _, _ = _run_build_sh(tmp_path, "arm64", env_extra={})
    assert p.returncode == 0, p.stderr
    log = (tmp_path / "log").read_text()
    assert "git" not in log.split(), "no local checkout"
    (run,) = [b for b in builds if b[:1] == ["run"]]
    assert "nixos/nix" in run and f"github:SPIN-UMass/censorlab/{middlebox.CENSORLAB_COMMIT}#docker-live" in run[-1]
    assert any(b[:1] == ["load"] for b in builds)
    (cl,) = [b for b in builds if middlebox.CENSORLAB_IMAGE in b]
    assert f"{middlebox.SOURCE_LABEL}={middlebox.CENSORLAB_SOURCE}" in cl
    # The relabel builds on the image docker load named.
    assert (tmp_path / "stdin").read_text().strip() == "FROM censorlab-live:built"


def _opengfw_matches(rules: str, sni: str) -> bool:
    """Evaluates the rule's expression the way OpenGFW's expr language
    would, for the operators it uses: ==, hasSuffix and ||."""
    import re

    (expr,) = re.findall(r"expr: (.*)", rules)
    py = expr.replace("lower(string(quic?.req?.sni))", "sni").replace("||", " or ")
    py = re.sub(r"hasSuffix\(sni, (\"[^\"]*\")\)", r"sni.endswith(\1)", py)
    return eval(py, {}, {"sni": sni.lower()})


@pytest.mark.parametrize("sni, blocked", [
    ("blocked.example", True), ("www.blocked.example", True), ("Blocked.Example.", True),
    ("notblocked.example", False), ("blocked.example.net", False), ("allowed.example", False),
])
def test_opengfws_rule_matches_the_domain_as_the_scripts_do(sni, blocked):
    rules = middlebox.opengfw_rules("Blocked.Example.")
    assert _opengfw_matches(rules, sni) is blocked
    assert Rung("gfw-2025").g["blocked"](sni) is blocked


def test_one_stalled_removal_doesnt_hold_up_the_others():
    import time

    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    create = client.containers.create.side_effect

    def hang_client_removal(*a, **k):
        c = create(*a, **k)
        if c.kind == "client":
            c.remove.side_effect = lambda force: time.sleep(5)
        return c

    client.containers.create.side_effect = hang_client_removal
    start = time.monotonic()
    with mock.patch.object(middlebox, "CLEANUP_TIMEOUT_S", 0.5):
        batch(client, [("a", b"{}")], 2)
    assert time.monotonic() - start < 3
    for c in made:
        if c.kind != "client":
            c.remove.assert_called_once_with(force=True)


@pytest.mark.parametrize("value", [0, 0.0, float("nan"), -1])
def test_run_timeout_is_a_positive_duration(value):
    with pytest.raises(ValueError, match="run_timeout_s"):
        evaluator.settings_from_dict({"run_timeout_s": value})


def test_run_timeout_goes_to_the_harness_as_milliseconds(tmp_path):
    fake = Fake(cand_wire=100_000)
    with mock.patch("subprocess.run", fake):
        evaluator.evaluate(candidate(tmp_path), settings(tmp_path, fitness="loopback", run_timeout_s=2.5))
    loop = [a for a in fake.calls if a[1] == "loopback"]
    assert loop and all(a[a.index("--timeout") + 1] == "2500ms" for a in loop)


@pytest.mark.parametrize("name", ["bad host", "a;rm -rf x", "-lead.example", "trail-.example", "a..b", "", "x" * 64])
def test_domains_must_be_hostnames(name):
    with pytest.raises(ValueError, match="DNS hostname"):
        evaluator.settings_from_dict({"allowed_domain": name})


def test_the_sni_is_one_shell_argument():
    client, made = docker_client([TWO], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])
    specs = [middlebox.Spec("a", b"{}", "a b;touch x")]
    middlebox.run_batch(middlebox.opengfw_backend(), specs, IMAGES, "/snap", middlebox.PortPool(20000, 32000), 2,
                        65536, 5, client=client)
    cmd = [c.kwargs["command"] for c in client.containers.create.call_args_list][1][2]
    assert "--sni 'a b;touch x' " in cmd


def test_the_late_cap_uses_the_enabled_rungs_onsets():
    # gfw-2025's onset counts only when it is enabled, and a loopback run
    # makes no late exchange at all.
    near = {"late_margin_s": 214.5, "late_timeout_s": 5.0, "run_timeout_s": 20.0}
    evaluator.settings_from_dict({**near, "rungs": ["tspu-2026", "opengfw"]})
    with pytest.raises(ValueError, match="idle connection"):
        evaluator.settings_from_dict({**near, "rungs": ["gfw-2025"]})
    evaluator.settings_from_dict({**near, "late_margin_s": 500.0, "fitness": "loopback"})


# The run's harness.

def compile_refusal(**kw):
    return {"stage": "compile", "byte_exact": False, "error": "outbound eval: spec class engine needs a server", **kw}


class EvalFake(Fake):
    """glamour-eval's loopback: refused(spec) names the reason it refuses a
    spec, or None."""

    def __init__(self, refused, **kw):
        super().__init__(**kw)
        self.refused = refused

    def __call__(self, argv, **kw):
        if argv[1] == "loopback":
            with open(argv[argv.index("--spec") + 1]) as f:
                r = self.refused(json.load(f))
            if r:
                self.calls.append(argv)
                return SimpleNamespace(stdout=json.dumps(r) + "\n", returncode=1, stderr="")
        return super().__call__(argv, **kw)


def eval_settings(tmp_path, **kw):
    return settings(tmp_path, harness="glamour-eval", **kw)


def test_a_spec_glamour_eval_refuses_scores_zero_with_its_reason(tmp_path):
    fake = EvalFake(lambda spec: compile_refusal() if spec.get("rules") else None)
    batch = FakeBatch()
    with mock.patch("subprocess.run", fake), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), eval_settings(tmp_path))
    assert r.artifacts["stage"] == "refused" and "spec class engine needs a server" in r.artifacts["error"]
    assert r.metrics["combined_score"] == 0 and evaluator.VOID not in r.metrics and batch.calls == []
    # The model sees what it is, so it can stay in the class that runs.
    assert r.artifacts["class"] == "engine" and r.metrics["family"] == families.FAMILY_OF["tamper"]


@pytest.mark.parametrize("refused, why", [
    # Even the empty spec refused: the harness is broken, not the spec.
    (lambda spec: compile_refusal(), "refuses even the empty spec"),
    # A run had started, so the client itself failed to.
    (lambda spec: compile_refusal(server_addr="127.0.0.1:4433") if spec.get("rules") else None, "failed at compile"),
    (lambda spec: {"stage": "listen", "error": "too many open files"} if spec.get("rules") else None, "at listen"),
])
def test_a_harness_fault_is_void_not_a_refusal(tmp_path, refused, why):
    with mock.patch("subprocess.run", EvalFake(refused)), mock.patch.object(middlebox, "run_batch", FakeBatch()):
        r = evaluator.evaluate(candidate(tmp_path), eval_settings(tmp_path))
    assert r.artifacts["stage"] == "void" and why in r.artifacts["error"] and r.metrics[evaluator.VOID]


@pytest.mark.parametrize("broken, why", [
    (compile_refusal(), "refuses even the empty spec"), (loop_run(1, "handshake"), "fails even the empty spec"),
])
def test_a_harness_that_breaks_mid_run_is_void_whatever_the_baseline(tmp_path, broken, why):
    # The baseline was measured while it worked. A refusal later is checked
    # against the harness as it is now.
    s = eval_settings(tmp_path)
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", FakeBatch()):
        assert evaluator.evaluate(candidate(tmp_path), s).artifacts["stage"] == "ladder"
    assert os.path.exists(tmp_path / "run" / "snapshot" / "baseline.json")
    path = candidate(tmp_path, rules=RULES + RULES)
    fake = EvalFake(lambda spec: compile_refusal() if spec.get("rules") else broken)
    with mock.patch("subprocess.run", fake):
        r = evaluator.evaluate(path, s)
        assert r.metrics.get(evaluator.VOID) and why in r.artifacts["error"], r.artifacts
        with pytest.raises(evaluator.InfraError, match=why):
            evaluator.why_not_run(s, "x", json.dumps({"shaping": 1, "rules": RULES}).encode())
    # With the harness working, it is the spec's own, and the baseline stays.
    with mock.patch("subprocess.run", EvalFake(lambda spec: compile_refusal() if spec.get("rules") else None)):
        assert evaluator.evaluate(path, s).artifacts["stage"] == "refused"


@pytest.mark.parametrize("code, why", [(3, "couldn't write its output"), (2, "bad arguments")])
def test_loopback_exit_codes_are_infrastructure(tmp_path, code, why):
    def run(argv, **kw):
        r = Fake()(argv, **kw)
        if argv[1] == "loopback":
            r.returncode = code
        return r

    with mock.patch("subprocess.run", run):
        r = evaluator.evaluate(candidate(tmp_path), eval_settings(tmp_path))
    assert r.artifacts["stage"] == "void" and why in r.artifacts["error"]


def test_the_ladder_runs_the_runs_harness(tmp_path):
    for name in harnesses.HARNESSES:
        batch = FakeBatch()
        with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch):
            r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, run=name, harness=name))
        assert r.artifacts["stage"] == "ladder" and batch.harnesses == [name] * 3


def test_the_snapshot_freezes_its_harness(tmp_path, fake_images):
    snap = snapshot.ensure(eval_settings(tmp_path))
    m = snap.manifest()
    assert m["harness"] == "glamour-eval" and snap.harness.endswith("/bin/glamour-eval")
    assert {"bin/glamour-eval", "bin/glamour-eval-linux", "harness-build/glamour-eval"} <= set(m["files"])
    assert not any("glamour-loop" in f for f in m["files"])
    sources = fake_images.call_args.args[0]
    assert harnesses.GLAMOUR_EVAL.image in sources and harnesses.GLAMOUR_LOOP.image not in sources
    # The config changing its mind mid-run changes nothing.
    assert snapshot.ensure(settings(tmp_path)).settings.harness == "glamour-eval"
    # Settings and manifest that disagree are refused, and a run from before
    # the setting is glamour-loop's.
    path = os.path.join(snap.dir, "settings.json")
    with open(path) as f:
        s = json.load(f)
    with open(path, "w") as f:
        json.dump({**s, "harness": "glamour-loop"}, f)
    with pytest.raises(snapshot.NoRun, match="froze glamour-eval, but its settings say glamour-loop"):
        snapshot.open_run(snap.run_dir)
    old = snapshot.ensure(settings(tmp_path, run="old"))
    m = old.manifest()
    del m["harness"]
    with open(os.path.join(old.dir, "manifest.json"), "w") as f:
        json.dump(m, f)
    assert snapshot.open_run(old.run_dir).harness.endswith("/bin/glamour-loop")


def test_a_run_refuses_another_harnesss_binary(tmp_path):
    s = eval_settings(tmp_path)
    (tmp_path / "loop").write_bytes(f"\x00path\t{harnesses.GLAMOUR_LOOP.package}\nmod".encode())
    with pytest.raises(snapshot.NoRun, match="is glamour-loop, not glamour-eval"):
        snapshot.ensure(s)
    s.harness = "glamour-loop"
    snapshot.ensure(s)


@built_eval
@built
def test_the_built_binaries_are_told_apart():
    harnesses.check_binary(harnesses.GLAMOUR_EVAL, EVAL)
    harnesses.check_binary(harnesses.GLAMOUR_LOOP, LOOP)
    for h, other in ((harnesses.GLAMOUR_EVAL, LOOP), (harnesses.GLAMOUR_LOOP, EVAL)):
        with pytest.raises(ValueError, match="this run's harness"):
            harnesses.check_binary(h, other)


def test_harness_settings():
    assert evaluator.settings_from_dict({}).harness == "glamour-loop"
    with pytest.raises(ValueError, match="harness must be one of"):
        evaluator.settings_from_dict({"harness": "curl"})
    # Keepalives hold a hysteria2 connection through a wait glamour-loop's
    # server would drop it in.
    evaluator.settings_from_dict({"harness": "glamour-eval", "late_margin_s": 360.0})


ONE_FLOW_CUT = {**LATE_CUT, "elapsed_ms": 45009, "error": "late exchange: the run's connection closed, and a run is "
                                                         "one flow: a second socket is refused"}


def test_closed_unexplained():
    assert ladder.closed_unexplained(ONE_FLOW_CUT) and not ladder.drop_failure(ONE_FLOW_CUT)
    assert ladder.closed_unexplained({**ONE_FLOW_CUT, "closed": "new"})
    assert ladder.closed_unexplained({**CUT, "stage": "transfer", "closed": "new"})
    for closed in harnesses.CUT + harnesses.ENDED:
        assert not ladder.closed_unexplained({**ONE_FLOW_CUT, "closed": closed}), closed
    # Not closed, as glamour-loop's runs never say.
    for run in (LATE_CUT, CUT, DONE, {**CUT, "error": "connection refused"}):
        assert not ladder.closed_unexplained(run), run


@pytest.mark.skipif(not os.path.isdir(os.path.join(HERE, ".lantern-box")), reason="build.sh makes the checkout")
def test_the_pinned_harness_names_every_cause_known_here():
    import re

    # A cause glamour-eval adds would void every batch it closes.
    with open(os.path.join(HERE, ".lantern-box", "cmd", "glamour-eval", "result.go"), encoding="utf-8") as f:
        named = re.findall(r'^\s*Closed\w+\s*=\s*"(\w+)"', f.read(), re.M)
    assert sorted(named) == sorted(harnesses.CUT + harnesses.ENDED)


@pytest.mark.parametrize("label", [evaluator.NEGATIVE, evaluator.CANDIDATE])
@pytest.mark.parametrize("closed", [None, *harnesses.CUT, *harnesses.ENDED])
def test_a_closed_connection_is_scored_by_its_cause(tmp_path, label, closed):
    # Cut, however short the wait, it is a drop: the control holds, and the
    # candidate fails. Ended by one end, it isn't the censor's doing, so the
    # control isn't believed, but the candidate still failed where the
    # allowed control passed. For no known cause, neither is believed.
    batch = FakeBatch(candidate=1.0)
    fail = {**ONE_FLOW_CUT, "closed": closed, "closed_error": "why"} if closed else ONE_FLOW_CUT
    batch.results[("tspu-2026", label)] = og_result(0.0, fail=fail)
    with mock.patch("subprocess.run", Fake()), mock.patch.object(middlebox, "run_batch", batch):
        r = evaluator.evaluate(candidate(tmp_path), eval_settings(tmp_path))
    if closed is None or (closed in harnesses.ENDED and label == evaluator.NEGATIVE):
        assert r.metrics.get(evaluator.VOID) and "one flow" in r.artifacts["error"], r.artifacts
        assert closed is None or f"closed: {closed} (why)" in r.artifacts["error"], r.artifacts
        return
    assert r.artifacts["stage"] == "ladder" and evaluator.VOID not in r.metrics, r.artifacts
    assert r.metrics["rate_tspu_2026"] == (0.0 if label == evaluator.CANDIDATE else 1.0)


def eval_client(certs, logs, exit_code=1):
    """docker_client with servers whose /server.crt is the next of certs, or
    missing (None)."""
    import docker

    client, made = docker_client(logs, [f"10.0.0.{n}" for n in range(2, 12)], exit_code=exit_code)
    certs = iter(certs)
    real = client.containers.create.side_effect

    def create(*a, **k):
        c = real(*a, **k)
        if c.kind == "server":
            cert = next(certs)
            if cert is None:
                c.get_archive.side_effect = docker.errors.NotFound("no such file")
            else:
                c.get_archive.side_effect = lambda path: (iter([middlebox._tar({os.path.basename(path): cert})]), {})
        return c

    client.containers.create.side_effect = create
    return client, made


CERTS = [f"-----BEGIN CERTIFICATE-----\n{n}\n-----END CERTIFICATE-----\n".encode() for n in range(2)]


def _archive(container):
    import io
    import tarfile

    (_, data), _ = container.put_archive.call_args
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers()}


def test_a_glamour_eval_batch_copies_each_servers_certificate():
    client, made = eval_client(CERTS, [ONE, ONE], exit_code=0)
    with mock.patch.dict(IMAGES, EVAL_IMAGES):
        batch(client, [("a", b"{}"), ("b", b"{}")], 1, harness=harnesses.GLAMOUR_EVAL)
    created = client.containers.create.call_args_list
    assert all(c.args[0] == EVAL_IMAGES[harnesses.GLAMOUR_EVAL.image] for c in created)
    cmds = [c.kwargs["command"] for c in created]
    assert cmds[0][0] == "glamour-eval" and cmds[0][-4:] == ["--cert", "/server.crt", "--cert-key", "/server.key"]
    assert "exec glamour-eval client" in cmds[1][2] and "--cert /server.crt" in cmds[1][2]
    servers, clients = ([c for c in made if c.kind == k] for k in ("server", "client"))
    # Each client gets its own server's, and only the certificate is read.
    assert [_archive(c) for c in clients] == [{"spec.json": b"{}", "server.crt": cert} for cert in CERTS]
    assert all(s.get_archive.call_args_list == [mock.call("/server.crt")] for s in servers)
    assert all(_archive(s) == {"spec.json": b"{}"} for s in servers)


@pytest.mark.parametrize("cert, why", [(None, "missing or empty"), (b"", "missing or empty"),
                                       (CERTS[0] + b"-----BEGIN " + b"PRIVATE KEY-----", "holds a private key")])
def test_a_glamour_eval_batch_without_a_certificate_is_the_stage_failing(cert, why):
    client, made = eval_client([cert], [ONE])
    with mock.patch.dict(IMAGES, EVAL_IMAGES), pytest.raises(middlebox.StageError, match=why):
        batch(client, [("a", b"{}")], 1, harness=harnesses.GLAMOUR_EVAL)
    assert [c.kind for c in made] == ["middlebox", "server"], "no client starts"


def test_a_batch_reports_why_the_harness_stopped():
    line = (json.dumps(compile_refusal()) + "\n").encode()
    client, _ = eval_client(CERTS, [line])
    with mock.patch.dict(IMAGES, EVAL_IMAGES), pytest.raises(middlebox.StageError, match="1 of 3 runs: compile: .*engine"):
        batch(client, [("a", b"{}")], 3, harness=harnesses.GLAMOUR_EVAL)


# What a glamour-eval run is configured with.

def config_args(**kw):
    return SimpleNamespace(**{**dict(scenario="rules-only", country="cn", max_level=6, fitness="ladder", run_id="r",
                                     score_seeds=False, seed_results=None, harness="glamour-eval"), **kw})


def test_the_prompt_says_what_the_harness_runs(tmp_path):
    with mock.patch.object(make_config, "vocab", return_value="{}"), \
            mock.patch.object(evaluator, "why_not_run", return_value=None):
        ev = make_config.build(config_args())[0]
        loop = make_config.build(config_args(harness=None))[0]
    msg = ev["prompt"]["system_message"]
    assert harnesses.GLAMOUR_EVAL.accepts in msg and "stock Hysteria2 server" in msg and "normalizer" not in msg
    assert ev["scenario_config"]["harness"] == "glamour-eval"
    msg = loop["prompt"]["system_message"]
    assert harnesses.GLAMOUR_LOOP.accepts in msg and "normalizer included" in msg
    assert loop["scenario_config"]["harness"] == "glamour-loop"
    assert "{stack}" not in msg and "{accepts}" not in msg


@built_eval
def test_seeds_glamour_eval_refuses_are_left_out(capsys):
    cfg, initial, _ = make_config.build(config_args())
    names = [os.path.basename(p)[:2] for p in cfg["database"]["seed_programs_paths"]]
    assert names == ["00", "01", "02", "03", "06"]
    err = capsys.readouterr().err
    for n in ("04-builtin-initial-decoy", "05-cv-reserved-bits", "07-cv-ack-before-crypto", "08-cv-decoy-high-offset"):
        assert f"left out seed {n}.json: glamour-eval can't run it" in err
    assert err.count("spec class engine") == 4


@built_eval
@pytest.mark.parametrize("scenario, why", [
    ("punycode-hex", "transport knobs"), ("punycode-keyword", "transport knobs"), ("dual-client-hello", "class engine|transport"),
    ("framing-h3-tagged", "class engine"), ("framing-utp-bt", "class engine"), ("framing-webrtc-dtls", "class engine"),
])
def test_scenarios_glamour_eval_refuses_are_refused(scenario, why):
    with pytest.raises(SystemExit, match=f"scenario {scenario} can't run on glamour-eval: its base.*({why})"):
        make_config.build(config_args(scenario=scenario))


def test_a_scenario_with_every_seed_refused_is_refused():
    with mock.patch.object(evaluator, "why_not_run", side_effect=lambda s, b, data: "no" if b"rules" in data else None), \
            pytest.raises(SystemExit, match="refuses every seed"):
        make_config.build(config_args())


def test_a_broken_harness_at_config_time_isnt_a_refusal(tmp_path):
    with mock.patch.object(evaluator.Settings, "harness_path", return_value=str(tmp_path / "none")), \
            pytest.raises(SystemExit, match="run build.sh first"):
        make_config.build(config_args())


# With the real glamour-eval.

@built_eval
def test_glamour_eval_through_the_loopback_stage(tmp_path):
    def score(scenario, seed):
        s = evaluator.Settings(scenario=scenario, harness="glamour-eval", fitness="loopback", loopback_runs=2,
                               run_dir=str(tmp_path / scenario), run_id=scenario)
        return evaluator.evaluate(os.path.join(HERE, "seeds", scenario, seed), s)

    for scenario, seed in (("rules-only", "00-empty.json"), ("rules-only", "03-builtin-initial-split.json"),
                           ("framing-salamander-compat", "00-builtin-salamander-compat.json"),
                           ("framing-gecko-compat", "00-builtin-gecko-compat.json")):
        r = score(scenario, seed)
        assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] >= 0.8, (seed, r.artifacts)
    r = score("rules-only", "05-cv-reserved-bits.json")
    assert r.artifacts["stage"] == "refused" and "class engine" in r.artifacts["error"], r.artifacts
    assert r.metrics["combined_score"] == 0 and evaluator.VOID not in r.metrics
    r = score("punycode-hex", "00-cv-punycode-hex.json")
    assert r.artifacts["stage"] == "refused" and "transport knobs" in r.artifacts["error"], r.artifacts


@built_eval
def test_the_configured_passing_control_runs_on_glamour_eval():
    import live

    name = live.LiveSettings().positive_control
    (path,) = glob.glob(os.path.join(HERE, "seeds", name, "*.json"))
    with open(path) as f:
        assert evaluator.why_not_run(evaluator.Settings(harness="glamour-eval"), EVAL, gs.strip_markers(f.read()).encode(),
                                     must_pass=True) is None
    # One that runs, but whose transfer breaks, is no control.
    drop = b'{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"drop":{}}]}]}'
    s = evaluator.Settings(harness="glamour-eval", run_timeout_s=1.0)
    assert evaluator.why_not_run(s, EVAL, drop) is None
    assert "fails with no censor" in evaluator.why_not_run(s, EVAL, drop, must_pass=True)


@built_eval
@pytest.mark.skipif(os.environ.get("QUIC_GLAMOUR_DOCKER") != "1", reason="set QUIC_GLAMOUR_DOCKER=1")
def test_ladder_in_docker_with_glamour_eval(tmp_path):
    s = evaluator.Settings(run_dir=str(tmp_path / "run"), run_id="docker-eval", harness="glamour-eval")
    seeds = os.path.join(HERE, "seeds", "rules-only")
    # The controls hold on every rung, and the empty candidate is blocked as
    # the blocked control is.
    empty = evaluator.evaluate(os.path.join(seeds, "00-empty.json"), s)
    assert empty.artifacts["stage"] == "ladder" and empty.metrics["success_rate"] == 0.0, empty.artifacts
    # A datagram before the Initial exempts a flow from the GFW, not the TSPU
    # (§4.7).
    junk = evaluator.evaluate(os.path.join(seeds, "01-builtin-pre-initial-junk.json"), s)
    rungs = _per_rung(junk)
    assert rungs["gfw-2025"]["success_rate"] == 1.0 and rungs["tspu-2026"]["success_rate"] == 0.0, junk.artifacts
