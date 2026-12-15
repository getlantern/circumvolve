import glob
import json
import os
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


def test_config_bins_family_by_its_index():
    from openevolve.config import load_config

    cfg = load_config(os.path.join(HERE, "config.yaml"))
    assert cfg.database.feature_dimensions == ["success_rate", "family"]
    assert cfg.database.feature_bins["family"] == families.NUM_FAMILIES
    assert cfg.database.feature_bounds["family"] == [0, families.NUM_FAMILIES]
    assert cfg.database.feature_bounds["success_rate"] == [0, 1]


@built
def test_family_table_covers_vocab():
    schema = subprocess.run([GLAMOUR, "vocab"], capture_output=True, text=True, check=True).stdout
    # Every vocab entry name appears in the schema's descriptions; the
    # table must know each, or specs using it land in unknown.
    for e in families.FAMILY_OF:
        assert e in schema, e


# The cache.

def test_cache_scoping(tmp_path):
    key = gs.cache_key("h" * 64, "rules-only", 6)
    assert key != gs.cache_key("h" * 64, "rules-only", 5) != gs.cache_key("h" * 64, "dual-client-hello", 6)
    a = gs.ResultCache(str(tmp_path), "run1", "docker-opengfw", "2026-12-15")
    a.put(key, {"metrics": {"combined_score": 1}})
    assert a.get(key) == {"metrics": {"combined_score": 1}}
    for other in (("run2", "docker-opengfw", "2026-12-15"), ("run1", "cn-vps-1", "2026-12-15"),
                  ("run1", "docker-opengfw", "2026-12-16")):
        assert gs.ResultCache(str(tmp_path), *other).get(key) is None
    assert gs.ResultCache(str(tmp_path), "../run1", "docker-opengfw", "2026-12-15").dir.startswith(str(tmp_path))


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

def settings(tmp_path, **kw):
    s = evaluator.Settings(cache_dir=str(tmp_path / "cache"), run_id="t", glamour_bin="/x/glamour", harness_bin="/x/loop")
    for k, v in kw.items():
        setattr(s, k, v)
    return s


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
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        if argv[1] == "check":
            assert argv[2:5] == ["--max-level", "6", "--json"]
            return SimpleNamespace(stdout=json.dumps(self.check) + "\n", returncode=0 if self.check.get("ok") else 1, stderr="")
        assert argv[1] == "loopback"
        with open(argv[argv.index("--spec") + 1]) as f:
            empty = json.load(f) == {"shaping": 1}
        if empty:
            r = loop_run(self.base_wire)
        else:
            stages = self.cand_stage if isinstance(self.cand_stage, list) else [self.cand_stage]
            self.n = getattr(self, "n", 0) + 1
            r = loop_run(self.cand_wire, stages[(self.n - 1) % len(stages)])
        return SimpleNamespace(stdout=json.dumps(r) + "\n", returncode=0, stderr="")

    def count(self, cmd):
        return sum(1 for a in self.calls if a[1] == cmd)


def og_result(rate, k=3):
    ok = round(rate * k)
    return {"runs": [loop_run(1, "done")] * ok + [loop_run(1, "handshake")] * (k - ok), "success_rate": rate, "stderr": ""}


def test_evaluate_scores_opengfw(tmp_path):
    fake = Fake()
    runs = []

    def og(spec, *a, **kw):
        runs.append(spec)
        return og_result(0.0 if spec == evaluator.EMPTY_SPEC else 2 / 3)

    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run", og):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        assert r.artifacts["stage"] == "opengfw"
        assert r.metrics["success_rate"] == pytest.approx(2 / 3)
        assert r.metrics["overhead_ratio"] == pytest.approx(0.1)
        assert r.metrics["combined_score"] == pytest.approx(2 / 3 - 0.05 * 0.09)
        assert r.metrics["family"] == families.FAMILY_OF["tamper"]
        assert r.artifacts["family"] == "engine_tamper"
        assert runs[0] == evaluator.EMPTY_SPEC and json.loads(runs[1])["rules"] == RULES

        # The same content again, under another name: cached, nothing runs.
        before = (len(fake.calls), len(runs))
        p = tmp_path / "renamed.json"
        p.write_text(gs.format_candidate({"shaping": 1}, RULES, name="other"))
        r2 = evaluator.evaluate(str(p), settings(tmp_path))
        assert r2.metrics == r.metrics and "cached" in r2.artifacts
        assert len(runs) == before[1] and fake.count("loopback") == 3 + 3
        # A new day misses the cache.
        with mock.patch.object(evaluator, "datetime") as dt:
            dt.now.return_value.date.return_value.isoformat.return_value = "2099-01-01"
            r3 = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
        assert "cached" not in r3.artifacts and len(runs) == before[1] + 2


def test_evaluate_compile_error_scores_zero(tmp_path):
    fake = Fake(check={"spec": "s", "ok": False, "error": "s: level 5 is above --max-level 4"})
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run") as og:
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


def test_evaluate_loopback_failure(tmp_path):
    fake = Fake(cand_stage="handshake")
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0
    assert r.metrics["family"] == families.FAMILY_OF["tamper"]
    assert not og.called


def test_evaluate_every_loopback_run_must_pass(tmp_path):
    fake = Fake(cand_stage=["done", "transfer", "done"])
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "loopback" and r.metrics["combined_score"] == 0
    assert "transfer (not byte-exact)" in r.artifacts["loopback"]
    assert not og.called


def test_evaluate_notes_count_against(tmp_path):
    fake = Fake(check={**CHECK_OK, "notes": ["rules[1] never fires"], "warnings": ["w"]}, cand_wire=100_000)
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run", lambda s, *a, **k: og_result(0.0 if s == evaluator.EMPTY_SPEC else 1.0)):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.metrics["combined_score"] == pytest.approx(0.81)
    assert "never fires" in r.artifacts["compile_notes"]


def test_evaluate_void_when_control_passes(tmp_path):
    fake = Fake()
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run", lambda *a, **k: og_result(1.0)):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "void" and r.metrics["combined_score"] == 0
    # Neither the void result nor the failed control is cached.
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run", lambda s, *a, **k: og_result(0.0 if s == evaluator.EMPTY_SPEC else 1.0)):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "opengfw" and r.metrics["success_rate"] == 1.0


def test_evaluate_docker_failure_isnt_cached(tmp_path):
    fake = Fake()

    def broken(*a, **k):
        raise opengfw.StageError("docker: no daemon")

    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run", broken):
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path))
    assert r.artifacts["stage"] == "opengfw" and "no daemon" in r.artifacts["error"]
    cache = gs.ResultCache(str(tmp_path / "cache"), "t", "docker-opengfw", evaluator.datetime.now(evaluator.timezone.utc).date().isoformat())
    assert cache.get(gs.cache_key("c" * 64, "rules-only", 6)) is None


def test_evaluate_loopback_fitness(tmp_path):
    fake = Fake(cand_wire=100_000)
    with mock.patch("subprocess.run", fake), mock.patch.object(opengfw, "run") as og:
        r = evaluator.evaluate(candidate(tmp_path), settings(tmp_path, fitness="loopback"))
    assert r.metrics["combined_score"] == 1.0 and not og.called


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


def test_opengfw_run_wires_containers():
    client = mock.MagicMock()
    made = []

    def container(name):
        c = mock.MagicMock(name=name)
        c.attrs = {"NetworkSettings": {"Networks": {"bridge": {"IPAddress": {"mb": "10.0.0.2", "srv": "10.0.0.3", "cl": "10.0.0.4"}[name]}}}}
        made.append(c)
        return c

    client.containers.run.side_effect = lambda *a, **k: container("mb")
    client.containers.create.side_effect = lambda *a, **k: container("srv" if "server" in k["command"] else "cl")
    out = [b'{"stage":"done","byte_exact":true}\n{"stage":"handshake","error":"timeout"}\n', b""]
    with mock.patch.object(opengfw, "ensure_images"):
        cl_logs = iter(out)
        orig = client.containers.create.side_effect

        def create(*a, **k):
            c = orig(*a, **k)
            c.wait.return_value = {"StatusCode": 1}
            c.logs.side_effect = lambda stdout, stderr: next(cl_logs)
            return c

        client.containers.create.side_effect = create
        r = opengfw.run(b'{"shaping":1}', "blocked.example", 2, 65536, 5, client=client)
    assert r["success_rate"] == 0.5
    mb_kwargs = client.containers.run.call_args.kwargs
    assert mb_kwargs["sysctls"]["net.ipv4.ip_forward"] == "1"
    rules = os.path.join(list(mb_kwargs["volumes"])[0], "rules.yaml")
    assert not os.path.exists(rules), "the config copy is removed"
    cl_cmd = client.containers.create.call_args_list[1].kwargs["command"][2]
    assert "ip route add 10.0.0.3/32 via 10.0.0.2" in cl_cmd and "--server 10.0.0.3:4433" in cl_cmd and "--runs 2" in cl_cmd
    for c in made:
        c.remove.assert_called_once_with(force=True)
    made[1].put_archive.assert_called_once()


def test_opengfw_config_has_the_domain():
    d = opengfw.opengfw_config("blocked.example")
    try:
        with open(os.path.join(d, "rules.yaml")) as f:
            assert '"blocked.example"' in f.read()
    finally:
        import shutil

        shutil.rmtree(d)


def test_opengfw_docker_errors_are_stage_errors():
    client = mock.MagicMock()
    client.containers.run.side_effect = RuntimeError("boom")
    with mock.patch.object(opengfw, "ensure_images"), pytest.raises(opengfw.StageError, match="boom"):
        opengfw.run(b"{}", "d", 1, 65536, 5, client=client)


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
        s = evaluator.Settings(scenario=scenario, fitness="loopback", cache_dir=str(tmp_path), run_id="seeds", loopback_runs=1)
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
    s = evaluator.Settings(cache_dir=str(tmp_path), run_id="docker")
    seeds = os.path.join(HERE, "seeds", "rules-only")
    decoy = evaluator.evaluate(os.path.join(seeds, "08-cv-decoy-high-offset.json"), s)
    assert decoy.artifacts["stage"] == "opengfw" and decoy.metrics["success_rate"] == 1.0, decoy.artifacts
    split = evaluator.evaluate(os.path.join(seeds, "06-cv-crypto-split.json"), s)
    assert split.artifacts["stage"] == "opengfw" and split.metrics["success_rate"] == 0.0, split.artifacts
