"""The live search (glamour DESIGN.md §19.10): the gate, the sample, the
coordinator (ports, controls, onset, confirmation, the budget, VPS
lifetimes), the vantage points and the evaluator's in-country stage.
Every provider and host is a fake: nothing here reaches a cloud API or a
machine."""

import json
import os
import sys
import threading
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

import pytest
import yaml

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import coordinator as co  # noqa: E402
import evaluator  # noqa: E402
import glamour_spec as gs  # noqa: E402
import ladder  # noqa: E402
import live  # noqa: E402
import make_config  # noqa: E402
import middlebox  # noqa: E402
import run_search  # noqa: E402
import snapshot  # noqa: E402
import vantage as vp  # noqa: E402

POSITIVE = b'{"shaping":1,"framing":{"stages":[]}}'
CANDIDATE = b'{"shaping":1,"rules":[]}'
TIMEOUT = "timeout: no recent network activity"


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


# A fake censor and the fake hosts it acts through.

class World:
    """What the fake hosts share: the test server's running glamour-loops
    and a censor policy. policy(spec bytes) is "pass", "block" (dropped
    from onset_s after the first datagram), or a list of per-run verdicts."""

    def __init__(self, clock, onset_s=0.4, policy=None):
        self.clock, self.onset_s = clock, onset_s
        self.servers = {}  # handle -> dict(ports, arrivals path, spec path)
        self.policy = policy or (lambda spec: "block" if spec == co.EMPTY_SPEC else "pass")
        self.clients = []  # every client argv run
        self.run_s = 5.0  # what each batch's client takes on the clock

    def verdicts(self, spec, k):
        v = self.policy(spec)
        return v if isinstance(v, list) else [v] * k


class FakeHost(vp.RemoteHost):
    def __init__(self, address, world, role):
        self.address, self.world, self.role = address, world, role
        self.files, self.closed, self.alive = {}, 0, True
        self.killed = []

    def run(self, argv, timeout):
        if not self.alive:
            raise vp.RemoteError(f"{self.address} is gone")
        if argv == ["true"]:
            return vp.CommandResult(0, "", "")
        assert argv[1] == "client", argv
        self.world.clients.append(argv)
        a = dict(zip(argv[2::2], argv[3::2]))
        spec = self.files[a["--spec"]]
        ports = [int(p) for p in a["--ports"].split(",")]
        probe = "--probe" in argv
        srv = next(s for s in self.world.servers.values() if s["ports"] == ports and s["live"])
        server_host = srv["host"]
        lines, out = [], []
        for port, verdict in zip(ports, self.world.verdicts(spec, len(ports))):
            trace, arrived = [], []
            ts = [0.0, 30.0] + ([250.0 * (i + 1) for i in range(40)] if probe else [])
            for n, t in enumerate(ts):
                did = f"{port}-{n}"
                trace.append({"n": n, "t_ms": t, "id": did, "len": 1200 if n < 2 else 20, "probe": n >= 2, "ok": True})
                if verdict == "pass" or (verdict == "block" and t < self.world.onset_s * 1000):
                    arrived.append(did)
            for did in arrived:
                lines.append(json.dumps({"arrival": did, "port": port, "from": "198.51.100.1:40000"}))
            base = {"local_addr": f"10.0.0.2:{40000 + port}", "server_addr": f"{server_host.address}:{port}",
                    "wire_bytes_out": 3000, "wire_bytes": 6000, "max_datagram": 1200}
            if probe:
                base["trace"] = trace
            if verdict == "pass":
                out.append({**base, "stage": "done", "byte_exact": True})
            elif verdict == "block":
                out.append({**base, "stage": "handshake", "byte_exact": False, "error": TIMEOUT})
            elif verdict == "refused":
                out.append({**base, "stage": "handshake", "byte_exact": False, "error": "connection refused"})
            elif verdict == "dial":
                out.append({**base, "stage": "dial", "byte_exact": False, "error": "no route"})
        prev = server_host.files.get(srv["arrivals"], b"")
        server_host.files[srv["arrivals"]] = prev + ("\n".join(lines) + "\n").encode()
        self.world.clock.sleep(self.world.run_s)
        code = 0 if all(r["stage"] == "done" for r in out) else 1
        return vp.CommandResult(code, "\n".join(json.dumps(r) for r in out) + "\n", "")

    def put(self, path, data, mode=0o644):
        if not self.alive:
            raise vp.RemoteError(f"{self.address} is gone")
        self.files[path] = data

    def read(self, path):
        return self.files.get(path, b"")

    def spawn(self, argv, stdout_path):
        assert argv[1] == "server"
        a = dict(zip(argv[2::2], argv[3::2]))
        h = str(len(self.world.servers) + 1)
        self.world.servers[h] = {"ports": [int(p) for p in a["--ports"].split(",")], "arrivals": a["--arrivals"],
                                 "spec": self.files[a["--spec"]], "host": self, "live": True, "sni": a["--sni"]}
        self.files[stdout_path] = b"ready 0.0.0.0:1\n"
        return h

    def kill(self, handle):
        self.killed.append(handle)
        self.world.servers[handle]["live"] = False

    def close(self):
        self.closed += 1


class FakeEcs(vp.EcsApi):
    def __init__(self, clock, polls=1):
        self.clock, self.polls = clock, polls
        self.instances, self.calls, self.n = {}, [], 0

    def run_instance(self, region, params, tags, auto_release, name):
        self.n += 1
        iid = f"i-{self.n}"
        self.instances[iid] = {"region": region, "tags": dict(tags), "polls": self.polls, "auto": auto_release,
                               "params": params, "created": ""}
        self.calls.append(("run", iid))
        return iid

    def describe(self, region, ids=None, tags=None):
        out = []
        for iid, i in self.instances.items():
            if ids and iid not in ids:
                continue
            if tags and any(i["tags"].get(k) != v for k, v in tags.items()):
                continue
            running = i["polls"] <= 0
            i["polls"] -= 1
            out.append(vp.Instance(iid, "Running" if running else "Pending", f"203.0.113.{self.n}" if running else "",
                                   region, i["tags"], i["created"]))
        return out

    def delete(self, region, ids):
        self.calls.append(("delete", tuple(ids)))
        for iid in ids:
            self.instances.pop(iid, None)


def ls(**kw):
    d = dict(runs=3, void_retries=1, void_wait_s=30, late_margin_s=2.0, idle_release_s=600, teardown_after_h=1,
             release_estimate_s=60, provision_timeout_s=60)
    d.update(kw)
    return live.live_settings(d)


def make(tmp_path, country="cn", world=None, clock=None, settings=None, approval=(1000, 10.0), provisioned=None,
         ecs=None, one_vantage=False):
    clock = clock or Clock()
    world = world or World(clock)
    run_dir = str(tmp_path / "run")
    os.makedirs(run_dir, exist_ok=True)
    if approval:
        co.approve(run_dir, approval[0], approval[1], "tester")
    s = settings or ls()
    cfg = co.Config("r1", run_dir, country, "blocked.example", 65536, 1500, s, POSITIVE, b"ELF")
    server = FakeHost("192.0.2.1", world, "server")
    if provisioned is None:
        provisioned = country == "cn"
    if provisioned:
        ecs = ecs or FakeEcs(clock)
        hosts = {}

        def host(ip, hosts=hosts):
            hosts[ip] = FakeHost(ip, world, "vantage")
            return hosts[ip]

        cfgv = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
        primary = vp.AlibabaVantage("cn-primary", {**cfgv, "region": "cn-hangzhou"}, ecs, host, clock=clock,
                                    sleep=clock.sleep, poll_s=1)
        confirm = vp.AlibabaVantage("cn-confirm", {**cfgv, "region": "cn-shanghai"}, ecs, host, clock=clock,
                                    sleep=clock.sleep, poll_s=1)
    else:
        primary = vp.StandingVantage(f"{country}-primary", country, FakeHost("198.51.100.20", world, "vantage"))
        confirm = vp.StandingVantage(f"{country}-confirm", country, FakeHost("198.51.100.21", world, "vantage"))
    if one_vantage:
        confirm = None
    ports = co.PortTable(str(tmp_path / "state" / "ports.json"), s.port_low, s.port_high, s.cooldown(country),
                         clock=clock, sleep=clock.sleep)
    c = co.Coordinator(cfg, server, primary, confirm, ports, clock=clock, sleep=clock.sleep)
    c.start()
    return SimpleNamespace(c=c, world=world, clock=clock, ecs=ecs, server=server, run_dir=run_dir)


# The gate.

def results(gfw=True, tspu=True, approx=False, opengfw=True):
    r = {"gfw-2025": {"passed": gfw, "success_rate": 1.0 if gfw else 0.0},
         "tspu-2026": {"passed": tspu, "success_rate": 1.0 if tspu else 0.0},
         "opengfw": {"passed": opengfw, "success_rate": 1.0 if opengfw else 0.0}}
    if approx:
        r["gfw-2025"]["approximation"] = "the spec uses split"
    return r


def test_the_gate_is_the_countrys_rung_alone():
    s = ls(sample_share=0.0, approx_share=0.0)
    assert live.gate("cn", results(gfw=True, tspu=False), 1, "h", s).dispatch
    # Every other rung passing doesn't stand in for gfw-2025.
    d = live.gate("cn", results(gfw=False, tspu=True, opengfw=True), 1, "h", s)
    assert not d.dispatch and d.rung == "gfw-2025" and d.kind == "stopped" and "gfw-2025" in d.why()
    assert live.gate("ru", results(gfw=False, tspu=True), 1, "h", s).dispatch
    assert not live.gate("ru", results(gfw=True, tspu=False), 1, "h", s).dispatch


def test_the_sample_shares_and_seed():
    s = ls()
    hashes = [f"h{i}" for i in range(4000)]
    plain = [live.gate("cn", results(gfw=False), 7, h, s) for h in hashes]
    approx = [live.gate("cn", results(gfw=False, approx=True), 7, h, s) for h in hashes]
    share = sum(d.sampled for d in plain) / len(hashes)
    ashare = sum(d.sampled for d in approx) / len(hashes)
    assert 0.08 < share < 0.12 and 0.46 < ashare < 0.54
    assert all(d.share == 0.1 and not d.approximation for d in plain)
    assert all(d.share == 0.5 and d.approximation for d in approx)
    # An approximation label never lets a spec through on its own: only
    # the draw does.
    assert all(d.dispatch == (d.draw < 0.5) for d in approx)
    # The draw is the seed's and the spec's alone.
    again = [live.gate("cn", results(gfw=False), 7, h, s).sampled for h in hashes]
    assert again == [d.sampled for d in plain]
    other = [live.gate("cn", results(gfw=False), 8, h, s).sampled for h in hashes]
    assert other != again
    # A pass is never "sampled", and an approximation label on a tspu block
    # isn't one gfw-2025's.
    d = live.gate("cn", results(gfw=True), 7, "h", s)
    assert d.passed and not d.sampled and d.kind == "pass"


def test_iran_and_unknown_countries_are_refused():
    with pytest.raises(ValueError, match="waits for it"):
        live.check_country("ir", ["gfw-2025", "tspu-2026"])
    with pytest.raises(ValueError, match="only"):
        live.check_country("xx", ["gfw-2025"])
    with pytest.raises(ValueError, match="enable it"):
        live.check_country("ru", ["gfw-2025"])
    assert live.check_country("cn", ["gfw-2025"]) == "gfw-2025"
    with pytest.raises(vp.Refused, match="Iran"):
        vp.load_hosts({"server": {}}, "ir", "/kh")


def test_records_count_once_and_disagree_both_ways(tmp_path):
    r = live.Records(str(tmp_path))
    s = ls()
    stopped = live.gate("cn", results(gfw=False), 1, "a", ls(sample_share=0.0))
    sampled = live.gate("cn", results(gfw=False), 1, "b", ls(sample_share=1.0))
    passed = live.gate("cn", results(gfw=True), 1, "c", s)
    for h, d in (("a", stopped), ("a", stopped), ("b", sampled), ("c", passed)):
        r.note_gate(h, d)
    assert r.note_disagreement("b", "{spec b}", sampled, {"success_rate": 0.0}) is None
    strict = r.note_disagreement("b", "{spec b}", sampled, {"success_rate": 1.0, "primary": {"vantage": "cn-primary"}})
    loose = r.note_disagreement("c", "{spec c}", passed, {"success_rate": 1 / 3})
    assert strict["direction"] == "rung too strict" and loose["direction"] == "rung too loose"
    assert strict["rung_verdict"]["passed"] is False and strict["censor_verdict"]["passed"] is True
    assert loose["spec"] == "{spec c}" and loose["censor_verdict"]["success_rate"] == pytest.approx(1 / 3)
    rep = r.report()
    assert rep["gated"] == 3 and rep["gate_passed"] == 1 and rep["gate_stopped"] == 1 and rep["sampled"] == 1
    assert rep["disagreements"] == {"rung too strict": 1, "rung too loose": 1}


# Onset.

def test_run_onset_is_where_sustained_loss_begins():
    def run(*arrived_flags):
        return {"trace": [{"id": str(i), "t_ms": 100.0 * i, "ok": True} for i in range(len(arrived_flags))]}, \
            {str(i) for i, a in enumerate(arrived_flags) if a}

    # An isolated loss before the block isn't the onset.
    r, got = run(1, 0, 1, 1, 0, 0, 0)
    assert co.run_onset(r, got) == pytest.approx(0.4)
    r, got = run(0, 0, 0)
    assert co.run_onset(r, got) == 0.0
    r, got = run(1, 0, 1)
    assert co.run_onset(r, got) is None
    assert co.run_onset({"trace": []}, set()) is None
    # A write the socket refused never left.
    r = {"trace": [{"id": "0", "t_ms": 0, "ok": True}, {"id": "1", "t_ms": 50, "ok": True},
                   {"id": "2", "t_ms": 90, "ok": False}]}
    assert co.run_onset(r, {"0", "2"}) == pytest.approx(0.05)


def test_late_exchange_waits_the_largest_recent_onset(tmp_path):
    t = make(tmp_path)
    t.world.onset_s = 1.3
    t.c.onsets.add("cn-primary", 4.0)
    out = t.c.evaluate(CANDIDATE, "h")
    # Probes every 250 ms: the last to arrive went at 1.25 s, so loss
    # begins with the one at 1.5 s.
    assert out["primary"]["onset_s"] == pytest.approx(1.5)
    cand = [a for a in t.world.clients if "--probe" not in a]
    late = [a[a.index("--late-after") + 1] for a in cand]
    # The older control's 4 s onset is recent, so it rules, plus the margin.
    assert late[:2] == ["6000ms", "6000ms"]
    # Once it ages out of the window, the measured onset rules.
    t.clock.t += 3601
    t.world.clients.clear()
    t.c.evaluate(b'{"shaping":1,"rules":[1]}', "h2")
    cand = [a for a in t.world.clients if "--probe" not in a]
    assert cand[1][cand[1].index("--late-after") + 1] == "3500ms"
    # In every batch the failing control, which runs first, traces and
    # probes; the framing builtin and the candidate don't.
    assert len(t.world.clients) % 3 == 0
    for i, argv in enumerate(t.world.clients):
        assert ("--probe" in argv) == (i % 3 == 0)


def test_a_control_with_no_loss_point_sets_no_onset(tmp_path):
    t = make(tmp_path)
    t.world.onset_s = 1000  # everything arrives, yet the handshake times out
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["primary"]["onset_s"] is None
    assert out["primary"]["late_after_s"] == pytest.approx(ladder.GFW_ONSET_S + 2.0)


# Controls and confirmation.

def test_controls_void_a_batch_and_it_runs_again(tmp_path):
    clock = Clock()
    flaky = {"n": 0}

    def policy(spec):
        if spec == co.EMPTY_SPEC:
            flaky["n"] += 1
            return "pass" if flaky["n"] == 1 else "block"  # the censor was off for the first batch
        return "pass"

    t = make(tmp_path, clock=clock, world=World(clock, policy=policy))
    before = clock.t
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["primary"]["success_rate"] == 1.0 and out["confirmed"]
    assert clock.t - before >= 30  # it waited before running again


@pytest.mark.parametrize("policy, why", [
    (lambda s: "pass", "the censor isn't blocking"),
    (lambda s: "refused" if s == co.EMPTY_SPEC else "pass", "didn't fail as a drop"),
    (lambda s: "block" if s in (co.EMPTY_SPEC, POSITIVE) else "pass", "framing builtin failed"),
    (lambda s: "dial" if s == CANDIDATE else ("block" if s == co.EMPTY_SPEC else "pass"), "before its traffic"),
])
def test_a_batch_still_void_voids_the_spec(tmp_path, policy, why):
    clock = Clock()
    t = make(tmp_path, clock=clock, world=World(clock, policy=policy))
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and why in out["void"] and "after 2 batches" in out["void"]


def test_confirmation_at_a_second_vantage_point(tmp_path):
    clock = Clock()
    verdicts = {"cn-primary": ["pass", "pass", "block"], "cn-confirm": ["block", "block", "pass"]}
    t = make(tmp_path, clock=clock)

    def policy(spec):
        if spec != CANDIDATE:
            return "block" if spec == co.EMPTY_SPEC else "pass"
        return verdicts["cn-confirm" if t.c.held.get("cn-confirm") and t.c.held["cn-confirm"].busy else "cn-primary"]

    t.world.policy = policy
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["primary"]["vantage"] == "cn-primary" and out["confirm"]["vantage"] == "cn-confirm"
    assert out["primary"]["success_rate"] == pytest.approx(2 / 3)
    assert out["success_rate"] == pytest.approx(1 / 3) and out["confirmed"] and not out["elite"]
    assert out["evidence"] == live.EVIDENCE and "G4b2" in out["evidence"]
    # Below one half, no confirmation runs.
    t.world.policy = lambda s: "block" if s in (co.EMPTY_SPEC, CANDIDATE) else "pass"
    out = t.c.evaluate(CANDIDATE, "h3")
    assert out["confirm"] is None and out["success_rate"] == 0 and not out["confirmed"]


def test_a_spec_passing_both_is_an_elite(tmp_path):
    t = make(tmp_path)
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["elite"] and out["success_rate"] == 1.0
    # Every spec runs with the blocked SNI, its own server per spec.
    assert {s["sni"] for s in t.world.servers.values()} == {"blocked.example"}
    assert [s["spec"] for s in t.world.servers.values()][:3] == [co.EMPTY_SPEC, POSITIVE, CANDIDATE]
    assert all(not s["live"] for s in t.world.servers.values())


# Ports.

def test_ports_cool_down_per_vantage_point_and_server(tmp_path):
    clock = Clock()
    p = co.PortTable(str(tmp_path / "ports.json"), 20000, 20010, 190, clock=clock, sleep=clock.sleep)
    a = p.lease("v|1.1.1.1|2.2.2.2", 6, hold_s=60, until=clock.t)
    assert len(set(a)) == 6 and all(20000 <= x < 20010 for x in a)
    p.release("v|1.1.1.1|2.2.2.2", a)
    b = p.lease("v|1.1.1.1|2.2.2.2", 4, hold_s=60, until=clock.t)
    assert not set(a) & set(b)
    # Another vantage address (a fresh instance) has its own cooldowns.
    assert len(p.lease("v|9.9.9.9|2.2.2.2", 10, hold_s=60, until=clock.t)) == 10
    p.release("v|1.1.1.1|2.2.2.2", b)
    # Every port touched: the next lease waits for the cooldown.
    start = clock.t
    c = p.lease("v|1.1.1.1|2.2.2.2", 3, hold_s=60, until=clock.t + 400)
    assert clock.t - start >= 190 and len(c) == 3
    with pytest.raises(co.NoPorts):
        p.lease("v|1.1.1.1|2.2.2.2", 10, hold_s=60, until=clock.t + 5)
    # A lease still held counts as in use until hold_s, then the cooldown.
    q = co.PortTable(str(tmp_path / "p2.json"), 20000, 20001, 10, clock=clock, sleep=clock.sleep)
    q.lease("k", 1, hold_s=100, until=clock.t)
    assert q.try_lease("k", 1, hold_s=1) is None
    clock.t += 105
    assert q.try_lease("k", 1, hold_s=1) is None
    clock.t += 10
    assert q.try_lease("k", 1, hold_s=1) == [20000]
    with pytest.raises(ValueError, match="below the client's source ports"):
        co.PortTable(str(tmp_path / "x"), 30000, 40000, 10)


def test_cooldowns_are_the_countrys_block():
    assert ls().cooldown("cn") == 190 and ls().cooldown("ru") == 430 and ls(cooldown_s=5).cooldown("ru") == 5
    with pytest.raises(ValueError, match="below the client's source ports"):
        live.live_settings({"port_high": 40000})


def test_no_run_reuses_a_cooling_port(tmp_path):
    t = make(tmp_path)
    for i in range(3):
        t.c.evaluate(CANDIDATE, f"h{i}")
    used = {}
    for i, argv in enumerate(t.world.clients):
        a = dict(zip(argv[2::2], argv[3::2]))
        for p in a["--ports"].split(","):
            used.setdefault(p, []).append(i)
    assert all(len(v) == 1 for v in used.values())


# The budget.

def test_the_budget_counts_controls_retries_and_confirmation(tmp_path):
    s = ls()
    assert co.Config("r", "", "cn", "b", 65536, 1500, s, b"", b"").worst_runs() == 2 * 2 * 3 * 3
    t = make(tmp_path, approval=(35, 10.0))  # one short of the worst case
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and "36" in out["void"]
    assert t.world.clients == [] and t.ecs.calls == []
    assert t.c.budget.state["limit_reached"]
    t2 = make(tmp_path / "b", approval=(36, 10.0))
    out = t2.c.evaluate(CANDIDATE, "h")
    assert out["elite"]
    # It counts what ran: two batches of three specs, k runs each.
    assert t2.c.budget.state["runs_used"] == 18 and t2.c.budget.reserved == 0
    assert t2.c.evaluate(CANDIDATE, "h2").get("limit_reached")


def test_the_budget_is_checked_in_vps_hours_too(tmp_path):
    t = make(tmp_path, approval=(1000, 0.05))
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and "VPS-hours" in out["void"] and t.ecs.calls == []


def test_standing_hosts_cost_no_vps_hours(tmp_path):
    t = make(tmp_path, country="ru", approval=(1000, 0.0))
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["elite"] and t.c.budget.vps_hours(t.clock()) == 0


def test_only_an_approval_raises_the_limit(tmp_path):
    t = make(tmp_path, approval=(10, 1.0))
    assert t.c.evaluate(CANDIDATE, "h").get("limit_reached")
    co.approve(t.run_dir, 100, 5.0, "operator", "more")
    assert t.c.budget.limit()["runs"] == 100
    assert "void" not in t.c.evaluate(CANDIDATE, "h")
    with pytest.raises(ValueError):
        co.approve(t.run_dir, 5, 1.0, " ")
    # No approval, no live work.
    t3 = make(tmp_path / "none", approval=None)
    assert t3.c.evaluate(CANDIDATE, "h").get("limit_reached")


# VPS lifetimes.

def test_instances_are_tagged_and_released_when_idle(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    assert len(t.ecs.instances) == 2
    for i in t.ecs.instances.values():
        assert i["tags"][vp.TAG_SCENARIO] == "quic-glamour" and i["tags"][vp.TAG_RUN] == "r1"
        assert i["auto"].endswith("Z")
    t.c.tick()
    assert len(t.ecs.instances) == 2
    t.clock.t += 601
    t.c.tick()
    assert t.ecs.instances == {} and t.c.held == {}
    used = t.c.budget.vps_hours(t.clock())
    t.clock.t += 600
    assert t.c.budget.vps_hours(t.clock()) == pytest.approx(used)
    # The next batch provisions afresh, with a fresh IP.
    t.c.evaluate(CANDIDATE, "h2")
    assert len(t.ecs.instances) == 2


def test_the_hard_stop_releases_everything(tmp_path):
    t = make(tmp_path, approval=(1000, 1.0))
    t.c.evaluate(CANDIDATE, "h")
    assert len(t.ecs.instances) == 2
    # Not yet: two instances' lifetimes plus their release time stay short
    # of the limit.
    t.clock.t += 500
    t.c.tick()
    assert len(t.ecs.instances) == 2 and t.c.stopped is None
    # Busy, so idle release doesn't take them first; then the lifetimes,
    # with the live instances' release time, reach the limit.
    for h in t.c.held.values():
        h.busy = 1
    t.clock.t += 1300
    t.c.tick()
    assert t.ecs.instances == {} and "VPS-hours" in t.c.stopped
    out = t.c.evaluate(CANDIDATE, "h2")
    assert out.get("limit_reached") and t.ecs.n == 2


def test_the_teardown_deadline_releases_everything(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    deadline = t.c.teardown_at
    assert deadline == pytest.approx(1_000_000 + 3600, abs=1)
    for i in list(t.ecs.instances.values()):
        assert i["tags"][vp.TAG_DEADLINE] == datetime.fromtimestamp(deadline, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t.c.held["cn-primary"].busy = 1  # a batch in progress doesn't hold it up
    t.clock.t = deadline
    t.c.tick()
    assert t.ecs.instances == {} and "teardown" in t.c.stopped
    assert t.c.evaluate(CANDIDATE, "h2").get("limit_reached")
    # A restarted coordinator keeps the run's deadline.
    t2 = make(tmp_path, clock=t.clock, approval=None, ecs=t.ecs)
    assert t2.c.teardown_at == deadline


def test_provisioning_past_the_deadline_is_refused_without_a_tick(tmp_path):
    t = make(tmp_path)
    t.clock.t = t.c.teardown_at + 1
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and t.ecs.calls == []


def test_start_sweeps_what_a_crashed_coordinator_left(tmp_path):
    clock = Clock()
    ecs = FakeEcs(clock)
    t = make(tmp_path, clock=clock, ecs=ecs)
    t.c.evaluate(CANDIDATE, "h")
    other = ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "other"}, "", "x")
    # The coordinator dies holding two instances; a new one starts.
    clock.t += 300
    t2 = make(tmp_path, clock=clock, ecs=ecs, approval=None)
    assert set(ecs.instances) == {other}
    assert t2.c.budget.open_instances() == []
    # An instance the ledger never saw is charged from its creation.
    iid = ecs.run_instance("cn-shanghai", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"}, "", "x")
    ecs.instances[iid]["created"] = datetime.fromtimestamp(clock.t - 7200, timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    assert iid in t2.c.start()
    assert t2.c.budget.state["instances"][iid]["end"] - t2.c.budget.state["instances"][iid]["start"] >= 7100
    # --all-runs sweeps every run's instances.
    assert other in t2.c.sweep(vp.sweep_tags(None))


def test_shutdown_releases_everything(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    t.c.shutdown()
    assert t.ecs.instances == {} and t.c.budget.open_instances() == []


# Vantage points.

def test_alibaba_releases_an_instance_that_never_came_up(tmp_path):
    clock = Clock()
    ecs = FakeEcs(clock, polls=10 ** 6)
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip: None, provision_timeout_s=30, clock=clock,
                          sleep=clock.sleep)
    with pytest.raises(vp.RemoteError, match="not running"):
        v.acquire({"a": "b"}, datetime.now(timezone.utc))
    assert ecs.instances == {} and ecs.calls[-1] == ("delete", ("i-1",))

    # Up, but never taking SSH commands.
    class Dead(FakeHost):
        def run(self, argv, timeout):
            raise vp.RemoteError("refused")

    ecs = FakeEcs(clock)
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip: Dead(ip, None, "v"), provision_timeout_s=30,
                          clock=clock, sleep=clock.sleep)
    with pytest.raises(vp.RemoteError, match="SSH"):
        v.acquire({}, datetime.now(timezone.utc))
    assert ecs.instances == {}
    with pytest.raises(ValueError, match="missing"):
        vp.AlibabaVantage("x", {}, ecs, None)


def test_alibaba_auto_release_is_at_least_half_an_hour_ahead(tmp_path):
    clock = Clock()
    ecs = FakeEcs(clock, polls=0)
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip: FakeHost(ip, None, "v"), clock=clock, sleep=clock.sleep)
    lease = v.acquire({"k": "v"}, datetime(2000, 1, 1, tzinfo=timezone.utc))
    auto = datetime.strptime(ecs.instances[lease.instance_id]["auto"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert auto >= datetime.now(timezone.utc) + vp.MIN_AUTO_RELEASE - __import__("datetime").timedelta(seconds=5)
    later = datetime(2100, 1, 1, tzinfo=timezone.utc)
    lease2 = v.acquire({}, later)
    assert ecs.instances[lease2.instance_id]["auto"] == "2100-01-01T00:00:00Z"
    v.release(lease)
    assert lease.instance_id not in ecs.instances and lease.host.closed == 1


class _Model:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def test_alibaba_sdk_requests():
    calls = []
    page = {"n": 0}

    class Client:
        def __init__(self, config):
            calls.append(("client", config.kw))

        def run_instances(self, req):
            calls.append(("run", req.__dict__))
            return _Model(body=_Model(instance_id_sets=_Model(instance_id_set=["i-9"])))

        def describe_instances(self, req):
            calls.append(("describe", req.__dict__))
            page["n"] += 1
            inst = _Model(instance_id=f"i-{page['n']}", status="Running",
                          public_ip_address=_Model(ip_address=["203.0.113.9"]), eip_address=_Model(ip_address=""),
                          tags=_Model(tag=[_Model(tag_key="circumvolve", tag_value="quic-glamour")]),
                          creation_time="2026-12-18T01:02Z")
            return _Model(body=_Model(instances=_Model(instance=[inst]), total_count=101))

        def delete_instances(self, req):
            calls.append(("delete", req.__dict__))

    class Config:
        def __init__(self, **kw):
            self.kw = kw

    models = SimpleNamespace(RunInstancesRequest=_Model, RunInstancesRequestTag=_Model,
                             DescribeInstancesRequest=_Model, DescribeInstancesRequestTag=_Model,
                             DeleteInstancesRequest=_Model)
    sdk = SimpleNamespace(models=models, Client=Client, Config=Config, Credential=lambda: "default-chain")
    api = vp.AlibabaEcsApi(sdk=sdk)
    assert api.run_instance("cn-hangzhou", {"image_id": "img"}, {"b": "2", "a": "1"}, "2027-01-01T00:00:00Z", "n") == "i-9"
    run = next(c[1] for c in calls if c[0] == "run")
    assert run["region_id"] == "cn-hangzhou" and run["amount"] == 1 and run["instance_charge_type"] == "PostPaid"
    assert run["auto_release_time"] == "2027-01-01T00:00:00Z" and run["image_id"] == "img"
    assert [(t.key, t.value) for t in run["tag"]] == [("a", "1"), ("b", "2")]
    assert calls[0] == ("client", {"credential": "default-chain", "endpoint": "ecs.cn-hangzhou.aliyuncs.com"})
    got = api.describe("cn-hangzhou", tags={"circumvolve": "quic-glamour"})
    assert [i.id for i in got] == ["i-1", "i-2"] and got[0].public_ip == "203.0.113.9"
    assert got[0].tags == {"circumvolve": "quic-glamour"}
    d = [c[1] for c in calls if c[0] == "describe"]
    assert [x["page_number"] for x in d] == [1, 2] and d[0]["tag"][0].key == "circumvolve"
    api.describe("cn-hangzhou", ids=["i-1"])
    assert json.loads([c[1] for c in calls if c[0] == "describe"][-1]["instance_ids"]) == ["i-1"]
    api.delete("cn-hangzhou", ["i-1", "i-2"])
    assert calls[-1] == ("delete", {"region_id": "cn-hangzhou", "instance_id": ["i-1", "i-2"], "force": True})


def test_ssh_host_commands_without_a_network():
    execd = []

    class Chan:
        def recv_exit_status(self):
            return 0

        def shutdown_write(self):
            pass

    class Stream:
        def __init__(self, data=b""):
            self.data, self.channel, self.written = data, Chan(), b""

        def read(self):
            return self.data

        def write(self, b):
            self.written += b

    class Client:
        def connect(self, addr, **kw):
            execd.append(("connect", addr, kw["username"], kw["key_filename"], kw["allow_agent"]))

        def exec_command(self, cmd, timeout):
            execd.append(("exec", cmd))
            i = Stream()
            execd.append(("stdin", i))
            return i, Stream(b"4242\n" if "nohup" in cmd else b"ok"), Stream()

        def close(self):
            execd.append(("close",))

    h = vp.SSHHost("203.0.113.5", "root", "/keys/k", client_factory=Client)
    assert h.run(["glamour-loop", "client", "--spec", "/tmp/a b.json"], 10).stdout == "ok"
    assert execd[0] == ("connect", "203.0.113.5", "root", "/keys/k", False)
    assert execd[1] == ("exec", "glamour-loop client --spec '/tmp/a b.json'")
    h.put("/tmp/qg/x.json", b"{}", 0o755)
    put = [e for e in execd if e[0] == "exec"][-1][1]
    assert put.startswith("mkdir -p /tmp/qg && cat > /tmp/qg/x.json && chmod 755")
    assert [e for e in execd if e[0] == "stdin"][-1][1].written == b"{}"
    assert h.spawn(["glamour-loop", "server"], "/tmp/qg/o") == "4242"
    h.kill("4242")
    h.kill("1; rm -rf /")  # not a pid: nothing runs
    assert [e for e in execd if e[0] == "exec"][-1][1] == "kill 4242 2>/dev/null || true"
    h.close()
    assert execd[-1] == ("close",)


def hosts_cfg(**over):
    c = {"server": {"address": "192.0.2.1", "ssh_user": "root", "ssh_key_file": "/k"},
         "cn": {r: {"kind": "alibaba", **{k: "x" for k in vp.AlibabaVantage.REQUIRED}} for r in ("primary", "confirm")},
         "ru": {"primary": {"kind": "standing", "address": "198.51.100.20", "ssh_user": "u", "ssh_key_file": "/k"},
                "confirm": {"kind": "standing", "address": "198.51.100.21", "ssh_user": "u", "ssh_key_file": "/k"}}}
    c.update(over)
    return c


def test_hosts_files_carry_no_secrets_and_two_vantage_points():
    made = []
    ssh = lambda a, u, k: made.append(a) or FakeHost(a, None, "x")  # noqa: E731
    h = vp.load_hosts(hosts_cfg(), "cn", "/kh", ecs=FakeEcs(Clock()), ssh=ssh)
    assert h.primary.provisioned and h.confirm.provisioned and h.server.address == "192.0.2.1"
    h = vp.load_hosts(hosts_cfg(), "ru", "/kh", ssh=ssh)
    assert not h.primary.provisioned and h.primary.host.address == "198.51.100.20"
    bad = hosts_cfg()
    bad["cn"]["primary"]["access_key_secret"] = "x"
    with pytest.raises(vp.Refused, match="secret"):
        vp.load_hosts(bad, "cn", "/kh", ecs=FakeEcs(Clock()), ssh=ssh)
    with pytest.raises(vp.Refused, match="secret"):
        vp.load_hosts(hosts_cfg(server={"address": "a", "ssh_user": "u", "ssh_key_file": "k", "password": "p"}),
                      "cn", "/kh", ssh=ssh)
    # Russia starts on one standing machine; China must name both.
    one = hosts_cfg()
    del one["ru"]["confirm"]
    h = vp.load_hosts(one, "ru", "/kh", ssh=ssh)
    assert h.confirm is None and h.primary.name == "ru-primary"
    one = hosts_cfg()
    del one["cn"]["confirm"]
    with pytest.raises(ValueError, match="second vantage point"):
        vp.load_hosts(one, "cn", "/kh", ecs=FakeEcs(Clock()), ssh=ssh)
    same = hosts_cfg()
    same["ru"]["confirm"]["address"] = "198.51.100.20"
    with pytest.raises(ValueError, match="second machine"):
        vp.load_hosts(same, "ru", "/kh", ssh=ssh)
    ali = hosts_cfg()
    ali["ru"]["primary"] = ali["cn"]["primary"]
    with pytest.raises(vp.Refused, match="China"):
        vp.load_hosts(ali, "ru", "/kh", ssh=ssh)


def test_the_example_hosts_file_loads():
    with open(os.path.join(HERE, "live-hosts.example.yaml")) as f:
        cfg = yaml.safe_load(f)
    for country in ("cn", "ru"):
        vp.load_hosts(cfg, country, "/kh", ecs=FakeEcs(Clock()), ssh=lambda a, u, k: FakeHost(a, None, "x"))


# The daemon.

def test_the_daemon_serves_evaluations(tmp_path, monkeypatch):
    monkeypatch.setattr(co.tempfile, "gettempdir", lambda: "/tmp")
    t = make(tmp_path)
    path = co.socket_path(str(tmp_path / "run"))
    srv = co.Server(t.c, path, tick_s=3600)
    th = threading.Thread(target=srv.serve, daemon=True)
    th.start()
    try:
        client = co.Client(path)
        assert client.call({"op": "ping"}, 5) == {"ok": True}
        out = client.evaluate(CANDIDATE, "h", deadline=__import__("time").time() + 600)
        assert out["elite"]
        assert client.call({"op": "report"}, 5)["runs_used"] == 18
        assert client.call({"op": "shutdown"}, 5) == {"ok": True}
        th.join(10)
        assert not th.is_alive() and t.ecs.instances == {}
    finally:
        srv.server_close()
    assert "couldn't be reached" in co.Client(path + ".gone").evaluate(b"", "h", 0)["void"]


def test_run_search_always_stops_sweeps_and_reports(tmp_path):
    calls, argvs = [], []

    class Proc:
        def poll(self):
            return None

        def wait(self, timeout):
            calls.append("waited")

        def kill(self):
            calls.append("killed")

    def search():
        raise RuntimeError("openevolve died")

    with mock.patch.object(co.Client, "call", lambda self, req, timeout: calls.append(req["op"]) or {"ok": True}):
        with pytest.raises(RuntimeError):
            run_search.with_coordinator(str(tmp_path), search,
                                        popen=lambda argv: calls.append(argv[-2:]) or argvs.append(argv) or Proc(),
                                        call=lambda argv: calls.append(argv[-2]))
    assert calls[0] == ["serve", str(tmp_path)] and calls[1] == "ping"
    assert calls[2:] == ["shutdown", "waited", "sweep", "report"]
    assert argvs[0][1] == os.path.join(str(tmp_path), "code", "coordinator.py")


# The evaluator's in-country stage.

@pytest.fixture
def live_run(tmp_path):
    hosts = tmp_path / "hosts.yaml"
    hosts.write_text(yaml.safe_dump(hosts_cfg()))
    remote = tmp_path / "remote"
    remote.write_bytes(b"ELF remote")
    for n in ("glamour", "loop"):
        (tmp_path / n).write_bytes(n.encode())
    s = evaluator.Settings(run_dir=str(tmp_path / "run"), run_id="run", glamour_bin=str(tmp_path / "glamour"),
                           harness_bin=str(tmp_path / "loop"), fitness="live",
                           live={"hosts_file": str(hosts), "remote_bin": str(remote), "sample_seed": 99})
    linux = tmp_path / "linux"
    linux.write_bytes(b"linux")
    with mock.patch.object(middlebox, "image_ids", return_value={"x": "y"}), \
            mock.patch.object(middlebox, "HARNESS_BINARY", str(linux)):
        snap = snapshot.ensure(s)
    return snap


def run_live(snap, tmp_path, rung_results, coordinator_out=None):
    spec = tmp_path / "cand.json"
    spec.write_text(gs.format_candidate({"shaping": 1}, []))
    cr = gs.CompileResult(ok=True, cls="rules", level=1, uses=["split"], content_hash="c" * 64)
    seen = []

    def fake_eval(self, data, h, deadline):
        seen.append((data, h))
        return coordinator_out

    done = {"stage": "done", "byte_exact": True, "wire_bytes": 100, "max_datagram": 1200}
    with mock.patch.object(evaluator, "compile_spec", return_value=cr), \
            mock.patch.object(evaluator, "loopback", return_value=[done] * 3), \
            mock.patch.object(evaluator, "baseline_wire", return_value=100.0), \
            mock.patch.object(evaluator, "run_rung", side_effect=lambda snap, n, *a: rung_results(n)), \
            mock.patch.object(co.Client, "evaluate", fake_eval):
        r = evaluator._evaluate_program(snap, str(spec), 1e12)
    return r, seen


def test_the_live_snapshot_freezes_hosts_control_and_binary(live_run):
    snap = live_run
    with open(snap.live_file("positive.json")) as f:
        assert json.load(f)["framing"]
    with open(snap.live_file("glamour-loop"), "rb") as f:
        assert f.read() == b"ELF remote"
    assert "live/hosts.yaml" in snap.manifest()["files"]
    assert snap.settings.live["sample_seed"] == 99 and snap.rungs() == ["gfw-2025", "tspu-2026", "opengfw"]


def test_a_stopped_spec_scores_zero_and_names_the_rung(live_run, tmp_path):
    with mock.patch.object(live, "draw", return_value=0.99):
        r, seen = run_live(live_run, tmp_path, lambda n: {"passed": n != "gfw-2025", "success_rate": 0.0})
    assert seen == [] and r.artifacts["stage"] == "gate" and r.metrics["combined_score"] == 0
    assert "gfw-2025" in r.artifacts["error"] and evaluator.VOID not in r.metrics
    assert live.Records(live_run.run_dir).report()["gate_stopped"] == 1


def test_an_approximation_goes_at_half_share(live_run, tmp_path):
    approx = lambda n: {"passed": n != "gfw-2025", "success_rate": 0.0,  # noqa: E731
                        **({"approximation": "split"} if n == "gfw-2025" else {})}
    live_ok = {"success_rate": 1.0, "primary": {"vantage": "cn-primary"}, "confirm": {}, "confirmed": True,
               "elite": True}
    with mock.patch.object(live, "draw", return_value=0.3):
        r, seen = run_live(live_run, tmp_path, approx, live_ok)
    assert len(seen) == 1 and r.artifacts["stage"] == "live" and r.metrics["success_rate"] == 1.0
    assert "approximation" in r.artifacts["gate"] and "sampled" in r.artifacts["gate"]
    assert r.artifacts["disagreement"].startswith("rung too strict")
    assert r.artifacts["evidence"] == live.EVIDENCE and r.artifacts["sample_seed"] == "99"


def test_a_passing_spec_goes_in_country_and_a_loose_rung_is_recorded(live_run, tmp_path):
    out = {"success_rate": 0.0, "primary": {"vantage": "cn-primary"}, "confirm": None, "confirmed": False,
           "elite": False}
    r, seen = run_live(live_run, tmp_path, lambda n: {"passed": True, "success_rate": 1.0}, out)
    assert len(seen) == 1 and r.metrics["success_rate"] == 0 and r.metrics["ladder_rate"] == 1.0
    assert r.artifacts["disagreement"].startswith("rung too loose")
    with open(os.path.join(live_run.run_dir, "live", "disagreements.jsonl")) as f:
        rec = json.loads(f.readline())
    assert rec["spec"].startswith("{") and rec["rung_verdict"]["passed"] and not rec["censor_verdict"]["passed"]


def test_a_void_coordinator_result_is_void(live_run, tmp_path):
    r, seen = run_live(live_run, tmp_path, lambda n: {"passed": True, "success_rate": 1.0},
                       {"void": "the run's approved live work is used up", "limit_reached": True})
    assert r.metrics[evaluator.VOID] and r.artifacts["limit_reached"] == "True"
    assert not evaluator.accept_result(r.metrics, r.artifacts)


def test_a_void_ladder_is_evaluated_again_not_stopped(live_run, tmp_path):
    def void(n):
        raise evaluator.Void("rung gfw-2025 stayed void")

    r, seen = run_live(live_run, tmp_path, void)
    assert r.metrics[evaluator.VOID] and seen == []
    assert live.Records(live_run.run_dir).report()["gated"] == 0


def test_live_results_are_cached_per_day():
    with mock.patch.object(evaluator, "datetime") as dt:
        dt.now.return_value = datetime(2026, 12, 18, tzinfo=timezone.utc)
        a = evaluator.result_key("h", "live")
        dt.now.return_value = datetime(2026, 12, 19, tzinfo=timezone.utc)
        b = evaluator.result_key("h", "live")
    assert a != b and evaluator.result_key("h", "ladder") == gs.cache_key("h", "ladder")


def test_live_settings_are_checked():
    with pytest.raises(ValueError, match="waits for it"):
        evaluator.settings_from_dict({"fitness": "live", "country": "ir"})
    with pytest.raises(ValueError, match="no live setting"):
        evaluator.settings_from_dict({"fitness": "live", "live": {"budget": 5}})
    with pytest.raises(ValueError, match="share"):
        live.live_settings({"sample_share": 2})
    s = evaluator.settings_from_dict({"fitness": "live", "live": {"runs": 2}})
    assert evaluator.budget_s(s) > evaluator.budget_s(evaluator.settings_from_dict({"fitness": "ladder"})) + 600


def test_make_config_needs_an_approval_and_records_the_seed(tmp_path):
    hosts = tmp_path / "hosts.yaml"
    hosts.write_text(yaml.safe_dump(hosts_cfg()))
    remote = tmp_path / "remote"
    remote.write_bytes(b"ELF")
    base = ["--fitness", "live", "--out", str(tmp_path / "run")]
    with pytest.raises(SystemExit, match="approved limit"):
        make_config.main(base)
    cfg = yaml.safe_load(open(os.path.join(HERE, "config.yaml")))
    cfg["scenario_config"]["live"].update(hosts_file=str(hosts), remote_bin=str(remote))
    conf = tmp_path / "config.yaml"
    conf.write_text(yaml.safe_dump(cfg))
    real_open = open

    def opener(p, *a, **kw):
        return real_open(str(conf) if p == os.path.join(make_config.HERE, "config.yaml") else p, *a, **kw)

    with mock.patch("builtins.open", opener), \
            mock.patch.object(middlebox, "image_ids", return_value={"x": "y"}), \
            mock.patch.object(make_config, "vocab", return_value="{}"), \
            mock.patch.object(middlebox, "HARNESS_BINARY", str(remote)):
        make_config.main(base + ["--approve-runs", "50", "--approve-vps-hours", "2", "--approver", "adam"])
    run = tmp_path / "run"
    with real_open(run / "snapshot" / "settings.json") as f:
        seed = json.load(f)["live"]["sample_seed"]
    assert seed > 0
    a = co.current_approval(str(run))
    assert a["runs"] == 50 and a["vps_hours"] == 2 and a["approver"] == "adam"
    for m in ("live.py", "coordinator.py", "vantage.py"):
        assert (run / "code" / m).exists()
    out = yaml.safe_load(real_open(run / "config.yaml"))
    assert "in country" in out["prompt"]["system_message"] and "`gfw-2025`" in out["prompt"]["system_message"]


def test_no_run_is_dispatched_past_its_reservation(tmp_path):
    co.approve(str(tmp_path), 100, 1.0, "tester")
    b = co.Budget(str(tmp_path))
    r = b.reserve(6, 0.0, 0.0, 0, 0)
    b.spend(r, 3)
    with pytest.raises(co.LimitReached, match="past the 3 reserved"):
        b.spend(r, 4)
    assert b.state["runs_used"] == 3 and b.reserved == 3
    b.free(r)
    assert b.reserved == 0


def test_the_hard_stop_counts_the_time_live_instances_take_to_release(tmp_path):
    t = make(tmp_path, approval=(1000, 1.0))
    t.c.evaluate(CANDIDATE, "h")
    for h in t.c.held.values():
        h.busy = 1
    # Lifetimes at 0.98 of the limit: two instances' 60 s releases more
    # than make up the rest.
    t.clock.t += (0.98 - t.c.budget.vps_hours(t.clock())) * 3600 / 2
    assert t.c.budget.vps_hours(t.clock()) < 1.0
    t.c.tick()
    assert t.ecs.instances == {} and "VPS-hours" in t.c.stopped


# One vantage point (Russia before G4c) and two.

def test_one_vantage_point_scores_but_never_confirms(tmp_path):
    t = make(tmp_path, country="ru", one_vantage=True, approval=(27, 0.0))
    # Its worst case is one vantage point's, 18 runs: at 36 neither evaluation would fit.
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["success_rate"] == 1.0 and out["confirm"] is None
    assert out["unconfirmed"] and not out["confirmed"] and not out["elite"]
    assert out["evidence"].startswith("UNCONFIRMED") and live.EVIDENCE in out["evidence"]
    assert {a[a.index("--server") + 1].split(":")[0] for a in t.world.clients} == {"192.0.2.1"}
    assert t.c.budget.state["runs_used"] == 9
    # Below one half there is nothing to confirm, so nothing unconfirmed.
    t.world.policy = lambda s: "block" if s in (co.EMPTY_SPEC, CANDIDATE) else "pass"
    out = t.c.evaluate(CANDIDATE, "h2")
    assert out["success_rate"] == 0 and not out["unconfirmed"] and not out["elite"]
    assert out["evidence"] == live.EVIDENCE


def test_two_vantage_points_confirm_within_the_run(tmp_path):
    for country in ("ru", "cn"):
        t = make(tmp_path / country, country=country)
        out = t.c.evaluate(CANDIDATE, "h")
        assert out["confirmed"] and out["elite"] and not out["unconfirmed"]
        assert out["primary"]["vantage"] != out["confirm"]["vantage"]
        assert out["evidence"] == live.EVIDENCE
    # China's two instances come up in their own regions.
    regions = {i["region"] for i in t.ecs.instances.values()}
    assert regions == {"cn-hangzhou", "cn-shanghai"}


def test_the_report_names_unconfirmed_results(tmp_path):
    r = live.Records(str(tmp_path))
    r.note_result("a", {"success_rate": 1.0, "unconfirmed": True})
    r.note_result("b", {"success_rate": 1.0, "confirmed": True, "elite": True})
    r.note_result("c", {"success_rate": 0.0})
    rep = r.report()
    assert rep["unconfirmed"] == ["a"] and rep["elites"] == ["b"] and rep["in_country"] == 3


def test_the_evaluator_marks_an_unconfirmed_result(live_run, tmp_path):
    out = {"success_rate": 1.0, "primary": {"vantage": "ru-primary"}, "confirm": None, "confirmed": False,
           "unconfirmed": True, "elite": False}
    r, _ = run_live(live_run, tmp_path, lambda n: {"passed": True, "success_rate": 1.0}, out)
    assert r.metrics["success_rate"] == 1.0 and r.metrics["unconfirmed"] == 1.0 and r.metrics["elite"] == 0.0
    assert r.artifacts["unconfirmed"] == "True" and r.artifacts["elite"] == "False"
    assert r.artifacts["evidence"].startswith("UNCONFIRMED")
    assert live.Records(live_run.run_dir).report()["unconfirmed"] == ["c" * 64]
    confirmed = {**out, "confirm": {"vantage": "ru-confirm"}, "confirmed": True, "unconfirmed": False, "elite": True}
    r, _ = run_live(live_run, tmp_path, lambda n: {"passed": True, "success_rate": 1.0}, confirmed)
    assert r.metrics["unconfirmed"] == 0.0 and r.metrics["elite"] == 1.0 and r.artifacts["evidence"] == live.EVIDENCE
    assert live.Records(live_run.run_dir).report()["unconfirmed"] == []


def test_a_void_confirmation_voids_the_spec(tmp_path):
    clock = Clock()
    t = make(tmp_path, clock=clock)

    def policy(spec):
        at_confirm = t.c.held.get("cn-confirm") is not None and t.c.held["cn-confirm"].busy
        if spec == POSITIVE:
            return "block" if at_confirm else "pass"  # the second path is broken
        return "block" if spec == co.EMPTY_SPEC else "pass"

    t.world.policy = policy
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and out["void"].startswith("confirmation at cn-confirm")
    assert "success_rate" not in out and out["primary"]["success_rate"] == 1.0
