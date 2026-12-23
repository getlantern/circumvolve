"""The live search (glamour DESIGN.md §19.10): the gate, the sample, the
coordinator (ports, controls, onset, confirmation, the budget, VPS
lifetimes), the vantage points and the evaluator's in-country stage.
Every provider and host is a fake: nothing here reaches a cloud API or a
machine."""

import hashlib
import json
import os
import subprocess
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
import harnesses  # noqa: E402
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
CERT_KEY = b"-----BEGIN " + b"PRIVATE KEY-----\nsecret\n-----END " + b"PRIVATE KEY-----\n"


def fake_cert(n):
    return f"-----BEGIN CERTIFICATE-----\ncert {n}\n-----END CERTIFICATE-----\n".encode()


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
        self.runs = []  # (clock, vantage address, argv) of each
        self.run_s = 5.0  # what each batch's client takes on the clock
        self.cert = fake_cert  # what the nth server writes as its certificate, or None for no file
        self.pinned = []  # the certificate each client run pinned
        self.dies = {}  # spec -> how its server ends during its runs: "exits", "zombie" or "reused"
        self.term_exits_after = 2  # /proc checks a SIGTERMed server survives; None ignores SIGTERM

    def verdicts(self, spec, k):
        v = self.policy(spec)
        return v if isinstance(v, list) else [v] * k


class FakeHost(vp.RemoteHost):
    def __init__(self, address, world, role):
        self.address, self.world, self.role = address, world, role
        self.files, self.closed, self.alive = {}, 0, True
        self.killed, self.removed = [], []
        self.ever = []  # (path, bytes) of every put
        self.modes = {}  # path -> the mode it was put with
        self.home, self.uid = "/home/qg", "1000"
        # What stat says of each directory: type, owner and mode.
        self.stats = {self.home: ["directory", self.uid, "755"]}
        self.real = None  # the home with its symlinks resolved, when it has any

    def run(self, argv, timeout):
        if not self.alive:
            raise vp.RemoteError(f"{self.address} is gone")
        if argv == ["true"]:
            return vp.CommandResult(0, "", "")
        if argv[0] == "mv":
            self.files[argv[3]] = self.files.pop(argv[2])
            return vp.CommandResult(0, "", "")
        if argv[:2] == ["sh", "-c"]:
            script, paths = argv[2], argv[4:]
            if script == co.HOME_CMD:
                return vp.CommandResult(0, f"{self.home}\n{self.uid}\n{self.real or self.home}\n", "")
            if script == co.DIRS_CMD:
                for p in paths:
                    self.stats.setdefault(p, ["directory", self.uid, "700"])
            else:
                assert script == co.HOME_STAT_CMD
            above = ["directory", "0", "755"]  # what an admin made
            return vp.CommandResult(0, "".join("|".join(self.stats.get(p, above)) + "\n" for p in paths), "")
        if argv[0] == "sha256sum":
            if argv[1] not in self.files:
                return vp.CommandResult(1, "", "No such file or directory")
            return vp.CommandResult(0, f"{hashlib.sha256(self.files[argv[1]]).hexdigest()}  {argv[1]}\n", "")
        if argv[:2] == ["rm", "-rf"]:
            self.removed.append(argv[2])
            for p in [p for p in self.files if p == argv[2] or p.startswith(argv[2] + "/")]:
                del self.files[p]
            return vp.CommandResult(0, "", "")
        if argv[0] == "cat" and argv[1].startswith("/proc/"):
            pid = argv[1].split("/")[2]
            srv = self.world.servers.get(pid)
            if srv and srv["live"] and srv.get("dying") is not None:
                srv["dying"] -= 1
                if srv["dying"] < 0:
                    srv["live"] = False
            if not srv or not srv["live"]:
                return vp.CommandResult(1, "", "No such file or directory")
            return vp.CommandResult(0, "\x00".join(srv["argv"]) + "\x00", "")
        assert argv[1] == "client", argv
        self.world.clients.append(argv)
        self.world.runs.append((self.world.clock(), self.address, argv))
        a = dict(zip(argv[2::2], argv[3::2]))
        spec = self.files[a["--spec"]]
        ports = [int(p) for p in a["--ports"].split(",")]
        probe = "--probe" in argv
        srv = next(s for s in self.world.servers.values() if s["ports"] == ports and s["live"])
        server_host = srv["host"]
        if "--cert" in a:
            # The client pins its own copy, which must be this server's.
            self.world.pinned.append(self.files[a["--cert"]])
            assert self.files[a["--cert"]] == server_host.files[srv["cert"]]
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
            elif verdict.startswith("closed"):
                cause = verdict[len("closed "):]
                out.append({**base, "stage": "late", "byte_exact": True, "elapsed_ms": 45009,
                            **({"closed": cause, "closed_error": "why"} if cause else {}),
                            "error": "late exchange: the run's connection closed, and a run is one flow: a second "
                                     "socket is refused"})
            elif verdict == "refused":
                out.append({**base, "stage": "handshake", "byte_exact": False, "error": "connection refused"})
            elif verdict == "dial":
                out.append({**base, "stage": "dial", "byte_exact": False, "error": "no route"})
        prev = server_host.files.get(srv["arrivals"], b"")
        server_host.files[srv["arrivals"]] = prev + ("\n".join(lines) + "\n").encode()
        how = self.world.dies.get(spec)
        if how == "exits":
            srv["live"] = False
        elif how == "zombie":
            srv["argv"] = []  # /proc/<pid>/cmdline reads empty
        elif how == "reused":
            srv["argv"] = ["/usr/sbin/cron", "-f"]
        self.world.clock.sleep(self.world.run_s)
        code = 0 if all(r["stage"] == "done" for r in out) else 1
        return vp.CommandResult(code, "\n".join(json.dumps(r) for r in out) + "\n", "")

    def put(self, path, data, mode=0o600, **kw):
        if not self.alive:
            raise vp.RemoteError(f"{self.address} is gone")
        self.ever.append((path, data))
        self.modes[path] = mode
        self.files[path] = data

    def read(self, path, timeout=60.0):
        return self.files.get(path, b"")

    def spawn(self, argv, stdout_path):
        full = argv
        if argv[0] == "timeout":
            argv = argv[2:]
        assert argv[1] == "server"
        a = dict(zip(argv[2::2], argv[3::2]))
        h = str(len(self.world.servers) + 1)
        self.world.servers[h] = {"ports": [int(p) for p in a["--ports"].split(",")], "arrivals": a["--arrivals"],
                                 "spec": self.files[a["--spec"]], "host": self, "live": True, "sni": a["--sni"],
                                 "argv": full, "cert": a.get("--cert")}
        if "--cert" in a:
            assert a["--cert"] not in self.files and a["--cert-key"] not in self.files, "a server's paths are its own"
            self.files[a["--cert-key"]] = CERT_KEY
            cert = self.world.cert(h)
            if cert is not None:
                self.files[a["--cert"]] = cert
        self.files[stdout_path] = b"ready 0.0.0.0:1\n"
        return h

    def kill(self, handle, force=False):
        # As a real process: SIGTERM is forwarded, and it exits a moment
        # later (after two /proc checks); SIGKILL takes it at once.
        self.killed.append(handle)
        srv = self.world.servers[handle]
        if force or self.world.term_exits_after == 0:
            srv["live"] = False
        elif srv["live"] and "dying" not in srv:
            srv["dying"] = self.world.term_exits_after

    def close(self):
        self.closed += 1


CONSOLE = ("cloud-init ...\n-----BEGIN SSH HOST KEY KEYS-----\n"
           "ecdsa-sha2-nistp256 AAAAE2VjZHNhFake root@vm\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIConsoleKey root@vm\n"
           "-----END SSH HOST KEY KEYS-----\n")


class FakeEcs(vp.EcsApi):
    def __init__(self, clock, polls=1, console=CONSOLE, on_run=None):
        self.clock, self.polls, self.console = clock, polls, console
        self.instances, self.calls, self.n = {}, [], 0
        self.on_run = on_run  # called before the call returns: may raise, as a timeout does
        self.undeletable = set()
        self.tokens = {}  # RunInstances is idempotent under its ClientToken
        self.report_auto = None  # what DescribeInstances reports as AutoReleaseTime, when set
        self.report_created = True  # whether DescribeInstances reports CreationTime (by the provider's clock)
        self.no_ip = False  # Running, but never given a public IP
        self.acct = "acct-1"
        self.skew = 0.0  # the provider's clock minus ours

    def account(self):
        return self.acct

    def expire(self, token):
        """The token's idempotency record expires: RunInstances under it
        creates a new instance."""
        self.tokens.pop(token, None)

    def server_time(self, region):
        return self.clock() + self.skew

    def run_instance(self, region, params, tags, auto_release, name, client_token):
        if client_token in self.tokens:
            return self.tokens[client_token]
        self.n += 1
        iid = f"i-{self.n}"
        self.tokens[client_token] = iid
        # Alibaba gives CreationTime in whole minutes.
        created = datetime.fromtimestamp(self.clock() + self.skew, timezone.utc).strftime("%Y-%m-%dT%H:%MZ") \
            if self.report_created else ""
        self.instances[iid] = {"region": region, "tags": dict(tags), "polls": self.polls, "auto": auto_release,
                               "params": params, "created": created, "token": client_token}
        self.calls.append(("run", iid))
        if self.on_run:
            self.on_run(iid)
        return iid

    def console_output(self, region, instance_id):
        return self.console

    def describe(self, region, ids=None, tags=None):
        out = []
        for iid, i in self.instances.items():
            if ids and iid not in ids:
                continue
            if tags and any(i["tags"].get(k) != v for k, v in tags.items()):
                continue
            running = i["polls"] <= 0
            i["polls"] -= 1
            auto = i.get("auto", "") if self.report_auto is None else self.report_auto
            ip = f"203.0.113.{self.n}" if running and not self.no_ip else ""
            out.append(vp.Instance(iid, "Running" if running else "Pending", ip,
                                   region, i["tags"], i["created"], auto))
        return out

    def delete(self, region, ids):
        self.calls.append(("delete", tuple(ids)))
        for iid in ids:
            if iid in self.undeletable:
                raise RuntimeError(f"{iid}: OperationConflict")
            if iid not in self.instances:
                raise vp.EcsError(vp.NOT_FOUND_CODE, iid)  # what Alibaba says of one it can't see
            self.instances.pop(iid)


def ls(**kw):
    d = dict(runs=3, void_retries=1, void_wait_s=30, late_margin_s=2.0, idle_release_s=600, teardown_after_h=12,
             provision_timeout_s=60)
    d.update(kw)
    return live.live_settings(d)


def make(tmp_path, country="cn", world=None, clock=None, settings=None, approval=(1000, 10.0), provisioned=None,
         ecs=None, one_vantage=False, harness="glamour-eval"):
    clock = clock or Clock()
    world = world or World(clock)
    run_dir = str(tmp_path / "run")
    os.makedirs(run_dir, exist_ok=True)
    if approval:
        co.approve(run_dir, approval[0], approval[1], "tester")
    s = settings or ls()
    cfg = co.Config("r1", run_dir, country, "blocked.example", 65536, 1500, s, POSITIVE, b"ELF",
                    harnesses.get(harness))
    server = FakeHost("192.0.2.1", world, "server")
    if provisioned is None:
        provisioned = country == "cn"
    if provisioned:
        ecs = ecs or FakeEcs(clock)
        hosts = {}

        def host(ip, key, tofu, hosts=hosts):
            hosts[ip] = FakeHost(ip, world, "vantage")
            hosts[ip].host_key = key
            return hosts[ip]

        cfgv = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
        utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
        primary = vp.AlibabaVantage("cn-primary", {**cfgv, "region": "cn-hangzhou"}, ecs, host, clock=clock,
                                    sleep=clock.sleep, poll_s=1, provision_timeout_s=s.provision_timeout_s,
                                    utcnow=utc)
        confirm = vp.AlibabaVantage("cn-confirm", {**cfgv, "region": "cn-shanghai"}, ecs, host, clock=clock,
                                    sleep=clock.sleep, poll_s=1, provision_timeout_s=s.provision_timeout_s,
                                    utcnow=utc)
    else:
        primary = vp.StandingVantage(f"{country}-primary", country, FakeHost("198.51.100.20", world, "vantage"))
        confirm = vp.StandingVantage(f"{country}-confirm", country, FakeHost("198.51.100.21", world, "vantage"))
    if one_vantage:
        confirm = None
    ports = co.PortTable(str(tmp_path / "state" / "ports.json"), s.port_low, s.port_high, s.cooldown(country),
                         clock=clock, sleep=clock.sleep)
    c = co.Coordinator(cfg, server, primary, confirm, ports, clock=clock, sleep=clock.sleep, mono=clock)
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


@pytest.mark.parametrize("harness", ["glamour-eval", "glamour-loop"])
@pytest.mark.parametrize("how", ["exits", "zombie", "reused"])
@pytest.mark.parametrize("spec, label", [(co.EMPTY_SPEC, co.NEGATIVE), (POSITIVE, co.POSITIVE),
                                         (CANDIDATE, co.CANDIDATE)])
def test_a_server_that_died_during_its_runs_voids_the_batch(tmp_path, spec, label, how, harness):
    # Against a dead server the runs time out, exactly as a block does: the
    # candidate must not be scored as blocked, nor the control believed.
    t = make(tmp_path, settings=ls(void_retries=0), harness=harness)
    if spec == CANDIDATE:
        t.world.policy = lambda s: "block" if s in (co.EMPTY_SPEC, CANDIDATE) else "pass"
    t.world.dies[spec] = how
    out = t.c.evaluate(CANDIDATE, "h")
    assert "success_rate" not in out
    assert f"{label}: the test server's process exited before its runs ended" in out["void"]
    # Its PID is no longer ours to signal, whoever has it now.
    dead = [h for h, srv in t.world.servers.items() if srv["spec"] == spec]
    assert dead and not set(dead) & set(t.server.killed)
    # A batch run again with its servers up is scored.
    t.world.dies.clear()
    assert t.c.evaluate(CANDIDATE, "h2")["success_rate"] == (0.0 if spec == CANDIDATE else 1.0)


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
    assert out["evidence"] == live.EVIDENCE and "SNI cutting off" in out["evidence"]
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
    # A port rests per vantage point and server: the two vantage points
    # keep tables of their own, so one port number may serve both.
    last = {}
    cooldown = t.c.ports.cooldown_s
    for when, vantage, argv in t.world.runs:
        a = dict(zip(argv[2::2], argv[3::2]))
        for p in a["--ports"].split(","):
            if (vantage, p) in last:
                assert when - last[(vantage, p)] >= cooldown, (vantage, p)
            last[(vantage, p)] = when
    assert len(t.world.runs) == 3 * 6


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
    # Two vantage points need at least two 31-minute windows.
    t = make(tmp_path, approval=(1000, 0.9))
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and "at least" in out["void"] and t.ecs.calls == []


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
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    assert len(t.ecs.instances) == 2
    t.clock.t += 500
    t.c.tick()
    assert len(t.ecs.instances) == 2 and t.c.stopped is None
    # A new approval lowers the limit below what the instances have cost.
    co.approve(t.run_dir, 1000, 0.1, "operator", "cut")
    for h in t.c.held.values():
        h.busy = 1  # a batch in progress doesn't hold it up
    t.c.tick()
    assert t.ecs.instances == {} and "VPS-hours" in t.c.stopped
    out = t.c.evaluate(CANDIDATE, "h2")
    assert out.get("limit_reached") and t.ecs.n == 2


def test_the_teardown_deadline_releases_everything(tmp_path):
    t = make(tmp_path, settings=ls(teardown_after_h=1))
    t.c.evaluate(CANDIDATE, "h")
    deadline = t.c.teardown_at
    assert deadline == pytest.approx(1_000_000 + 3600, abs=1)
    for i in list(t.ecs.instances.values()):
        assert i["tags"][vp.TAG_DEADLINE] == datetime.fromtimestamp(deadline, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # The provider releases each instance by the deadline at the latest.
    for i in t.ecs.instances.values():
        at = datetime.strptime(i["auto"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        assert at <= deadline
    t.c.held["cn-primary"].busy = 1  # a batch in progress doesn't hold it up
    t.clock.t = deadline
    t.c.tick()
    assert t.ecs.instances == {} and "teardown" in t.c.stopped
    assert t.c.evaluate(CANDIDATE, "h2").get("limit_reached")
    # A restarted coordinator keeps the run's deadline.
    t2 = make(tmp_path, clock=t.clock, approval=None, ecs=t.ecs, settings=ls(teardown_after_h=1))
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
    other = ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "other"}, "", "x", "t")
    # The coordinator dies holding two instances; a new one starts.
    clock.t += 300
    t2 = make(tmp_path, clock=clock, ecs=ecs, approval=None)
    assert set(ecs.instances) == {other}
    assert t2.c.budget.open_keys() == []
    for k, e in t2.c.budget.state["instances"].items():
        assert 300 <= e["refunded_s"] <= e["window_s"]
    # An instance the ledger never saw is charged from its creation.
    iid = ecs.run_instance("cn-shanghai", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"}, "", "x", "t2")
    ecs.instances[iid]["created"] = datetime.fromtimestamp(clock.t - 7200, timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    assert iid in t2.c.start()
    assert t2.c.budget.charge_s(t2.c.budget.key_for(iid)) >= 7100
    # --all-runs leaves a run it can't find a ledger for alone.
    assert "other" in t2.c.sweep_all()["skipped"] and other in ecs.instances


def test_shutdown_releases_everything(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    t.c.shutdown()
    assert t.ecs.instances == {} and t.c.budget.open_instances() == []


# Vantage points.

def test_alibaba_releases_an_instance_that_never_came_up(tmp_path):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    later = datetime.fromtimestamp(clock() + 7200, timezone.utc)
    ecs = FakeEcs(clock, polls=10 ** 6)
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip, k, t: None, provision_timeout_s=30, clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    with pytest.raises(vp.ProvisionError, match="not running") as e:
        v.acquire({"a": "b"}, later, token="tok")
    assert e.value.instance_ids == ["i-1"] and e.value.deleted and ecs.instances == {}

    # Up, but never taking SSH commands.
    class Dead(FakeHost):
        def run(self, argv, timeout):
            raise vp.RemoteError("refused")

    ecs = FakeEcs(clock)
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip, k, t: Dead(ip, None, "v"), provision_timeout_s=30,
                          clock=clock, sleep=clock.sleep, utcnow=utc)
    with pytest.raises(vp.ProvisionError, match="SSH"):
        v.acquire({}, later)
    assert ecs.instances == {}
    with pytest.raises(ValueError, match="missing"):
        vp.AlibabaVantage("x", {}, ecs, None)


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

        def get_instance_console_output(self, req):
            calls.append(("console", req.__dict__))
            import base64
            return _Model(body=_Model(console_output=base64.b64encode(CONSOLE.encode()).decode()))

    class Config:
        def __init__(self, **kw):
            self.kw = kw

    models = SimpleNamespace(RunInstancesRequest=_Model, RunInstancesRequestTag=_Model,
                             DescribeInstancesRequest=_Model, DescribeInstancesRequestTag=_Model,
                             DeleteInstancesRequest=_Model, GetInstanceConsoleOutputRequest=_Model)
    sdk = SimpleNamespace(models=models, Client=Client, Config=Config, Credential=lambda: "default-chain")
    api = vp.AlibabaEcsApi(sdk=sdk)
    assert api.run_instance("cn-hangzhou", {"image_id": "img"}, {"b": "2", "a": "1"}, "2027-01-01T00:00:00Z", "n",
                            "tok") == "i-9"
    run = next(c[1] for c in calls if c[0] == "run")
    assert run["region_id"] == "cn-hangzhou" and run["amount"] == 1 and run["instance_charge_type"] == "PostPaid"
    assert run["auto_release_time"] == "2027-01-01T00:00:00Z" and run["image_id"] == "img"
    assert run["client_token"] == "tok"
    assert [(t.key, t.value) for t in run["tag"]] == [("a", "1"), ("b", "2")]
    assert calls[0] == ("client", {"credential": "default-chain", "endpoint": "ecs.cn-hangzhou.aliyuncs.com"})
    got = api.describe("cn-hangzhou", tags={"circumvolve": "quic-glamour"})
    assert [i.id for i in got] == ["i-1", "i-2"] and got[0].public_ip == "203.0.113.9"
    assert got[0].tags == {"circumvolve": "quic-glamour"}
    d = [c[1] for c in calls if c[0] == "describe"]
    assert [x["page_number"] for x in d] == [1, 2] and d[0]["tag"][0].key == "circumvolve"
    api.describe("cn-hangzhou", ids=["i-1"])
    assert json.loads([c[1] for c in calls if c[0] == "describe"][-1]["instance_ids"]) == ["i-1"]
    assert vp.console_host_key(api.console_output("cn-hangzhou", "i-1")) == \
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIConsoleKey"
    api.delete("cn-hangzhou", ["i-1", "i-2"])
    assert calls[-1] == ("delete", {"region_id": "cn-hangzhou", "instance_id": ["i-1", "i-2"], "force": True})


class _Key:
    def __init__(self, line):
        self.t, self.b = line.split()[:2]

    def get_name(self):
        return self.t

    def get_base64(self):
        return self.b


class FakeChannel:
    """A paramiko channel: its output, then its exit status."""

    def __init__(self, out=b"", err=b"", code=0):
        self.out, self.err, self.code, self.closed = bytearray(out), bytearray(err), code, False

    def recv_ready(self):
        return bool(self.out)

    def recv(self, n):
        b, self.out = bytes(self.out[:n]), self.out[n:]
        return b

    def recv_stderr_ready(self):
        return bool(self.err)

    def recv_stderr(self, n):
        b, self.err = bytes(self.err[:n]), self.err[n:]
        return b

    def exit_status_ready(self):
        return True

    def recv_exit_status(self):
        return self.code

    def shutdown_write(self):
        pass

    def settimeout(self, t):
        self.timeout = t

    def send(self, b):
        self.sent = getattr(self, "sent", b"") + b
        return len(b)

    def close(self):
        self.closed = True


def fake_ssh_client(execd, offered="ssh-ed25519 AAAAPinned", channel=None):
    class Stream:
        def __init__(self, ch):
            self.channel, self.written = ch, b""

        def write(self, b):
            self.written += b

    class Client:
        def connect(self, addr, **kw):
            execd.append(("connect", addr, kw["username"], kw["key_filename"], kw["allow_agent"]))

        def get_transport(self):
            return SimpleNamespace(get_remote_server_key=lambda: _Key(offered[0] if isinstance(offered, list) else offered))

        def exec_command(self, cmd, timeout):
            execd.append(("exec", cmd))
            ch = channel() if channel else FakeChannel(b"4242\n" if "nohup" in cmd else b"ok")
            i = Stream(ch)
            execd.append(("stdin", i))
            return i, Stream(ch), Stream(ch)

        def close(self):
            execd.append(("close",))

    return Client


def test_ssh_host_commands_without_a_network():
    execd = []
    h = vp.SSHHost("203.0.113.5", "root", "/keys/k", host_key="ssh-ed25519 AAAAPinned comment",
                   client_factory=fake_ssh_client(execd))
    assert h.run(["glamour-loop", "client", "--spec", "/tmp/a b.json"], 10).stdout == "ok"
    assert execd[0] == ("connect", "203.0.113.5", "root", "/keys/k", False)
    assert execd[1] == ("exec", "glamour-loop client --spec '/tmp/a b.json'")
    h.put("/tmp/qg/x.json", b"{}", 0o755)
    put = [e for e in execd if e[0] == "exec"][-1][1]
    assert put.startswith("umask 077; mkdir -p /tmp/qg && cat > /tmp/qg/x.json && chmod 755")
    assert [e for e in execd if e[0] == "stdin"][-1][1].channel.sent == b"{}"
    assert h.spawn(["glamour-loop", "server"], "/tmp/qg/o") == "4242"
    h.kill("4242")
    h.kill("1; rm -rf /")  # not a pid: nothing runs
    assert [e for e in execd if e[0] == "exec"][-1][1] == "pkill -TERM -P 4242 2>/dev/null; kill -TERM 4242 2>/dev/null; true"
    h.close()
    assert execd[-1] == ("close",)


def test_hosts_files_carry_no_secrets_and_two_vantage_points():
    made = []

    def ssh(a, u, k, host_key=None, tofu=False):
        made.append((a, host_key))
        return FakeHost(a, None, "x")

    h = vp.load_hosts(hosts_cfg(), "cn", ecs=FakeEcs(Clock()), ssh=ssh)
    assert h.primary.provisioned and h.confirm.provisioned and h.server.address == "192.0.2.1"
    assert made[0] == ("192.0.2.1", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKey")
    h = vp.load_hosts(hosts_cfg(), "ru", ssh=ssh)
    assert not h.primary.provisioned and h.primary.host.address == "198.51.100.20"
    assert all(k for _, k in made)
    # A pinned host key is required for the server and a standing machine.
    nokey = hosts_cfg()
    del nokey["server"]["host_key"]
    with pytest.raises(ValueError, match="server.host_key"):
        vp.load_hosts(nokey, "ru", ssh=ssh)
    nokey = hosts_cfg()
    del nokey["ru"]["primary"]["host_key"]
    with pytest.raises(ValueError, match="ru.primary.host_key"):
        vp.load_hosts(nokey, "ru", ssh=ssh)
    bad = hosts_cfg()
    bad["cn"]["primary"]["access_key_secret"] = "x"
    with pytest.raises(vp.Refused, match="secret"):
        vp.load_hosts(bad, "cn", ecs=FakeEcs(Clock()), ssh=ssh)
    with pytest.raises(vp.Refused, match="secret"):
        vp.load_hosts(hosts_cfg(server={"address": "a", "ssh_user": "u", "ssh_key_file": "k", "password": "p"}),
                      "cn", ssh=ssh)
    # Russia starts on one standing machine; China must name both.
    one = hosts_cfg()
    del one["ru"]["confirm"]
    h = vp.load_hosts(one, "ru", ssh=ssh)
    assert h.confirm is None and h.primary.name == "ru-primary"
    one = hosts_cfg()
    del one["cn"]["confirm"]
    with pytest.raises(ValueError, match="second vantage point"):
        vp.load_hosts(one, "cn", ecs=FakeEcs(Clock()), ssh=ssh)
    same = hosts_cfg()
    same["ru"]["confirm"]["address"] = "198.51.100.20"
    with pytest.raises(ValueError, match="second machine"):
        vp.load_hosts(same, "ru", ssh=ssh)
    ali = hosts_cfg()
    ali["ru"]["primary"] = ali["cn"]["primary"]
    with pytest.raises(vp.Refused, match="China"):
        vp.load_hosts(ali, "ru", ssh=ssh)


def test_the_example_hosts_file_loads():
    with open(os.path.join(HERE, "live-hosts.example.yaml")) as f:
        cfg = yaml.safe_load(f)
    for country in ("cn", "ru"):
        vp.load_hosts(cfg, country, ecs=FakeEcs(Clock()), ssh=lambda a, u, k, host_key=None, tofu=False: FakeHost(a, None, "x"))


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
                           harness="glamour-eval", harness_bin=str(tmp_path / "loop"), fitness="live",
                           live={"hosts_file": str(hosts), "remote_bin": str(remote), "sample_seed": 99})
    linux = tmp_path / "linux"
    linux.write_bytes(b"linux")
    with mock.patch.object(middlebox, "image_ids", return_value={"x": "y"}), \
            mock.patch.object(evaluator, "why_not_run", return_value=None), \
            mock.patch.object(middlebox, "harness_binary", return_value=str(linux)):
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
    with open(snap.live_file("glamour-eval"), "rb") as f:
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


LIVE = {"fitness": "live", "harness": "glamour-eval"}


def test_live_settings_are_checked():
    with pytest.raises(ValueError, match="waits for it"):
        evaluator.settings_from_dict({**LIVE, "country": "ir"})
    with pytest.raises(ValueError, match="no live setting"):
        evaluator.settings_from_dict({**LIVE, "live": {"budget": 5}})
    with pytest.raises(ValueError, match="share"):
        live.live_settings({"sample_share": 2})
    s = evaluator.settings_from_dict({**LIVE, "live": {"runs": 2}})
    assert evaluator.budget_s(s) > evaluator.budget_s(evaluator.settings_from_dict({"fitness": "ladder"})) + 600


def test_make_config_needs_an_approval_and_records_the_seed(tmp_path):
    hosts = tmp_path / "hosts.yaml"
    hosts.write_text(yaml.safe_dump(hosts_cfg()))
    remote = tmp_path / "remote"
    remote.write_bytes(b"ELF")
    base = ["--fitness", "live", "--harness", "glamour-eval", "--out", str(tmp_path / "run")]
    with pytest.raises(SystemExit, match="approved limit"):
        make_config.main(base)
    cfg = yaml.safe_load(open(os.path.join(HERE, "config.yaml")))
    cfg["scenario_config"]["live"].update(hosts_file=str(hosts), remote_bin=str(remote))
    conf = tmp_path / "config.yaml"
    conf.write_text(yaml.safe_dump(cfg))
    real_open = open

    def opener(p, *a, **kw):
        return real_open(str(conf) if p == os.path.join(make_config.HERE, "config.yaml") else p, *a, **kw)

    # Under what the run's first spec needs, nothing is created, and the
    # least is named: a spec's worst case in runs, and an instance's at each
    # vantage point.
    runs, hours = co.run_minimum(evaluator.settings_from_dict({**cfg["scenario_config"], **LIVE}), str(hosts), str(remote))
    assert runs == 54
    for a, b in ((53, 2.0), (54, round(hours - 0.01, 2))):
        with mock.patch("builtins.open", opener), \
                pytest.raises(SystemExit, match=f"needs at least 54 runs and {hours:g} VPS-hours"):
            make_config.main(base + ["--approve-runs", str(a), "--approve-vps-hours", str(b), "--approver", "adam"])
        assert not (tmp_path / "run").exists()

    with mock.patch("builtins.open", opener), \
            mock.patch.object(middlebox, "image_ids", return_value={"x": "y"}), \
            mock.patch.object(make_config, "vocab", return_value="{}"), \
            mock.patch.object(evaluator, "why_not_run", return_value=None), \
            mock.patch.object(middlebox, "harness_binary", return_value=str(remote)):
        make_config.main(base + ["--approve-runs", "54", "--approve-vps-hours", "2", "--approver", "adam"])
    run = tmp_path / "run"
    with real_open(run / "snapshot" / "settings.json") as f:
        seed = json.load(f)["live"]["sample_seed"]
    assert seed > 0
    a = co.current_approval(str(run))
    assert a["runs"] == 54 and a["vps_hours"] == 2 and a["approver"] == "adam"
    for m in ("live.py", "coordinator.py", "vantage.py"):
        assert (run / "code" / m).exists()
    out = yaml.safe_load(real_open(run / "config.yaml"))
    assert "in country" in out["prompt"]["system_message"] and "`gfw-2025`" in out["prompt"]["system_message"]


@pytest.mark.parametrize("size, kw, one", [
    (66117794, {}, False), (66117794, {}, True), (80 << 20, {}, False), (3, {"runs": 1}, False),
    (66117794, {"runs": 5, "late_margin_s": 9.0}, False),
])
def test_the_minimum_approval_provisions_every_vantage_point(tmp_path, size, kw, one):
    s = live.live_settings(kw)
    n = 0

    def at(runs, hours, phase, skew=0.0):
        nonlocal n
        n += 1
        clock = Clock(1_000_020.0 + phase)  # wherever in a minute it starts
        ecs = FakeEcs(clock)
        ecs.skew = skew
        t = make(tmp_path / str(n), settings=s, approval=(runs, hours), one_vantage=one, clock=clock, ecs=ecs)
        t.c.cfg.remote_bin = b"x" * size
        t.c._bin_sha = hashlib.sha256(t.c.cfg.remote_bin).hexdigest()
        return t, t.c.evaluate(CANDIDATE, "h")

    t = make(tmp_path / "cfg", settings=s, one_vantage=one)
    t.c.cfg.remote_bin = b"x" * size
    runs, hours = t.c.cfg.minimum_approval([v for v in (t.c.primary, t.c.confirm) if v])
    for phase, skew in ((0, 0), (0.5, 0), (31, 2), (59.5, -2), (59.5, 0)):
        t, out = at(runs, hours, phase, skew)
        assert out.get("success_rate") == 1.0 and t.ecs.n == (1 if one else 2), out
    # Under it: a run short is never dispatched, and less time provisions
    # nothing once the rounding and the clocks' allowance are used up.
    assert at(runs - 1, hours, 0)[1]["limit_reached"]
    t, out = at(runs, hours - (1 if one else 2) * (60 + co.CLOCK_SKEW_S + 20) / 3600, 0)
    assert out["limit_reached"] and t.ecs.n == 0


def test_a_standing_run_needs_no_vps_hours(tmp_path):
    t = make(tmp_path, country="ru")
    assert t.c.cfg.minimum_approval([t.c.primary, t.c.confirm]) == (2 * 2 * 3 * 3, 0.0)


def test_no_approval_helps_a_window_too_short_for_a_batch(tmp_path):
    t = make(tmp_path, settings=ls(instance_window_h=0.5))
    with pytest.raises(ValueError, match="instance_window_h"):
        t.c.cfg.minimum_approval([t.c.primary])


def test_approve_warns_but_always_records(live_run, tmp_path, capsys):
    run = live_run.run_dir
    argv = lambda runs, h: ["approve", run, "--runs", str(runs), "--vps-hours", str(h), "--approver", "op"]  # noqa: E731
    least = co.run_minimum(live_run.settings, live_run.live_file("hosts.yaml"), live_run.live_file("glamour-eval"))
    assert co.main(argv(*least)) == 0
    assert "warning" not in capsys.readouterr().err
    # What is used already counts.
    b = co.Budget(run)
    b.spend(b.reserve(3), 3)
    assert co.main(argv(*least)) == 0
    assert "3 runs and 0.00 VPS-hours are used" in capsys.readouterr().err
    # A cut is taken whatever it leaves.
    assert co.main(argv(1, 0.1)) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["runs"] == 1 and "may not cover the run's next spec" in err
    assert co.current_approval(run)["vps_hours"] == 0.1
    # And when the check itself can't be made.
    os.unlink(live_run.live_file("glamour-eval"))
    assert co.main(argv(2, 0.2)) == 0
    assert "couldn't be checked" in capsys.readouterr().err and co.current_approval(run)["runs"] == 2


def test_no_run_is_dispatched_past_its_reservation(tmp_path):
    co.approve(str(tmp_path), 100, 1.0, "tester")
    b = co.Budget(str(tmp_path))
    r = b.reserve(6)
    b.spend(r, 3)
    with pytest.raises(co.LimitReached, match="past the 3 reserved"):
        b.spend(r, 4)
    assert b.state["runs_used"] == 3 and b.reserved == 3
    b.free(r)
    assert b.reserved == 0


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
    assert rep["unconfirmed"] == ["a"] and rep["promotable"] == ["b"] and rep["in_country"] == 3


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


def test_alibaba_auto_release_floor_and_token(tmp_path):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    ecs = FakeEcs(clock, polls=0)
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip, k, t: FakeHost(ip, None, "v"), clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    with pytest.raises(ValueError, match="auto-release"):
        v.acquire({}, datetime.fromtimestamp(clock() + 30 * 60, timezone.utc))
    assert ecs.calls == []
    at = datetime.fromtimestamp(clock() + 3600, timezone.utc)
    lease = v.acquire({"k": "v"}, at, token="tok-1")
    i = ecs.instances[lease.instance_id]
    assert i["auto"] == at.strftime("%Y-%m-%dT%H:%M:%SZ") and i["token"] == "tok-1"
    assert i["tags"][vp.TAG_TOKEN] == "tok-1"
    v.release(lease)
    assert lease.instance_id not in ecs.instances and lease.host.closed == 1


def test_ssh_pins_host_keys():
    # No pin, no connection.
    execd = []
    h = vp.SSHHost("203.0.113.5", "root", "/k", client_factory=fake_ssh_client(execd))
    with pytest.raises(vp.RemoteError, match="no pinned host key"):
        h.run(["true"], 5)
    assert execd == []
    # A pin the server doesn't match is refused.
    h = vp.SSHHost("203.0.113.5", "root", "/k", host_key="ssh-ed25519 AAAAOther",
                   client_factory=fake_ssh_client(execd))
    with pytest.raises(vp.RemoteError, match="mismatch"):
        h.run(["true"], 5)
    assert not any(e[0] == "exec" for e in execd)
    # First use, for a fresh instance only: the key seen is pinned, and a
    # different key later is refused.
    offered = ["ssh-ed25519 AAAAFirst"]
    h = vp.SSHHost("203.0.113.6", "root", "/k", tofu=True, client_factory=fake_ssh_client([], offered))
    assert h.run(["true"], 5).code == 0 and h.host_key == "ssh-ed25519 AAAAFirst" and not h.tofu
    h.close()
    offered[0] = "ssh-ed25519 AAAASwapped"
    with pytest.raises(vp.RemoteError, match="mismatch"):
        h.run(["true"], 5)
    with pytest.raises(ValueError):
        vp.norm_key("not a key")


def test_alibaba_pins_the_console_host_key_else_first_use(tmp_path):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    later = datetime.fromtimestamp(clock() + 7200, timezone.utc)
    made = []

    def host(ip, key, tofu):
        made.append((key, tofu))
        h = FakeHost(ip, None, "v")
        h.host_key = key or "ssh-ed25519 AAAAFirstSeen"
        return h

    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = vp.AlibabaVantage("cn-primary", cfg, FakeEcs(clock, polls=0), host, provision_timeout_s=60, clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    lease = v.acquire({}, later)
    assert made == [("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIConsoleKey", False)]
    assert lease.host_key_source == "console"
    # No key on the console, and first use not allowed (the default): the
    # provision fails, and the instance is deleted.
    made.clear()
    v.api = FakeEcs(clock, polls=0, console="booting\n")
    with pytest.raises(vp.ProvisionError, match="no SSH host key on its console") as e:
        v.acquire({}, later)
    assert made == [] and e.value.deleted and v.api.instances == {}
    # Opted in: first use, only after half the deadline.
    v = vp.AlibabaVantage("cn-primary", {**cfg, "allow_first_use_host_key": True}, FakeEcs(clock, polls=0, console=""),
                          host, provision_timeout_s=60, clock=clock, sleep=clock.sleep, utcnow=utc)
    start = clock()
    lease = v.acquire({}, later)
    assert made == [(None, True)] and lease.host_key_source == "first-use" and clock() - start >= 30
    assert lease.host_key == "ssh-ed25519 AAAAFirstSeen"


def hosts_cfg(**over):
    k = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKey"
    c = {"server": {"address": "192.0.2.1", "ssh_user": "root", "ssh_key_file": "/k", "host_key": k},
         "cn": {r: {"kind": "alibaba", **{k: "x" for k in vp.AlibabaVantage.REQUIRED}} for r in ("primary", "confirm")},
         "ru": {"primary": {"kind": "standing", "address": "198.51.100.20", "ssh_user": "u", "ssh_key_file": "/k",
                            "host_key": k},
                "confirm": {"kind": "standing", "address": "198.51.100.21", "ssh_user": "u", "ssh_key_file": "/k",
                            "host_key": k}}}
    c.update(over)
    return c


# Cost safety (review findings).

class DeadSSH(FakeHost):
    def run(self, argv, timeout):
        raise vp.RemoteError("connection refused")


def broken_ssh(t):
    """Makes every vantage host t provisions refuse SSH."""
    for v in t.c.vps.values():
        v.host_factory = lambda ip, key, tofu: DeadSSH(ip, None, "v")


def test_the_ledger_entry_is_written_before_runinstances(tmp_path):
    seen = []
    t = make(tmp_path)

    def on_run(iid):
        led = json.load(open(os.path.join(t.run_dir, "live", "ledger.json")))
        token = t.ecs.instances[iid]["token"]
        seen.append(led["instances"].get(token))

    t.ecs.on_run = on_run
    t.c.evaluate(CANDIDATE, "h")
    # Each charged its whole window before the call.
    assert seen and all(e and e["refunded_s"] is None and e["window_s"] >= 31 * 60 for e in seen)


def test_a_failed_provision_is_charged_until_its_deletion(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    broken_ssh(t)
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and t.ecs.instances == {}
    (e,) = t.c.budget.state["instances"].values()
    assert e["instance_id"] == "i-1" and e["delete_accepted"]
    # Refunded down to its lifetime, the provisioning attempt, not below.
    assert 60 <= e["refunded_s"] <= e["window_s"]


def test_a_runinstances_error_is_found_by_token_deleted_and_charged(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))

    def timeout(iid):
        t.clock.t += 120  # past the minute its CreationTime covers
        raise TimeoutError("read timeout")

    t.ecs.on_run = timeout
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and t.ecs.instances == {} and ("delete", ("i-1",)) in t.ecs.calls
    # The coordinator, not acquire(), asked again under the token, after
    # charging a second window for what that might create.
    (key,) = [k for k in t.c.budget.state["instances"] if not k.endswith("/resend")]
    e = t.c.budget.state["instances"][key]
    assert e["instance_id"] == "i-1" and e["refunded_s"] >= 20
    assert f"{key}/resend" in t.c.budget.state["instances"]


def test_one_deadline_covers_both_provisioning_waits(tmp_path):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    ecs = FakeEcs(clock, polls=50)  # running only after about 50 s
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip, k, t: DeadSSH(ip, None, "v"), provision_timeout_s=60,
                          clock=clock, sleep=clock.sleep, poll_s=1, utcnow=utc)
    start = clock()
    with pytest.raises(vp.ProvisionError):
        v.acquire({}, datetime.fromtimestamp(clock() + 7200, timezone.utc))
    assert clock() - start <= 61


def test_broken_ssh_raises_the_ledger_until_the_limit_stops_it(tmp_path):
    t = make(tmp_path, approval=(10 ** 6, 3.0), settings=ls(provision_timeout_s=600))
    broken_ssh(t)
    used, n = [], 0
    while n < 50:
        n += 1
        out = t.c.evaluate(CANDIDATE, f"h{n}")
        used.append(t.c.budget.vps_hours())
        t.c.tick()
        if out.get("limit_reached"):
            break
    assert out.get("limit_reached") and n > 1
    assert all(b > a for a, b in zip(used, used[1:-1]))  # every attempt was charged
    provisions = t.ecs.n
    assert t.c.budget.vps_hours() <= 3.0
    t.c.evaluate(CANDIDATE, "again")
    assert t.ecs.n == provisions and t.ecs.instances == {}


def test_auto_release_is_bounded_by_the_remaining_vps_hours(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    entries = list(t.c.budget.state["instances"].values())
    assert len(entries) == 2
    # Each window shares what the approval leaves, and all are charged.
    # Whole-minute release times: each within a minute of its share.
    assert [e["window_s"] for e in entries] == pytest.approx([1.5 * 3600, 1.5 * 3600], abs=60)
    assert 3.0 - 2 / 60 <= t.c.budget.vps_hours() <= 3.0
    for e in entries:
        i = t.ecs.instances[e["instance_id"]]
        at = datetime.strptime(i["auto"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        assert at == pytest.approx(e["auto_release"], abs=1) and at <= t.c.teardown_at
    # And no more than instance_window_h each, whatever is left.
    t2 = make(tmp_path / "big", approval=(1000, 100.0))
    t2.c.evaluate(CANDIDATE, "h")
    assert all(e["window_s"] <= 2 * 3600 + co.CHARGE_MARGIN_S for e in t2.c.budget.state["instances"].values())


def test_no_provision_when_31_minutes_would_exceed_whats_left(tmp_path):
    t = make(tmp_path, approval=(1000, 1.0))  # 30 minutes each for two vantage points
    with pytest.raises(co.LimitReached, match="31-minute"):
        t.c._release_by(t.c.primary)
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and t.ecs.calls == []


def test_an_instance_is_let_go_before_its_auto_release(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    now = t.clock()
    t.c.held["cn-primary"].expires = now + 30  # the monotonic expiry (the fake clocks are one)
    t.c.held["cn-confirm"].expires = now + 3600
    for h in t.c.held.values():
        h.last_used = t.clock()
    t.c.tick()
    assert len(t.ecs.instances) == 1 and set(t.c.held) == {"cn-confirm"}


def test_sigterm_releases_every_instance(tmp_path):
    import signal
    import time as _time

    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    srv = co.Server(t.c, co.socket_path(t.run_dir), tick_s=3600)
    old = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
    try:
        srv.install_signals()
        th = threading.Thread(target=srv.serve, daemon=True)
        th.start()
        _time.sleep(0.2)
        os.kill(os.getpid(), signal.SIGTERM)
        th.join(10)
        assert not th.is_alive() and t.ecs.instances == {}
    finally:
        for s, h in old.items():
            signal.signal(s, h)
        srv.server_close()


class _Proc:
    def __init__(self, polls=None, code=0):
        self.polls, self.returncode, self.terminated = list(polls or []), code, False

    def poll(self):
        if self.terminated:
            return -15
        return self.polls.pop(0) if self.polls else None

    def wait(self, timeout=None):
        return self.returncode

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.terminated = True


def _run_search(tmp_path, coordinators, search, sleep=lambda s: None, max_restarts=3):
    calls = []
    procs = iter(coordinators)
    with mock.patch.object(co.Client, "call", lambda self, req, timeout: calls.append(req["op"]) or {"ok": True}):
        code = run_search.with_coordinator(str(tmp_path), lambda: search,
                                           popen=lambda argv: calls.append("serve") or next(procs),
                                           call=lambda argv: calls.append(argv[-2]), sleep=sleep,
                                           max_restarts=max_restarts)
    return code, calls


def test_run_search_restarts_a_dead_coordinator(tmp_path):
    search = _Proc(polls=[None, None, None, 0])
    dead, alive = _Proc(polls=[None, 1]), _Proc()
    code, calls = _run_search(tmp_path, [dead, alive], search)
    assert code == 0 and calls.count("serve") == 2 and calls[-2:] == ["sweep", "report"]


def test_run_search_stops_the_search_when_the_coordinator_keeps_dying(tmp_path):
    search = _Proc()
    code, calls = _run_search(tmp_path, [_Proc(polls=[1] * 10) for _ in range(3)], search, max_restarts=1)
    assert code == 1 and search.terminated and calls[-2:] == ["sweep", "report"]


def test_run_search_sweeps_on_a_signal(tmp_path):
    import signal

    search = _Proc()
    fired = []

    def sleep(s):
        if not fired:
            fired.append(1)
            os.kill(os.getpid(), signal.SIGTERM)

    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(SystemExit) as e:
        _run_search(tmp_path, [_Proc()], search, sleep=sleep)
    assert e.value.code == 128 + signal.SIGTERM and search.terminated
    assert signal.getsignal(signal.SIGTERM) == before


def test_run_search_sweeps_after_a_signal_and_records_calls(tmp_path):
    import signal

    calls = []
    fired = []

    def sleep(s):
        if not fired:
            fired.append(1)
            os.kill(os.getpid(), signal.SIGHUP)

    with mock.patch.object(co.Client, "call", lambda self, req, timeout: calls.append(req["op"]) or {"ok": True}):
        with pytest.raises(SystemExit):
            run_search.with_coordinator(str(tmp_path), lambda: _Proc(), popen=lambda argv: _Proc(),
                                        call=lambda argv: calls.append(argv[-2]), sleep=sleep)
    assert calls[-3:] == ["shutdown", "sweep", "report"]


def test_a_failed_release_is_retried_and_charged_until_gone(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    t.ecs.undeletable = set(t.ecs.instances)
    t.clock.t += 601
    t.c.tick()  # idle: deletion attempted, refused
    assert t.c.held == {} and len(t.c.budget.open_keys()) == 2
    charged = t.c.budget.vps_hours()
    # An open entry keeps its full window: no more, no less.
    t.clock.t += 600
    t.c.tick()
    assert t.c.budget.vps_hours() == charged
    assert all(t.c.budget.charge_s(k) == t.c.budget.state["instances"][k]["window_s"] for k in t.c.budget.open_keys())
    assert len(t.c.report()["charges_open"]) == 2
    # With nothing left, nothing new is created.
    n = t.ecs.n
    assert t.c.evaluate(CANDIDATE, "h2").get("limit_reached") and t.ecs.n == n
    # Once deletion goes through, the charges are refunded.
    t.ecs.undeletable = set()
    t.clock.t += 700
    t.c.tick()
    assert t.c.budget.open_keys() == [] and t.ecs.instances == {} and t.c.budget.vps_hours() < charged


def test_one_coordinator_per_run_and_no_sweep_beside_it(tmp_path):
    run = str(tmp_path / "run")
    lock = co.instance_lock(run)
    try:
        with pytest.raises(co.AlreadyRunning):
            co.instance_lock(run)
        with mock.patch.object(co, "from_snapshot", side_effect=AssertionError("must not load")):
            assert co.main(["sweep", run]) == 1
            assert co.main(["serve", run]) == 1
    finally:
        lock.close()
    co.instance_lock(run).close()


class TwoClocks:
    def __init__(self):
        self.wall, self.mono = 1_000_000.0, 50.0


def test_lifetimes_run_on_the_monotonic_clock_and_never_shrink(tmp_path):
    c = TwoClocks()
    co.approve(str(tmp_path), 10, 10.0, "tester")
    b = co.Budget(str(tmp_path), clock=lambda: c.wall, mono=lambda: c.mono)
    b.charge("k", "cn-primary", "r", c.wall + 3600, {}, account="a")
    assert b.charge_s("k") == pytest.approx(3600 + co.CHARGE_MARGIN_S)
    c.mono += 600
    c.wall -= 5000  # an NTP step backward
    assert b.charge_s("k") == pytest.approx(3600 + co.CHARGE_MARGIN_S)  # unrefunded: the whole window
    b.refund("k")
    assert b.charge_s("k") == pytest.approx(600)  # the monotonic lifetime, not the stepped wall clock
    b.refund("k")
    assert b.charge_s("k") == pytest.approx(600)


def test_idle_time_runs_on_the_monotonic_clock(tmp_path):
    t = make(tmp_path)
    mono = {"t": 0.0}
    t.c.mono = lambda: mono["t"]
    t.c.budget.mono = t.c.mono
    t.c.evaluate(CANDIDATE, "h")
    t.clock.t += 5000  # the wall clock jumps; the monotonic one doesn't
    t.c.tick()
    assert len(t.ecs.instances) == 2
    mono["t"] += 601
    t.c.tick()
    assert t.ecs.instances == {}


def test_the_socket_is_private(tmp_path, monkeypatch):
    short = tmp_path / "r"
    monkeypatch.setattr(co, "MAX_SOCKET_PATH", 1000)
    assert co.socket_path(str(short)) == os.path.join(str(short), "live", "coordinator.sock")
    # A run directory too long for a Unix socket path: the user's own 0700
    # directory instead.
    monkeypatch.setattr(co, "MAX_SOCKET_PATH", 10)
    monkeypatch.setattr(co.tempfile, "gettempdir", lambda: str(tmp_path))
    p = co.socket_path(str(short))
    d = os.path.dirname(p)
    assert d == os.path.join(str(tmp_path), f"qg-{os.getuid()}") and os.stat(d).st_mode & 0o777 == 0o700
    os.chmod(d, 0o755)
    with pytest.raises(RuntimeError, match="0700"):
        co.socket_path(str(short))


def test_the_socket_is_0600_and_checks_its_peer(tmp_path, monkeypatch):
    monkeypatch.setattr(co.tempfile, "gettempdir", lambda: "/tmp")
    t = make(tmp_path)
    path = co.socket_path(t.run_dir)
    srv = co.Server(t.c, path, tick_s=3600)
    th = threading.Thread(target=srv.serve, daemon=True)
    th.start()
    try:
        assert os.stat(path).st_mode & 0o777 == 0o600
        uids = []
        real = co.peer_uid
        monkeypatch.setattr(co, "peer_uid", lambda s: uids.append(real(s)) or uids[-1])
        assert co.Client(path).call({"op": "ping"}, 5) == {"ok": True}
        assert uids == [os.getuid()] or uids == [None]
        monkeypatch.setattr(co, "peer_uid", lambda s: os.getuid() + 1)
        assert "refused" in co.Client(path).call({"op": "ping"}, 5)["void"]
    finally:
        srv.shutdown()
        th.join(10)
        srv.server_close()


def test_an_unconfirmed_result_scores_half_and_isnt_promotable(live_run, tmp_path):
    base = {"success_rate": 1.0, "primary": {"vantage": "ru-primary"}}
    un = {**base, "confirm": None, "confirmed": False, "unconfirmed": True, "elite": False}
    r_un, _ = run_live(live_run, tmp_path, lambda n: {"passed": True, "success_rate": 1.0}, un)
    ok = {**base, "confirm": {"vantage": "ru-confirm"}, "confirmed": True, "unconfirmed": False, "elite": True}
    r_ok, _ = run_live(live_run, tmp_path, lambda n: {"passed": True, "success_rate": 1.0}, ok)
    assert r_un.metrics["success_rate"] == r_ok.metrics["success_rate"] == 1.0
    assert r_un.metrics["combined_score"] == pytest.approx(r_ok.metrics["combined_score"] * 0.5, abs=0.06)
    assert r_ok.metrics["combined_score"] > r_un.metrics["combined_score"]
    rec = live.Records(str(tmp_path / "rec"))
    rec.note_result("u", {"success_rate": 1.0, "elite": True, "confirmed": False, "unconfirmed": True})
    rec.note_result("c", {"success_rate": 1.0, "elite": True, "confirmed": True})
    assert rec.report()["promotable"] == ["c"]


def test_a_run_stopped_mid_evaluation_provisions_nothing_more(tmp_path):
    t = make(tmp_path)
    policy = t.world.policy

    def stop_during_the_candidate(spec):
        if spec == CANDIDATE and t.c.stopped is None:
            t.c.halt("stopped by its operator")
        return policy(spec)

    t.world.policy = stop_during_the_candidate
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and "confirmation" in out["void"]
    t.c.shutdown()
    assert t.ecs.n == 1 and t.ecs.instances == {}


def test_a_console_without_a_key_fails_the_provision_charged(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    t.ecs.console = "booting\n"
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and t.ecs.instances == {}
    (e,) = t.c.budget.state["instances"].values()
    assert e["delete_accepted"] and 60 <= e["refunded_s"] <= e["window_s"]


def test_host_key_sources_are_reported(tmp_path):
    t = make(tmp_path)
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["primary"]["host_key_source"] == out["confirm"]["host_key_source"] == "console"
    assert t.c.report()["host_key_sources"] == {"console": 2}
    rec = live.Records(str(tmp_path / "rec"))
    rec.note_result("h", out)
    assert rec.report()["host_key_sources"] == {"console": 2}
    t2 = make(tmp_path / "ru", country="ru")
    out = t2.c.evaluate(CANDIDATE, "h")
    assert out["primary"]["host_key_source"] == "pinned"


# A charge ends only on a confirmed deletion by ID.


def test_an_invisible_instance_after_a_runinstances_error_stays_charged(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    hidden = {}

    def on_run(iid):
        hidden[iid] = t.ecs.instances.pop(iid)  # created, not visible yet
        raise TimeoutError("read timeout")

    t.ecs.on_run = on_run
    out = t.c.evaluate(CANDIDATE, "h0")
    assert "void" in out and hidden
    (key,) = [k for k in t.c.budget.state["instances"] if not k.endswith("/resend")]
    rkey = f"{key}/resend"
    # The resend answered with i-1, whose creation time can't be read while
    # it's invisible: it goes on the resend, and the original keeps its
    # window. NotFound of a never-seen instance proves nothing.
    assert t.c.budget.state["instances"][rkey]["instance_id"] == "i-1"
    for k in (key, rkey):
        assert k in t.c.budget.open_keys() and t.c.budget.charge_s(k) == t.c.budget.state["instances"][k]["window_s"]
    t.clock.t += 60
    t.c.tick()
    assert {key, rkey} <= set(t.c.budget.open_keys())
    t.ecs.instances.update(hidden)
    t.clock.t += 700
    t.c.tick()
    assert rkey not in t.c.budget.open_keys() and t.ecs.instances == {}
    assert t.c.budget.charge_s(rkey) >= 760
    # The original has no instance of its own any more: spent at its
    # auto-release, never refunded on a guess.
    assert key in t.c.budget.open_keys()
    t.clock.t = t.c.budget.state["instances"][key]["auto_release"] + 1
    t.c.tick()
    e = t.c.budget.state["instances"][key]
    assert e["refunded_s"] == e["window_s"]


def test_a_runinstances_that_never_answers_stays_open_until_it_does(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    e = t.c.budget.state["instances"][key]
    rkey = f"{key}/resend"
    assert e["instance_id"] is None and e["tags"][vp.TAG_RUN] == "r1" and e["sent"]
    # Before resending RunInstances, a second window was charged, from the
    # original's start.
    r = t.c.budget.state["instances"][rkey]
    assert r["sent"] and r["window_s"] >= e["window_s"] - 1 and r["tags"] == {vp.TAG_TOKEN: key}
    assert t.c.budget.charge_s(key) == e["window_s"]  # its cap, and no more
    assert t.attempts == [key, key]  # the first call, and its one resend
    down["on"] = False
    t.clock.t += 6000
    t.c.tick()
    # One resend per entry: no third RunInstances under the token.
    assert t.attempts == [key, key]
    assert t.c.budget.charge_s(key) == e["window_s"]
    t.clock.t = e["auto_release"] + 1
    t.c.tick()
    assert t.c.budget.open_keys() == []


def test_restart_with_the_provider_down_keeps_charges_open_and_committed(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h0")
    open_before = t.c.budget.open_keys()
    assert len(open_before) == 2
    real = t.ecs.describe
    t.ecs.describe = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("API down"))
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    assert sorted(c2.budget.open_keys()) == sorted(open_before) and len(t.ecs.instances) == 2
    # Their full windows stay charged, so nothing is created past the limit.
    assert 3.0 - 2 / 60 <= c2.budget.vps_hours() <= 3.0
    n = t.ecs.n
    out = c2.evaluate(CANDIDATE, "h1")
    assert out.get("limit_reached") and t.ecs.n == n
    t.ecs.describe = real
    t.clock.t += 700
    c2.tick()
    assert c2.budget.open_keys() == [] and t.ecs.instances == {}


def test_restart_resolves_an_entry_with_no_id_through_its_token(tmp_path):
    # One vantage point, whose window takes the whole approval: no room for
    # a resend's second window.
    t = make(tmp_path, approval=(1000, 1.0), settings=ls(void_retries=0), one_vantage=True)
    down = {"on": True}
    real = t.ecs.run_instance
    t.ecs.run_instance = lambda *a, **k: (_ for _ in ()).throw(TimeoutError("x")) if down["on"] else real(*a, **k)
    t.c.evaluate(CANDIDATE, "h")
    (key,) = t.c.budget.open_keys()
    assert f"{key}/resend" not in t.c.budget.state["instances"]  # no room for a second window yet
    down["on"] = False
    co.approve(t.run_dir, 1000, 5.0, "op")
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    # The resend goes out on restart; what it made (created after it) is the
    # resend's, deleted and refunded.
    r = c2.budget.state["instances"][f"{key}/resend"]
    assert r["instance_id"] == "i-1" and r["refunded_s"] is not None and t.ecs.instances == {}


def _blocking_ecs(t, gate):
    """Makes RunInstances wait on gate, as a slow provider does."""
    real = t.ecs.run_instance

    def slow(*a, **k):
        gate.wait(10)
        return real(*a, **k)

    t.ecs.run_instance = slow


def test_shutdown_waits_for_a_provision_in_flight_and_releases_it(tmp_path):
    t = make(tmp_path)
    gate = threading.Event()
    _blocking_ecs(t, gate)
    th = threading.Thread(target=t.c.evaluate, args=(CANDIDATE, "h"), daemon=True)
    th.start()
    while not t.c._inflight:
        threading.Event().wait(0.01)
    threading.Timer(0.3, gate.set).start()
    left = t.c.shutdown("signal", wait_s=5)
    th.join(10)
    assert left == [] and t.ecs.instances == {} and t.c.budget.open_keys() == []


def test_shutdown_leaves_an_unresolved_provision_open_for_the_next_start(tmp_path, monkeypatch):
    monkeypatch.setattr(co, "DRAIN_S", 0.0)
    t = make(tmp_path)
    gate = threading.Event()
    _blocking_ecs(t, gate)
    th = threading.Thread(target=t.c.evaluate, args=(CANDIDATE, "h"), daemon=True)
    th.start()
    while not t.c._inflight:
        threading.Event().wait(0.01)
    left = t.c.shutdown("signal", wait_s=0.2)
    assert len(left) == 1
    e = t.c.budget.state["instances"][left[0]]
    assert e["refunded_s"] is None and e["tags"] and e["auto_release"]
    assert t.c.budget.charge_s(left[0]) == e["window_s"]
    gate.set()
    th.join(10)
    # The next start resolves it.
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    assert c2.budget.open_keys() == [] and t.ecs.instances == {}


def test_sweep_all_charges_each_run_and_skips_running_ones(tmp_path):
    t = make(tmp_path / "a")
    other = tmp_path / "b" / "run"
    busy = tmp_path / "c" / "run"
    os.makedirs(other / "live")
    os.makedirs(busy / "live")
    co.register_run(t.c.registry, "run-b", str(other))
    co.register_run(t.c.registry, "run-c", str(busy))
    tag = lambda run: {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: run}  # noqa: E731
    b = t.ecs.run_instance("cn-hangzhou", {}, tag("run-b"), "", "x", "tb")
    c = t.ecs.run_instance("cn-hangzhou", {}, tag("run-c"), "", "x", "tc")
    u = t.ecs.run_instance("cn-hangzhou", {}, tag("run-unknown"), "", "x", "tu")
    lock = co.instance_lock(str(busy))
    try:
        out = t.c.sweep_all()
    finally:
        lock.close()
    assert b in out["swept"] and set(out["skipped"]) == {"run-c", "run-unknown"}
    assert set(t.ecs.instances) == {c, u}
    assert co.Budget(str(other)).key_for(b) is not None and t.c.budget.key_for(b) is None


def test_approvals_are_finite_and_bounded(tmp_path):
    for runs, hours in ((10, float("inf")), (10, float("nan")), (10, -1), (10, 1001), (0, 1), (10 ** 7, 1),
                        (1.5, 1), (float("inf"), 1)):
        with pytest.raises(ValueError):
            co.approve(str(tmp_path), runs, hours, "op")
    assert co.current_approval(str(tmp_path)) is None
    co.approve(str(tmp_path), 10, 0.0, "op")  # a standing-host run needs no VPS-hours


def test_an_accepted_deletion_isnt_gone_until_it_is(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    real = t.ecs.delete
    lingering = {}

    def slow_delete(region, ids):
        t.ecs.calls.append(("delete", tuple(ids)))
        for iid in ids:
            lingering[iid] = t.ecs.instances[iid]  # accepted; still there, shutting down

    t.ecs.delete = slow_delete
    t.clock.t += 601
    t.c.tick()
    assert len(t.c.budget.open_keys()) == 2 and lingering
    t.ecs.delete = real
    for iid in lingering:
        t.ecs.instances.pop(iid)
    t.clock.t += 700
    t.c.tick()
    assert t.c.budget.open_keys() == []


def test_acquire_never_resends_runinstances_itself(tmp_path):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    ecs = FakeEcs(clock, polls=0)
    ecs.on_run = lambda iid: (_ for _ in ()).throw(TimeoutError("read timeout"))
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip, k, t: FakeHost(ip, None, "v"), clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    sends = []
    real = ecs.run_instance
    ecs.run_instance = lambda *a, **k: sends.append(a[-1]) or real(*a, **k)
    with pytest.raises(vp.ProvisionError) as e:
        v.acquire({}, datetime.fromtimestamp(clock() + 7200, timezone.utc), token="tok")
    # One RunInstances only: a resend, which an expired token would turn
    # into a second instance, is the coordinator's, after a second charge.
    assert sends == ["tok"] and e.value.instance_ids == [] and not e.value.deleted


def test_every_provision_is_charged_its_own_window(tmp_path):
    t = make(tmp_path, approval=(10 ** 6, 3.0), settings=ls(void_retries=2))
    broken_ssh(t)
    t.ecs.undeletable = {f"i-{n}" for n in range(1, 50)}  # no refunds
    t.c.evaluate(CANDIDATE, "h")
    charges = [t.c.budget.charge_s(k) for k in t.c.budget.state["instances"]]
    assert charges and all(c == e["window_s"] for c, e in zip(charges, t.c.budget.state["instances"].values()))
    assert t.c.budget.vps_hours() <= 3.0 + 1e-9
    n = t.ecs.n
    for i in range(5):
        t.c.evaluate(CANDIDATE, f"h{i}")
    # Charged windows never exceed the approval, so creation stops.
    assert t.c.budget.vps_hours() <= 3.0 + 1e-9 and t.ecs.n >= n


def test_notfound_refunds_only_past_the_auto_release(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    (iid, *_) = list(t.ecs.instances)
    hidden = t.ecs.instances.pop(iid)  # what other credentials, or a lagging API, would show of a running one
    t.clock.t += 601
    t.c.tick()
    key = t.c.budget.key_for(iid)
    e = t.c.budget.state["instances"][key]
    assert key in t.c.budget.open_keys() and e["not_found"] and e["seen"]
    assert t.c.budget.charge_s(key) == e["window_s"]
    # Past its auto-release, NotFound refunds: to all it can have lived.
    t.clock.t = e["auto_release"] + 1
    t.c.tick()
    assert key not in t.c.budget.open_keys()
    assert t.c.budget.charge_s(key) == pytest.approx(e["auto_release"] + 1 - e["start"])
    assert hidden


def test_adopted_instances_are_charged_their_own_window(tmp_path):
    t = make(tmp_path)
    now = t.clock()
    a = t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"},
                           datetime.fromtimestamp(now + 7200, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "x", "ta")
    u = t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"}, "", "x", "tu")
    t.ecs.undeletable = {a, u}
    t.c.start()
    ka, ku = t.c.budget.key_for(a), t.c.budget.key_for(u)
    # From the start of the minute its CreationTime covers.
    assert 7200 + co.CHARGE_MARGIN_S <= t.c.budget.charge_s(ka) <= 7260 + co.CHARGE_MARGIN_S
    # Unknown auto-release: up to the teardown deadline, and flagged.
    assert 0 <= t.c.budget.charge_s(ku) - (t.c.teardown_at - now + co.CHARGE_MARGIN_S) <= 60
    assert t.c.budget.state["instances"][ku]["unbounded"] and not t.c.budget.state["instances"][ka]["unbounded"]


# Up-front charging: the third review's probes, under the new rules.

def _crash_with_open(tmp_path):
    """An instance charged and created, then the coordinator gone."""
    m = make(tmp_path)
    c, v = m.c, m.c.primary
    rb = c._release_by(v)
    key = "tok1"
    tags = vp.run_tags("r1", v.name, c.deadline_utc())
    c.budget.charge(key, v.name, v.region, rb, tags, account="acct-1")
    iid = m.ecs.run_instance(v.region, v.params(), {**tags, vp.TAG_TOKEN: key},
                             vp.auto_release_str(datetime.fromtimestamp(rb, timezone.utc)), "n", key)
    c.budget.created(key, iid)
    return m, c, key, iid, rb


@pytest.mark.parametrize("verified", [True, False])
def test_an_auto_released_instance_is_refunded_not_stuck(tmp_path, verified):  # 4993352906
    m, c, key, iid, rb = _crash_with_open(tmp_path)
    if verified:
        c.budget.set(key, verified=True)  # its release time was seen before the crash
    window = c.budget.charge_s(key)
    m.ecs.instances.pop(iid)  # the provider auto-released it while the coordinator was down
    m.clock.t = rb + 10
    c2 = co.Coordinator(c.cfg, c.server, c.primary, c.confirm, c.ports, clock=m.clock, sleep=m.clock.sleep,
                        mono=m.clock)
    c2.start()
    e = c2.budget.state["instances"][key]
    if not verified:
        # Its release time never seen: unbounded, charged through the
        # teardown deadline, and a NotFound is no evidence it is gone.
        assert e["unbounded"] and e["refunded_s"] is None
        assert e["window_s"] >= c2.teardown_at - e["window_start"]
        return
    # NotFound past its auto-release, then gone by ID: confirmed. Restored
    # after a restart, with no baseline a clock step can't shrink, it keeps
    # its whole window.
    assert e["refunded_s"] == pytest.approx(window) and c2.budget.charge_s(key) <= window


def test_an_adoption_never_lowers_a_charge(tmp_path):
    m, c, key, iid, rb = _crash_with_open(tmp_path)
    m.clock.sleep(3600)
    assert c._resolve(key)
    before = c.budget.vps_hours()
    # A lagging tag index still lists it.
    ghost = vp.Instance(iid, "Running", "", c.primary.region, {vp.TAG_TOKEN: key}, "", "")
    c.budget.adopt(key, c.primary.name, c.primary.region, iid, m.clock() - 3600, c.teardown_at)
    assert c.budget.vps_hours() >= before
    c._take(c.primary, [ghost], c.budget)
    assert c.budget.vps_hours() >= before


def test_a_second_instance_under_one_token_gets_its_own_charge(tmp_path):
    m, c, key, iid, rb = _crash_with_open(tmp_path)
    m.ecs.instances["i-x"] = {"region": "cn-hangzhou", "tags": {vp.TAG_TOKEN: key}, "polls": 0, "auto": "",
                              "params": {}, "created": "", "token": key}
    other = vp.Instance("i-x", "Running", "", c.primary.region, {vp.TAG_TOKEN: key}, "", "")
    before = c.budget.charge_s(key)
    c._take(c.primary, [other], c.budget)
    k2 = c.budget.key_for("i-x")
    assert k2 and k2 != key and "i-x" not in m.ecs.instances
    assert c.budget.charge_s(key) == before  # the first keeps its own
    e2 = c.budget.state["instances"][k2]
    # Charged its own window, to the teardown deadline (no auto-release
    # known), then refunded on its confirmed deletion.
    assert e2["window_s"] == pytest.approx(c.teardown_at - e2["start"] + co.CHARGE_MARGIN_S)
    assert e2["refunded_s"] is not None and e2["unbounded"]


def test_resolve_uses_the_entrys_own_region(tmp_path):
    m, c, key, iid, rb = _crash_with_open(tmp_path)
    c.budget.set(key, region="cn-shanghai")  # the confirm vantage point's region
    calls = []
    real = m.ecs.describe
    m.ecs.describe = lambda region, ids=None, tags=None: calls.append(region) or real(region, ids, tags)
    c._resolve(key)
    assert calls and set(calls) == {"cn-shanghai"}


def test_tick_makes_no_api_call_under_the_lock(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    held = []
    for name in ("describe", "delete", "run_instance"):
        real = getattr(t.ecs, name)

        def wrapped(*a, real=real, **k):
            held.append(t.c._lock._is_owned())
            return real(*a, **k)

        setattr(t.ecs, name, wrapped)
    t.ecs.undeletable = set(t.ecs.instances)
    t.clock.t += 601
    t.c.tick()  # releases, outside the lock; deletion refused
    held.clear()
    t.clock.t += 700
    t.c.tick()  # resolves the open entries, outside the lock
    assert held and not any(held)
    t.c.shutdown(wait_s=0)
    assert not any(held)


def assert_covered(b, ecs, clock):
    """Each instance is covered by a charge of its own, no less than it has
    lived. One attached to an entry by its ID takes that entry; the others
    must be matched, each to a distinct free entry of its token (the
    original or its resend): a charge covers one instance at most."""
    entries = b.state["instances"]
    taken, loose = {}, []
    for iid in ecs.life:
        key = b.key_for(iid)
        if key is None:
            loose.append(iid)
            continue
        assert key not in taken, f"{iid} and {taken.get(key)} share the charge {key}"
        taken[key] = iid
        assert b.charge_s(key) >= ecs.lived(iid) - 1e-6, \
            f"{iid}: charge below its real cost: {entries[key]}, life {ecs.life[iid]}, " \
            f"skew {ecs.skew:.0f}, now {clock():.0f}"

    def options(iid):
        tok = ecs.token_of[iid]
        return [k for k in (tok, f"{tok}/resend") if k in entries and k not in taken
                and entries[k].get("instance_id") in (None, iid) and b.charge_s(k) >= ecs.lived(iid) - 1e-6]

    match = {}

    def assign(iid, seen):
        for k in options(iid):
            if k in seen:
                continue
            seen.add(k)
            if k not in match or assign(match[k], seen):
                match[k] = iid
                return True
        return False

    for iid in loose:
        assert assign(iid, set()), \
            f"{iid} has no charge of its own covering it: options {options(iid)}, life {ecs.life[iid]}, " \
            f"token {ecs.token_of[iid]}, skew {ecs.skew:.0f}, now {clock():.0f}"


class RealEcs(FakeEcs):
    """A FakeEcs that keeps each instance's real lifetime and releases it at
    its auto-release, invisible instances included."""

    def __init__(self, clock):
        super().__init__(clock)
        self.life = {}  # id -> [created, ended or None, auto], by our clock
        self.hidden = {}
        self.report_created = True
        self.used = set()  # tokens RunInstances has created an instance under
        self.token_of = {}  # each instance's token
        self.seconds = 0  # instances created under a token that had one

    def run_instance(self, region, params, tags, auto_release, name, client_token):
        before = self.n
        try:
            return super().run_instance(region, params, tags, auto_release, name, client_token)
        finally:
            # Registered whenever the call created an instance, even when it
            # then failed (on_run raising, and maybe expiring the token, as a
            # timeout after creation does).
            iid = f"i-{self.n}" if self.n > before else None
            if iid is not None and iid not in self.life:
                # The provider releases it at AutoReleaseTime by its own
                # clock: by ours, that is skew earlier.
                auto = (vp.parse_utc(auto_release) or float("inf")) - self.skew
                self.life[iid] = [self.clock(), None, auto]
                self.token_of[iid] = client_token
                self.seconds += client_token in self.used
                self.used.add(client_token)

    def delete(self, region, ids):
        super().delete(region, ids)
        for i in ids:
            if self.life.get(i) and self.life[i][1] is None:
                self.life[i][1] = self.clock()

    def advance(self):
        now = self.clock()
        for iid, (created, ended, auto) in self.life.items():
            if ended is None and now >= auto:
                self.life[iid][1] = auto
                self.instances.pop(iid, None)
                self.hidden.pop(iid, None)

    def lived(self, iid):
        created, ended, auto = self.life[iid]
        return min(ended if ended is not None else self.clock(), auto) - created


stats = []


@pytest.mark.parametrize("seed", range(200))
def test_no_interleaving_spends_past_the_approval(tmp_path, seed, monkeypatch):
    import random

    rng = random.Random(seed)
    clock = Clock()
    ecs = RealEcs(clock)
    limit_h = rng.choice([4.0, 8.0])  # 8 leaves room for resends' second windows
    ecs.skew = rng.uniform(-600, 600)
    t = make(tmp_path, clock=clock, ecs=ecs, approval=(10 ** 6, limit_h), settings=ls(void_retries=1))
    state = {"c": t.c, "down": False, "describe_down": False}
    provider_refunds = [0]
    events = {}
    real_refund = co.Budget.refund

    def counting_refund(self, key, provider_elapsed=None):
        if provider_elapsed is not None and key not in self._mono:
            provider_refunds[0] += 1
        return real_refund(self, key, provider_elapsed)

    monkeypatch.setattr(co.Budget, "refund", counting_refund)
    real_run, real_describe = ecs.run_instance, ecs.describe
    ecs.run_instance = lambda *a, **k: (_ for _ in ()).throw(TimeoutError("refused")) if state["down"] else real_run(*a, **k)
    ecs.describe = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("API down")) if state["describe_down"] \
        else real_describe(*a, **k)

    def hide_next():
        def on_run(iid):
            ecs.hidden[iid] = ecs.instances.pop(iid)
            ecs.on_run = None
            raise TimeoutError("read timeout")
        ecs.on_run = on_run

    def restart():
        c = state["c"]
        state["c"] = co.Coordinator(c.cfg, t.server, c.primary, c.confirm, c.ports, clock=clock, sleep=clock.sleep,
                                    mono=clock)
        state["c"].start()

    def check():
        ecs.advance()
        spent = sum(ecs.lived(i) for i in ecs.life)
        assert spent <= limit_h * 3600 + 1e-6, f"spent {spent / 3600:.3f} h of {limit_h} h"
        assert_covered(state["c"].budget, ecs, clock)

    for step in range(40):
        ev = rng.choice(["evaluate", "evaluate", "ssh", "hide", "refuse", "describe", "reveal", "advance",
                         "advance", "restart", "sweep", "tick", "expire", "hide_expire", "hide_expire",
                         "clock_down"])
        events[ev] = events.get(ev, 0) + 1
        if ev == "evaluate":
            state["c"].evaluate(CANDIDATE, f"h{step}")
        elif ev == "ssh":
            broken_ssh(t)
            for v in state["c"].vps.values():
                v.host_factory = lambda ip, key, tofu: DeadSSH(ip, None, "v")
            state["c"].evaluate(CANDIDATE, f"s{step}")
            for v in state["c"].vps.values():
                v.host_factory = lambda ip, key, tofu: FakeHost(ip, t.world, "vantage")
        elif ev == "hide":
            hide_next()
            state["c"].evaluate(CANDIDATE, f"x{step}")
        elif ev == "refuse":
            state["down"] = not state["down"]
        elif ev == "describe":
            state["describe_down"] = True
            state["c"].tick()
            state["describe_down"] = False
        elif ev == "reveal":
            ecs.instances.update(ecs.hidden)
            ecs.hidden.clear()
        elif ev == "advance":
            clock.t += rng.uniform(0, 2400)
            ecs.advance()
            state["c"].tick()
        elif ev == "restart":
            restart()
        elif ev == "sweep":
            state["c"].sweep(vp.sweep_tags("r1"))
        elif ev == "clock_down":
            # The provider's clock can't be read: nothing may be charged, or
            # trusted, by a skewed local clock alone.
            server_time = ecs.server_time
            ecs.server_time = lambda region: None
            state["c"].evaluate(CANDIDATE, f"c{step}")
            state["c"].tick()
            ecs.server_time = server_time
        elif ev == "expire":
            if ecs.used:
                ecs.expire(rng.choice(sorted(ecs.used)))
        elif ev == "hide_expire":
            # A RunInstances that created an instance, hid it and failed,
            # and whose idempotency record then expired: the resend makes a
            # second instance.
            def on_run(iid):
                ecs.hidden[iid] = ecs.instances.pop(iid)
                ecs.expire(next(t for t, i in ecs.tokens.items() if i == iid))
                ecs.on_run = None
                raise TimeoutError("read timeout")
            ecs.on_run = on_run
            state["c"].evaluate(CANDIDATE, f"e{step}")
        else:
            state["c"].tick()
        check()
    stats.append((len(ecs.life), sum(1 for i in ecs.life if ecs.life[i][1] is None),
                  len(state["c"].budget.open_keys()), state["c"].budget.vps_hours(), ecs.seconds, ecs.skew,
                  provider_refunds[0], events))
    assert state["c"].budget.state["instances"], "nothing was ever charged"


def test_charge_refuses_a_window_that_doesnt_fit(tmp_path):
    co.approve(str(tmp_path), 10, 1.0, "tester")
    c = TwoClocks()
    b = co.Budget(str(tmp_path), clock=lambda: c.wall, mono=lambda: c.mono)
    b.charge("a", "v", "r", c.wall + 3000, {}, account="a")
    with pytest.raises(co.LimitReached, match="don't fit"):
        b.charge("b", "v", "r", c.wall + 601, {}, account="a")
    assert "b" not in b.state["instances"] and b.vps_hours() == pytest.approx((3000 + co.CHARGE_MARGIN_S) / 3600)


def test_adoption_takes_the_larger_charge_and_reopens_a_refund(tmp_path):
    co.approve(str(tmp_path), 10, 10.0, "tester")
    c = TwoClocks()
    b = co.Budget(str(tmp_path), clock=lambda: c.wall, mono=lambda: c.mono)
    b.charge("k", "v", "r", c.wall + 5400, {}, account="a")
    # A provider window shorter than the charge doesn't lower it.
    b.adopt("k", "v", "r", "i-1", c.wall, c.wall + 600)
    assert b.charge_s("k") == pytest.approx(5400 + co.CHARGE_MARGIN_S)
    # A refunded entry the provider still lists is open again, at the
    # larger of its refund and the new window.
    c.mono += 100
    c.wall += 100
    b.refund("k")
    assert b.charge_s("k") == pytest.approx(100)
    b.adopt("k", "v", "r", "i-1", c.wall - 100, c.wall + 1000)
    assert "k" in b.open_keys() and b.charge_s("k") == pytest.approx(1100 + co.CHARGE_MARGIN_S)


# The assumptions under the up-front bound.

@pytest.mark.parametrize("reported", ["", "later"])
def test_an_instance_must_report_the_auto_release_it_asked_for(tmp_path, reported):
    t = make(tmp_path, settings=ls(void_retries=0))
    t.ecs.report_auto = reported if reported == "" else "2999-01-01T00:00:00Z"
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and t.ecs.instances == {} and ("delete", ("i-1",)) in t.ecs.calls
    (e,) = t.c.budget.state["instances"].values()
    # Deleted, and refunded only on its confirmed deletion.
    assert e["delete_accepted"] and e["refunded_s"] is not None


def test_an_auto_release_within_a_minute_of_the_request_is_accepted(tmp_path):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    ecs = FakeEcs(clock, polls=0)
    want = datetime.fromtimestamp(clock() + 3600, timezone.utc)
    ecs.report_auto = vp.auto_release_str(datetime.fromtimestamp(clock() + 3650, timezone.utc))
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, lambda ip, k, tf: FakeHost(ip, None, "v"), clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    assert v.acquire({}, want).instance_id == "i-1"


def test_an_adopted_instance_without_a_bounded_auto_release_is_deleted_at_once(tmp_path):
    t = make(tmp_path)
    u = t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"}, "", "x", "tu")
    late = t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"},
                              "2999-01-01T00:00:00Z", "x", "tl")
    t.c.sweep(vp.sweep_tags("r1"))
    assert u not in t.ecs.instances and late not in t.ecs.instances
    for iid in (u, late):
        assert t.c.budget.state["instances"][t.c.budget.key_for(iid)]["unbounded"]


def test_an_adopted_instance_that_doesnt_fit_blocks_provisioning_until_it_resolves(tmp_path):
    t = make(tmp_path, approval=(1000, 1.5))
    t.ecs.undeletable = {"i-1"}
    t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"}, "", "x", "tu")
    t.c.sweep(vp.sweep_tags("r1"))  # charged to the teardown deadline: past the approval
    assert t.c.blocked and "adopted" in t.c.blocked and t.c.stopped is None
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and [c for c in t.ecs.calls if c[0] == "run"] == [("run", "i-1")]
    # Its deletion goes through: provisioning resumes.
    t.ecs.undeletable = set()
    t.clock.t += 700
    t.c.tick()
    assert t.c.blocked is None and t.c.stopped is None
    assert t.c.evaluate(CANDIDATE, "h2").get("elite")


def test_other_credentials_never_refund(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    keys = t.c.budget.open_keys()
    assert len(keys) == 2 and all(t.c.budget.state["instances"][k]["account"] == "acct-1" for k in keys)
    t.ecs.acct = "acct-2"  # a restart with another profile: the instances look gone
    hidden = dict(t.ecs.instances)
    t.ecs.instances.clear()
    calls = len(t.ecs.calls)
    t.clock.t += 601
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    c2.tick()
    assert sorted(c2.budget.open_keys()) == sorted(keys) and len(t.ecs.calls) == calls and hidden


def test_only_the_exact_notfound_code_counts(tmp_path):
    clock = Clock()
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    ecs = FakeEcs(clock)
    v = vp.AlibabaVantage("cn-primary", cfg, ecs, None, clock=clock, sleep=clock.sleep)
    for exc, want in ((vp.EcsError("InvalidInstanceId.NotFound"), "not_found"),
                      (vp.EcsError("InvalidRegionId.NotFound"), None),
                      (RuntimeError("InvalidInstanceId.NotFound: but no code"), None),
                      (vp.EcsError("Throttling", "the instance NotFound cache"), None)):
        ecs.delete = lambda region, ids, exc=exc: (_ for _ in ()).throw(exc)
        assert v.delete("i-1") == want, exc


def test_a_corrupt_ledger_or_approvals_file_refuses_to_start(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    led = os.path.join(t.run_dir, "live", "ledger.json")
    good = open(led).read()
    open(led, "w").write(good[: len(good) // 2])  # torn
    with pytest.raises(co.StateCorrupt, match="ledger.json"):
        co.Budget(t.run_dir)
    with pytest.raises(co.StateCorrupt):
        co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, mono=t.clock)
    open(led, "w").write(good)
    co.Budget(t.run_dir)
    with open(co.approvals_path(t.run_dir), "a") as f:
        f.write("{not json\n")
    with pytest.raises(co.StateCorrupt, match="approvals"):
        co.Budget(t.run_dir)
    with pytest.raises(co.StateCorrupt):
        co.approve(t.run_dir, 10, 1.0, "op")


def test_state_writes_are_fsynced_and_atomic(tmp_path, monkeypatch):
    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(fd) or real(fd))
    live.write_json(str(tmp_path / "s" / "x.json"), {"a": 1})
    assert len(synced) == 2  # the file, then its directory
    synced.clear()
    co.approve(str(tmp_path / "r"), 10, 1.0, "op")
    assert len(synced) == 2
    # A failed write leaves the old file, and no temporary one.
    live.write_json(str(tmp_path / "s" / "x.json"), {"a": 2})
    monkeypatch.setattr(json, "dump", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    with pytest.raises(RuntimeError):
        live.write_json(str(tmp_path / "s" / "x.json"), {"a": 3})
    assert json.load(open(tmp_path / "s" / "x.json")) == {"a": 2}
    assert os.listdir(tmp_path / "s") == ["x.json"]


def test_a_provider_clock_behind_ours_is_charged_for(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.ecs.skew = -600  # the provider's clock ten minutes behind
    t.c.evaluate(CANDIDATE, "h")
    for e in t.c.budget.state["instances"].values():
        assert e["window_s"] == pytest.approx(e["auto_release"] - e["start"] + 600 + co.CHARGE_MARGIN_S, abs=1)
    assert t.c.budget.vps_hours() <= 3.0 + 1e-6


def test_a_resend_needs_a_second_window_that_fits(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0), settings=ls(void_retries=0))
    down = {"on": True}
    real = t.ecs.run_instance
    sent = []

    def flaky(*a, **k):
        sent.append(a[-1] if a else k.get("client_token"))
        if down["on"]:
            raise TimeoutError("connect timeout")
        return real(*a, **k)

    t.ecs.run_instance = flaky
    t.c.evaluate(CANDIDATE, "h")
    (key,) = [k for k in t.c.budget.open_keys() if not k.endswith("/resend")]
    # Now the approval leaves no room for a second window: no resend.
    for k in [k for k in t.c.budget.state["instances"] if k.endswith("/resend")]:
        del t.c.budget.state["instances"][k]
    co.approve(t.run_dir, 1000, t.c.budget.vps_hours() + 0.1, "op")
    before = sent.count(key)
    down["on"] = False
    t.clock.t += 700
    t.c.tick()
    assert sent.count(key) == before and key in t.c.budget.open_keys()


# Verification of 1a132ab.

def _no_id_entry(t):
    """An entry whose RunInstances never answered. Every attempt, failed or
    not, is recorded by its token in t.attempts."""
    down = {"on": True}
    real = t.ecs.run_instance
    t.attempts = []

    def run(*a, **k):
        t.attempts.append(a[-1] if a else k["client_token"])
        if down["on"]:
            raise TimeoutError("x")
        return real(*a, **k)

    t.ecs.run_instance = run
    t.c.evaluate(CANDIDATE, "h")
    (key,) = [k for k in t.c.budget.open_keys() if not k.endswith("/resend")]
    return key, down


def test_a_restart_past_the_auto_release_never_charges_negative(tmp_path):
    t = make(tmp_path, approval=(1000, 1.2), settings=ls(void_retries=0, runs=1))
    key, down = _no_id_entry(t)
    for k in [k for k in t.c.budget.state["instances"] if k.endswith("/resend")]:
        del t.c.budget.state["instances"][k]  # as if the coordinator died before resending
    t.c.budget._save()
    t.clock.t = t.c.budget.state["instances"][key]["auto_release"] + 3 * 3600  # down for hours past it
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    c2.tick()
    # Spent at its whole window, with no resend: nothing can be created
    # under the token any more.
    e = c2.budget.state["instances"][key]
    assert e["refunded_s"] == e["window_s"] and f"{key}/resend" not in c2.budget.state["instances"]
    assert all(c2.budget.charge_s(k) >= 0 for k in c2.budget.state["instances"]) and c2.budget.vps_hours() > 0


def test_charges_are_never_negative(tmp_path):
    co.approve(str(tmp_path), 10, 10.0, "tester")
    c = TwoClocks()
    b = co.Budget(str(tmp_path), clock=lambda: c.wall, mono=lambda: c.mono)
    with pytest.raises(ValueError, match="ended"):
        b.charge("k", "v", "r", c.wall - 300, {}, account="a")
    with pytest.raises(ValueError, match="account"):
        b.charge("k", "v", "r", c.wall + 3600, {})
    b.charge("k", "v", "r", c.wall + 3600, {}, account="a")
    b.state["instances"]["k"]["window_s"] = -100.0
    with pytest.raises(AssertionError, match="negative"):
        b._save()
    # A ledger holding one refuses to load.
    led = os.path.join(str(tmp_path), "live", "ledger.json")
    state = json.load(open(led))
    state["instances"]["k"]["window_s"] = -100.0
    live.write_json(led, state)
    with pytest.raises(co.StateCorrupt, match="negative"):
        co.Budget(str(tmp_path))


def test_a_second_instance_from_a_resend_is_charged_once_and_deleted(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))

    def created_then_expired(iid):
        t.ecs.expire(next(tok for tok, i in t.ecs.tokens.items() if i == iid))
        t.ecs.on_run = None
        t.clock.t += 5
        raise TimeoutError("read timeout")

    t.ecs.on_run = created_then_expired
    t.c.evaluate(CANDIDATE, "h")
    (key,) = [k for k in t.c.budget.state["instances"] if not k.endswith("/resend")]
    rkey = f"{key}/resend"
    # The resend made i-2, created after it: the resend's, deleted.
    assert t.c.budget.state["instances"][rkey]["instance_id"] == "i-2" and "i-2" not in t.ecs.instances
    assert t.c.budget.state["instances"][key]["instance_id"] is None and "i-1" in t.ecs.instances
    # The periodic sweep finds i-1 under the token: the original's.
    t.clock.t += co.SWEEP_EVERY_S + 1
    t.c._next_sweep = (0.0, 0.0)
    t.c.tick()
    assert t.c.budget.key_for("i-1") == key and "i-1" not in t.ecs.instances
    assert not any(k.startswith(f"{key}/i-") for k in t.c.budget.state["instances"])
    assert t.c.budget.open_keys() == []


def test_an_empty_lookup_never_refunds_a_resend(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    rkey = f"{key}/resend"
    for _ in range(3):
        t.clock.t += 600
        t.c._backoff.clear()
        t.c.tick()
    r = t.c.budget.state["instances"][rkey]
    assert rkey in t.c.budget.open_keys() and t.c.budget.charge_s(rkey) == r["window_s"]


def test_a_resend_past_the_auto_release_is_spent_and_stops(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    rkey = f"{key}/resend"
    t.clock.t = t.c.budget.state["instances"][rkey]["auto_release"] + 1
    t.c._backoff.clear()
    t.c.tick()
    assert t.c.budget.open_keys() == []
    r = t.c.budget.state["instances"][rkey]
    assert r["refunded_s"] == r["window_s"]
    calls = len(t.ecs.calls)
    t.clock.t += 3600
    t.c.tick()
    assert len(t.ecs.calls) == calls


def test_no_account_no_provision(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    t.ecs.acct = None
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and "account" in out["void"]
    assert t.ecs.calls == [] and t.c.budget.state["instances"] == {}


def test_an_entry_without_an_account_is_resolved_under_the_current_one(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    for k in t.c.budget.open_keys():
        t.c.budget.set(k, account=None)  # a ledger from older code
    t.ecs.acct = None  # while the account can't be read, nothing is resolved
    t.c._next_sweep = (float("inf"), 0.0)  # _resolve's own path, not a sweep's adoption
    t.clock.t += 601
    t.c.tick()
    assert len(t.c.budget.open_keys()) == 2
    t.ecs.acct = "acct-1"
    t.clock.t += 700
    t.c.tick()
    assert t.c.budget.open_keys() == [] and t.ecs.instances == {}
    assert all(e["account"] == "acct-1" for e in t.c.budget.state["instances"].values())


def test_a_missing_sts_sdk_raises(tmp_path):
    clock = Clock()
    ecs = FakeEcs(clock)

    def missing():
        raise ImportError("No module named 'alibabacloud_sts20150401'")

    ecs.account = missing
    v = vp.AlibabaVantage("cn-primary", {k: "x" for k in vp.AlibabaVantage.REQUIRED}, ecs, None, clock=clock,
                          sleep=clock.sleep)
    with pytest.raises(ImportError):
        v.account()
    assert any(l.startswith("alibabacloud_sts20150401") for l in open(os.path.join(HERE, "requirements.txt")))


@pytest.mark.parametrize("s, want", [
    ("2026-12-18T01:02:03Z", 1797555723.0),
    ("2026-12-18T01:02Z", 1797555720.0),
    ("2026-12-18T01:02:03.500Z", 1797555723.5),
    ("2026-12-18T01:02:03+00:00", 1797555723.0),
    ("2026-12-18T01:02:03.25+00:00", 1797555723.25),
    ("2026-12-18T01:02:03", None),  # no zone
    ("2026-12-18T09:02:03+08:00", None),  # not UTC
    ("", None), (None, None), ("tomorrow", None),
])
def test_one_strict_utc_parser(s, want):
    assert vp.parse_utc(s) == want
    assert not hasattr(co, "_parse_time")


def test_an_unbounded_provision_is_charged_to_the_teardown_deadline(tmp_path):
    t = make(tmp_path, approval=(1000, 20.0), settings=ls(void_retries=0))
    t.ecs.report_auto = "2999-01-01T00:00:00Z"
    t.ecs.undeletable = {"i-1"}
    t.c.evaluate(CANDIDATE, "h")
    (key,) = t.c.budget.open_keys()
    e = t.c.budget.state["instances"][key]
    assert e["unbounded"] and e["window_s"] == pytest.approx(t.c.teardown_at - e["start"] + co.CHARGE_MARGIN_S, abs=1)


# Copilot's review of #13.

def test_a_restored_entry_refunds_by_the_provider_clock_or_not_at_all(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    for iid, i in t.ecs.instances.items():
        i["created"] = vp.auto_release_str(datetime.fromtimestamp(t.clock() - 1800, timezone.utc))
    # A restart after the wall clock stepped back an hour: elapsed time by
    # it is negative; by the provider's clock the instances ran 30 minutes.
    stepped = lambda: t.clock() - 3600  # noqa: E731
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=stepped, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    assert c2.budget.open_keys() == []
    for k, e in c2.budget.state["instances"].items():
        assert e["refunded_s"] >= 1800 - 1


def test_a_restored_entry_without_provider_times_keeps_its_window(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.ecs.report_created = False
    t.c.evaluate(CANDIDATE, "h")
    stepped = lambda: t.clock() - 3600  # noqa: E731
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=stepped, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    for k, e in c2.budget.state["instances"].items():
        assert e["refunded_s"] == e["window_s"]


def test_a_new_instance_is_never_neither_in_flight_nor_held(tmp_path):
    t = make(tmp_path)
    real = t.c.budget.set
    seen = []

    def hook(key, **fields):
        if "host_key_source" in fields:
            # A tick, or a shutdown's wait, arriving between the two.
            with t.c._lock:
                held = {h.key for h in t.c.held.values() if not h.released}
            seen.append(key in held or key in t.c._inflight)
            t.c._resolve_unheld(force=True)
        return real(key, **fields)

    t.c.budget.set = hook
    out = t.c.evaluate(CANDIDATE, "h")
    assert seen and all(seen) and out["elite"]


def test_live_score_seeds_is_refused():
    with pytest.raises(SystemExit, match="can't score a live run's seeds"):
        make_config.build(SimpleNamespace(fitness="live", score_seeds=True, out=None))


def test_spawn_backgrounds_only_the_server():
    execd = []
    h = vp.SSHHost("203.0.113.5", "root", "/k", host_key="ssh-ed25519 AAAAPinned", client_factory=fake_ssh_client(execd))
    assert h.spawn(["glamour-loop", "server", "--ports", "1,2"], "/tmp/qg/b/out") == "4242"
    cmd = [e[1] for e in execd if e[0] == "exec"][-1]
    assert cmd.startswith("umask 077; mkdir -p /tmp/qg/b || exit 1; nohup glamour-loop server --ports 1,2 > /tmp/qg/b/out 2>&1")
    assert "&& nohup" not in cmd and cmd.endswith("< /dev/null & echo $!")


def test_the_window_is_sized_from_the_provider_clock_too(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.ecs.skew = -0.5  # a sub-second offset
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("elite"), out


class AdvancingLock:
    """A vantage point's lock whose wait outlasts the clock's deadline."""

    def __init__(self, clock, by):
        self.clock, self.by, self.lock = clock, by, threading.Lock()

    def __enter__(self):
        self.lock.acquire()
        self.clock.t += self.by

    def __exit__(self, *a):
        self.lock.release()


def test_the_deadline_is_rechecked_after_the_lock(tmp_path):
    t = make(tmp_path)
    t.c._vp_locks["cn-primary"] = AdvancingLock(t.clock, 10_000)
    out = t.c.evaluate(CANDIDATE, "h", deadline=t.clock() + 5000)
    assert "deadline passed while waiting" in out["void"] and t.world.clients == [] and t.ecs.calls == []


def test_a_client_that_stopped_waiting_isnt_served(tmp_path):
    t = make(tmp_path)
    out = t.c.evaluate(CANDIDATE, "h", waiting=lambda: False)
    # Nothing provisioned, and nothing run, for a client already gone.
    assert "stopped waiting" in out["void"] and t.world.clients == [] and t.ecs.calls == []
    a, b = __import__("socket").socketpair()
    try:
        assert co.peer_open(a)
        b.close()
        assert not co.peer_open(a)
    finally:
        a.close()


def test_active_server_ports_are_reserved_across_vantage_points(tmp_path):
    clock = Clock()
    p = co.PortTable(str(tmp_path / "ports.json"), 20000, 20004, 190, clock=clock, sleep=clock.sleep)
    a = p.lease("cn-primary|1.1.1.1|9.9.9.9", 4, hold_s=60, until=clock.t, server="9.9.9.9")
    with pytest.raises(co.NoPorts):
        p.lease("cn-confirm|2.2.2.2|9.9.9.9", 1, hold_s=60, until=clock.t, server="9.9.9.9")
    # Another server's ports are its own.
    assert p.lease("cn-confirm|2.2.2.2|8.8.8.8", 4, hold_s=60, until=clock.t, server="8.8.8.8")
    p.release("cn-primary|1.1.1.1|9.9.9.9", a, server="9.9.9.9")
    # Free on the server again; the other vantage point's cooldowns are its own.
    assert len(p.lease("cn-confirm|2.2.2.2|9.9.9.9", 4, hold_s=60, until=clock.t, server="9.9.9.9")) == 4


def test_run_search_cleans_up_a_coordinator_that_never_answered(tmp_path):
    calls = []
    proc = _Proc()

    def ping(self, req, timeout):
        calls.append(req["op"])
        if req["op"] == "ping":
            raise OSError("no socket yet")
        return {"ok": True}

    with mock.patch.object(co.Client, "call", ping):
        with pytest.raises(SystemExit, match="didn't start"):
            run_search.with_coordinator(str(tmp_path), lambda: _Proc(), popen=lambda argv: proc,
                                        call=lambda argv: calls.append(argv[-2]), wait_s=0.05, sleep=lambda s: None)
    # Without the child's handle, cleanup would never tell it to stop.
    assert calls[-2:] == ["sweep", "report"] and "shutdown" in calls


# Verification of 6f35f94.

def test_a_provider_clock_behind_never_strands_a_charge(tmp_path):
    # The reviewer's repro: the provider 5 minutes behind, and an approval
    # just above two 31-minute windows by the earlier clock.
    clock = Clock()
    ecs = FakeEcs(clock)
    ecs.skew = -300.0
    floor = vp.MIN_AUTO_RELEASE.total_seconds()
    t = make(tmp_path, clock=clock, ecs=ecs, approval=(1000, 2 * (floor + 100 + co.CHARGE_MARGIN_S) / 3600))
    out = t.c.evaluate(CANDIDATE, "h1")  # a result, never an exception
    assert isinstance(out, dict)
    runs = [c for c in ecs.calls if c[0] == "run"]
    clock.t += 10
    t.c.tick()
    # Nothing was sent that nobody asked for, and nothing is charged for it.
    assert [c for c in ecs.calls if c[0] == "run"] == runs
    for k, e in t.c.budget.state["instances"].items():
        assert e["sent"] or t.c.budget.charge_s(k) == 0


def test_a_failure_before_runinstances_is_a_void_refunded_to_nothing(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    t.c.primary.acquire = lambda *a, **k: (_ for _ in ()).throw(ValueError("a check before sending"))
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and "before RunInstances" in out["void"]
    (e,) = t.c.budget.state["instances"].values()
    assert not e["sent"] and e["refunded_s"] == 0 and t.ecs.calls == []
    t.clock.t += 700
    t.c.tick()
    assert t.ecs.calls == [] and not any(k.endswith("/resend") for k in t.c.budget.state["instances"])


def test_an_unsent_entry_is_never_recovered(tmp_path):
    t = make(tmp_path)
    v = t.c.primary
    rb = t.c._release_by(v)
    t.c.budget.charge("tok", v.name, v.region, rb, vp.run_tags("r1", v.name, t.c.deadline_utc()), account="acct-1")
    assert t.c._resolve("tok") and t.c.budget.charge_s("tok") == 0 and t.ecs.calls == []
    # A ledger from before the marker counts as sent: it is recovered.
    t.c.budget.charge("old", v.name, v.region, rb, vp.run_tags("r1", v.name, t.c.deadline_utc()), account="acct-1")
    del t.c.budget.state["instances"]["old"]["sent"]
    t.c._resolve("old")
    assert ("run", "i-1") in t.ecs.calls


def test_the_floor_holds_by_the_later_clock(tmp_path):
    t = make(tmp_path, approval=(1000, 1.2), settings=ls(runs=1))
    # A 36-minute share, sized from the earlier clock, is 26 minutes by the
    # later one when they are ten minutes apart, either way.
    for skew in (600, -600):
        with pytest.raises(co.LimitReached, match="31-minute"):
            t.c._release_by(t.c.primary, provider_now=t.clock() + skew)
    assert t.c._release_by(t.c.primary, provider_now=t.clock())
    t2 = make(tmp_path / "more", approval=(1000, 2.0), settings=ls(runs=1))
    for skew in (600, -600):
        rb = t2.c._release_by(t2.c.primary, provider_now=t2.clock() + skew)
        assert rb - max(t2.clock(), t2.clock() + skew) >= vp.MIN_AUTO_RELEASE.total_seconds()


def test_no_adoption_without_an_account_and_a_later_tick_adopts(tmp_path):
    t = make(tmp_path)
    u = t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"}, "", "x", "tu")
    t.ecs.acct = None
    t.c.tick()  # the first tick sweeps
    assert t.c.budget.key_for(u) is None and u in t.ecs.instances
    t.ecs.acct = "acct-1"
    t.clock.t += co.SWEEP_MAX_S + 1
    t.c.tick()
    k = t.c.budget.key_for(u)
    assert k and t.c.budget.state["instances"][k]["account"] == "acct-1" and u not in t.ecs.instances


def test_tick_sweeps_periodically_with_backoff(tmp_path):
    t = make(tmp_path)
    t.c.tick()
    late = t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"},
                              "2999-01-01T00:00:00Z", "x", "late")
    t.clock.t += 10
    t.c.tick()
    assert late in t.ecs.instances  # not yet: the next sweep is minutes away
    t.clock.t += co.SWEEP_EVERY_S
    t.c.tick()
    assert late not in t.ecs.instances  # unbounded: deleted without a restart
    # While sweeps fail, they back off.
    real = t.ecs.describe
    t.ecs.describe = lambda region, ids=None, tags=None: (_ for _ in ()).throw(RuntimeError("down")) if tags \
        else real(region, ids, tags)
    t.clock.t += co.SWEEP_EVERY_S + 1
    t.c.tick()
    assert t.c._next_sweep[1] > co.SWEEP_EVERY_S


def test_the_first_calls_instance_is_the_originals_by_creation_time(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))

    def created_then_failed(iid):
        t.ecs.on_run = None
        t.clock.t += 120  # past the minute its CreationTime covers
        raise TimeoutError("read timeout")

    t.ecs.on_run = created_then_failed
    t.c.evaluate(CANDIDATE, "h")
    (key,) = [k for k in t.c.budget.state["instances"] if not k.endswith("/resend")]
    # recover() answered idempotently with i-1, created before the resend:
    # the original's; the resend created nothing.
    assert t.c.budget.state["instances"][key]["instance_id"] == "i-1"
    assert t.c.budget.charge_s(f"{key}/resend") == 0 and t.c.budget.open_keys() == []


def test_one_resend_per_entry(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    # The first call and its one resend, both refused.
    assert t.attempts == [key, key]
    down["on"] = False
    for _ in range(5):
        t.clock.t += 700
        t.c._backoff.clear()
        t.c.tick()
    assert t.attempts == [key, key]


# Copilot's round 2 on #13.

def test_a_cut_approval_binds_an_earlier_reservation(tmp_path):
    co.approve(str(tmp_path), 100, 1.0, "tester")
    b = co.Budget(str(tmp_path))
    r = b.reserve(18)
    co.approve(str(tmp_path), 3, 1.0, "tester", "cut")
    b.spend(r, 3)
    with pytest.raises(co.LimitReached, match="current limit of 3"):
        b.spend(r, 3)
    assert b.state["runs_used"] == 3


def test_a_cut_approval_voids_the_spec_mid_evaluation(tmp_path):
    t = make(tmp_path, approval=(1000, 10.0))
    real = t.world.policy

    def cut_after_the_first_spec(spec):
        if spec == co.EMPTY_SPEC:
            co.approve(t.run_dir, t.c.budget.state["runs_used"], 10.0, "operator", "cut")
        return real(spec)

    t.world.policy = cut_after_the_first_spec
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and t.c.budget.state["runs_used"] <= t.c.budget.limit()["runs"]


def test_servers_are_tracked_and_bounded(tmp_path):
    t = make(tmp_path)
    spawned, tracked = [], []
    real_spawn, real_track = t.server.spawn, t.c._track_server
    t.server.spawn = lambda argv, out: spawned.append(argv) or real_spawn(argv, out)
    t.c._track_server = lambda h, info: tracked.append((h, info)) or real_track(h, info)
    t.c.evaluate(CANDIDATE, "h")
    argv = spawned[0]
    assert argv[0] == "timeout" and argv[1].endswith("s") and argv[3] == "server"
    # Each server is recorded once started and dropped once killed.
    started = [h for h, info in tracked if info]
    assert started and all(info["host"] == "192.0.2.1" for h, info in tracked if info)
    assert sorted(h for h, info in tracked if info is None) == sorted(started)
    assert json.load(open(t.c._servers_path)) == {}


def test_a_restart_kills_survivors_whose_cmdline_still_matches(tmp_path):
    t = make(tmp_path)
    w = t.world
    t.server.put("/s", b"{}")
    # A batch's server left running by a crashed coordinator, and a record
    # whose PID has since gone to another process.
    # As a coordinator from before ~/.quic-glamour recorded it: under /tmp,
    # its directory only in its command line.
    root = "/tmp/qg-r1"
    old = f"{root}/b-0123456789ab"
    t.server.put(f"{old}/s.json", b"{}")
    live_h = t.server.spawn(["timeout", "300s", f"{root}/glamour-loop", "server", "--spec", f"{old}/s.json", "--ports",
                             "20001,20002", "--sni", "b", "--arrivals", "/a"], "/o")
    t.c._track_server(live_h, {"host": t.server.address, "binary": f"{root}/glamour-loop",
                               "ports": "20001,20002", "started": 0})
    other = t.server.spawn(["timeout", "300s", "/usr/bin/other", "server", "--spec", "/s", "--ports", "1",
                            "--sni", "b", "--arrivals", "/a"], "/o2")
    t.c._track_server(other, {"host": t.server.address, "binary": f"{root}/glamour-loop",
                              "ports": "20005", "started": 0})
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    assert not w.servers[live_h]["live"] and w.servers[other]["live"]
    assert t.server.removed == [old] and f"{old}/s.json" not in t.server.files
    assert json.load(open(c2._servers_path)) == {}


def binary_of(c, home="/home/qg"):
    return f"{home}/.quic-glamour/bin/{c.bin_name}"


def test_binaries_are_deployed_restart_safely(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    binary = binary_of(t.c)
    assert binary.startswith("/home/qg/.quic-glamour/bin/glamour-eval-")
    puts = [p for p, _ in t.server.ever]
    # To a temporary name, then renamed: a running one is never written over.
    assert binary not in puts and len([p for p in puts if p.startswith(binary + ".")]) == 1
    assert t.server.files[binary] == b"ELF"
    assert t.world.clients and all(a[0] == binary for a in t.world.clients)


def _uploads(host, c):
    return [p for p, _ in host.ever if p.startswith(binary_of(c))]


def test_a_binary_the_host_has_isnt_uploaded_again(tmp_path):
    # A restarted coordinator, or another run, finds it on the standing
    # hosts by its hash.
    t = make(tmp_path, country="ru")
    t.c.evaluate(CANDIDATE, "h")
    host = t.c.primary.host
    assert len(_uploads(t.server, t.c)) == len(_uploads(host, t.c)) == 1
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    assert "success_rate" in c2.evaluate(CANDIDATE, "h2")
    assert len(_uploads(t.server, t.c)) == len(_uploads(host, t.c)) == 1
    # One that isn't whole, or isn't this harness, is replaced.
    host.files[binary_of(t.c)] = b"EL"
    c3 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c3.start()
    assert "success_rate" in c3.evaluate(CANDIDATE, "h3")
    assert len(_uploads(host, t.c)) == 2 and len(_uploads(t.server, t.c)) == 1 and host.files[binary_of(t.c)] == b"ELF"


def test_a_truncated_upload_is_never_run(tmp_path):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    host = t.c.primary.host
    real = host.put
    host.put = lambda path, data, mode=0o600, **kw: real(path, data[:1] if path.startswith(binary_of(t.c)) else data, mode)
    out = t.c.evaluate(CANDIDATE, "h")
    assert "SHA-256" in out["void"] and t.world.clients == []
    assert not [p for p in host.files if p.startswith(binary_of(t.c))], "the partial upload is removed"


def test_deadlines_cover_deploying_the_harness(tmp_path):
    t = make(tmp_path)
    c = t.c.cfg
    c.remote_bin = b"x" * (66 << 20)
    assert c.deploy_s() > vp.put_timeout(66 << 20) > 600
    late = t.c.onsets.largest("cn-primary") + c.ls.late_margin_s
    # Neither host has it: both uploads come before the batch.
    assert t.c._batch_need(t.c.primary, late) == c.ls.provision_timeout_s + c.batch_s(late) + 2 * c.deploy_s()
    out = t.c.evaluate(CANDIDATE, "h", deadline=t.clock() + c.batch_s(late) + c.deploy_s())
    assert "leaves no time" in out["void"] and t.ecs.calls == []
    t.c.server_prepared = True
    assert t.c._batch_need(t.c.primary, late) == c.ls.provision_timeout_s + c.batch_s(late) + c.deploy_s()
    # And the evaluation's own budget holds glamour-eval's largest build.
    s = evaluator.settings_from_dict(LIVE)
    with mock.patch.object(co, "deploy_s", return_value=0.0):
        without = evaluator.live_s(s)
    assert evaluator.live_s(s) - without == 5 * co.deploy_s(harnesses.GLAMOUR_EVAL.max_remote_bytes)


def test_no_instance_too_short_for_a_deployment_and_a_batch(tmp_path):
    # 37 minutes left clears Alibaba's floor, but not a slow upload.
    t = make(tmp_path, one_vantage=True, approval=(1000, 39 / 60))
    t.c.cfg.remote_bin = b"x" * (66 << 20)
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["limit_reached"] and "deploying glamour-eval" in out["void"] and t.ecs.calls == []


# glamour-eval's certificate.

def test_each_client_pins_its_own_servers_certificate(tmp_path):
    t = make(tmp_path)
    out = t.c.evaluate(CANDIDATE, "h")
    assert out["success_rate"] == 1.0
    hosts = [t.server]
    for v in (t.c.primary, t.c.confirm):
        hosts.append(t.c.held[v.name].lease.host)
    # Six servers, a certificate each, copied after ready to the client that
    # pins it.
    assert t.world.pinned == [fake_cert(str(n)) for n in range(1, 7)]
    paths = {s["cert"] for s in t.world.servers.values()}
    assert len(paths) == 6
    # The key never leaves the test server, nor passes through anything the
    # coordinator writes.
    for h in hosts:
        for path, data in h.ever:
            assert b"PRIVATE KEY" not in data and not path.endswith(".key"), path
    # And nothing of a spec's is left on either side.
    for h in hosts:
        assert set(h.files) == {binary_of(t.c)}, h.address


@pytest.mark.parametrize("cert, why", [
    (None, "missing or empty"), (b"", "missing or empty"), (b" \n", "missing or empty"),
    (b"not a certificate", "isn't a PEM certificate"),
    (fake_cert(1) + CERT_KEY, "holds a private key"),
])
def test_a_server_without_a_usable_certificate_is_infrastructure(tmp_path, cert, why):
    t = make(tmp_path, settings=ls(void_retries=0))
    t.world.cert = lambda n: cert
    out = t.c.evaluate(CANDIDATE, "h")
    assert "success_rate" not in out and why in out["void"] and t.world.clients == []
    assert all(not s["live"] for s in t.world.servers.values()), "the server is stopped"
    assert not any(b"PRIVATE KEY" in d for _, d in t.c.held["cn-primary"].lease.host.ever)


def test_glamour_loop_needs_no_certificate(tmp_path):
    t = make(tmp_path, harness="glamour-loop")
    assert t.c.evaluate(CANDIDATE, "h")["success_rate"] == 1.0
    assert t.world.pinned == [] and not any("--cert" in a for a in t.world.clients)
    assert not any(a.startswith("--cert") for s in t.world.servers.values() for a in s["argv"])


@pytest.mark.parametrize("code, why", [(3, "couldn't write its output"), (2, "bad arguments")])
def test_the_harness_exit_codes_void(tmp_path, code, why):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    host = t.c.primary.host
    real = host.run

    def run(argv, timeout):
        r = real(argv, timeout)
        return r._replace(code=code) if argv[1:2] == ["client"] else r

    host.run = run
    out = t.c.evaluate(CANDIDATE, "h")
    assert "success_rate" not in out and why in out["void"]


def test_a_restart_removes_a_survivors_directory(tmp_path):
    t = make(tmp_path)
    d = "/home/qg/.quic-glamour/runs/r1/b-1234"
    t.server.put(f"{d}/s.json", b"{}")
    h = t.server.spawn(["timeout", "300s", binary_of(t.c), "server", "--spec", f"{d}/s.json", "--ports", "20001",
                        "--sni", "b", "--arrivals", f"{d}/a", "--cert", f"{d}/c.crt", "--cert-key", f"{d}/c.key"],
                       f"{d}/o")
    t.c._track_server(h, {"host": t.server.address, "binary": binary_of(t.c), "ports": "20001", "dir": d, "started": 0})
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    c2.start()
    assert not t.world.servers[h]["live"] and not [p for p in t.server.files if p.startswith(d)]


# The coordinator's directories on a host.

BASE = "/home/qg/.quic-glamour"


def test_everything_on_a_host_is_under_its_private_directory(tmp_path):
    t = make(tmp_path)
    t.server.home = "/root"  # each host its own
    t.server.stats["/root"] = ["directory", "0", "700"]
    t.server.uid = "0"
    assert t.c.evaluate(CANDIDATE, "h")["success_rate"] == 1.0
    vantage = t.c.held["cn-primary"].lease.host
    for h, base in ((t.server, "/root/.quic-glamour"), (vantage, BASE)):
        assert h.ever and all(p.startswith(base + "/") for p, _ in h.ever)
        assert [h.stats[f"{base}{d}"][2] for d in ("", "/bin", "/runs", "/runs/r1")] == ["700"] * 4
        # For this user alone, the certificate's copy among them.
        assert all(m & 0o077 == 0 for m in h.modes.values())
    for srv in t.world.servers.values():
        a = srv["argv"]
        assert a[2].startswith("/root/.quic-glamour/bin/")
        for flag in ("--spec", "--cert", "--cert-key", "--arrivals"):
            assert a[a.index(flag) + 1].startswith("/root/.quic-glamour/runs/r1/b-"), flag
    assert all(a[0].startswith(BASE + "/bin/") for a in t.world.clients)


@pytest.mark.parametrize("path", ["/home/qg", BASE, BASE + "/bin", BASE + "/runs", BASE + "/runs/r1"])
@pytest.mark.parametrize("stat, why", [
    (["directory", "1001", "700"], "belongs to uid 1001"),
    (["directory", "1000", "770"], "writable by its group or others"),
    (["directory", "1000", "702"], "writable by its group or others"),
    (["directory", "1000", "1777"], "writable by its group or others"),
    (["symbolic link", "1000", "777"], "is a symbolic link"),
    (["regular file", "1000", "600"], "is a regular file"),
])
@pytest.mark.parametrize("which", ["server", "vantage"])
def test_a_directory_another_user_could_change_is_refused(tmp_path, path, stat, why, which):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    host = t.server if which == "server" else t.c.primary.host
    host.stats[path] = list(stat)
    out = t.c.evaluate(CANDIDATE, "h")
    assert "success_rate" not in out and why in out["void"] and path in out["void"]
    # Nothing is uploaded to it or run on it, and it is left as it was.
    assert host.ever == [] and t.world.clients == [] and t.world.servers == {}
    assert host.stats[path] == stat and host.removed == []
    if path in ("/home/qg", BASE):
        assert BASE + "/bin" not in host.stats, "nothing is made in it"
    if path != BASE + "/runs/r1":
        assert BASE + "/runs/r1" not in host.stats, "nothing is made in it"


@pytest.mark.parametrize("path", [BASE, BASE + "/bin", BASE + "/runs", BASE + "/runs/r1"])
@pytest.mark.parametrize("mode", ["755", "750", "711"])
def test_our_own_directories_are_exactly_private(tmp_path, path, mode):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    t.server.stats[path] = ["directory", "1000", mode]
    out = t.c.evaluate(CANDIDATE, "h")
    assert f"isn't private (mode {mode}" in out["void"] and t.server.ever == [] and t.world.servers == {}


def test_a_root_owned_home_is_fine_but_not_a_root_owned_directory():
    assert co.not_private("directory|0|755", "1000", "0", home=True) is None
    assert "uid 0" in co.not_private("directory|0|700", "1000")


@pytest.mark.parametrize("home", ["", "home/qg", "~", "/", "//"])
def test_a_home_that_isnt_an_absolute_path_is_refused(tmp_path, home):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    t.c.primary.host.home = home
    out = t.c.evaluate(CANDIDATE, "h")
    assert "isn't an absolute path" in out["void"] and t.c.primary.host.ever == [] and t.world.clients == []


@pytest.mark.parametrize("stat, why", [
    (["directory", "0", "777"], "writable by its group or others"),
    (["directory", "0", "775"], "writable by its group or others"),
    (["directory", "1001", "755"], "belongs to uid 1001"),
    (["directory", "1001", "1777"], "belongs to uid 1001"),
    (["directory", "0", "1777"], None),  # sticky, as /tmp: what is ours stays
    (["directory", "1000", "700"], None),
])
@pytest.mark.parametrize("home, real, parent", [
    ("/data/u/qg", None, "/data/u"), ("/data/u/qg", None, "/data"), ("/data/u/qg", None, "/"),
    # A symlinked home: the way to the link, and the way to what it names.
    ("/home/qg", "/data/u/qg", "/home"), ("/home/qg", "/data/u/qg", "/data"), ("/home/qg", "/data/u/qg", "/data/u"),
])
def test_a_home_another_user_could_replace_is_refused(tmp_path, home, real, parent, stat, why):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    host = t.server
    host.home, host.real = home, real
    host.stats = {real or home: ["directory", "1000", "700"], parent: stat}
    out = t.c.evaluate(CANDIDATE, "h")
    if why:
        assert why in out["void"] and f": {parent} " in out["void"]
        assert host.ever == [] and t.world.servers == {} and not [p for p in host.stats if ".quic" in p]
    else:
        assert out["success_rate"] == 1.0
        # The resolved home is what is used.
        assert host.ever and all(p.startswith("/data/u/qg/.quic-glamour/") for p, _ in host.ever)


def test_a_home_reported_with_two_slashes_is_walked_to_the_end(tmp_path):
    # normpath keeps a leading //, whose parent is itself.
    assert co.above("//data/qg") == ["//data", "//"] and co.above("/data/qg") == ["/data", "/"]
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    t.server.home, t.server.real = "//data/qg", "//data/qg"
    t.server.stats = {"/data/qg": ["directory", "1000", "700"]}
    assert t.c._dirs(t.server).bin == "/data/qg/.quic-glamour/bin"


def test_preparing_a_host_takes_the_calls_its_allowance_counts(tmp_path):
    t = make(tmp_path)
    calls, real = [], t.server.run
    t.server.run = lambda argv, timeout: calls.append(timeout) or real(argv, timeout)
    t.c._dirs(t.server)
    assert calls == [co.SETUP_S] * co.SETUP_CALLS


# A slow startup.

def _slow(host, name, by, clock, when=lambda *a: True):
    real, seen = getattr(host, name), []

    def slow(*a, **kw):
        if when(*a):
            seen.append(kw.get("timeout"))
            clock.t += by
        return real(*a, **kw)

    setattr(host, name, slow)
    return seen


def test_a_slow_startup_never_uses_up_the_runs_time(tmp_path):
    # Every step slow, but within the allowance: the server outlives runs that
    # take their whole time.
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    host = t.c.primary.host
    small = lambda p, *a: "/runs/" in p  # noqa: E731
    for h, name in ((t.server, "put"), (host, "put")):
        _slow(h, name, 10, t.clock, small)
    _slow(t.server, "read", 10, t.clock, lambda p: p.endswith(".crt"))
    real_run, real_spawn, up = host.run, t.server.spawn, {}

    def spawn(argv, out):
        t.clock.t += 5
        up["s"] = int(argv[1].rstrip("s"))
        up["ends"] = t.clock() + up["s"]
        return real_spawn(argv, out)

    def run(argv, timeout):
        if argv[1:2] == ["client"]:
            t.world.run_s = timeout
            r = real_run(argv, timeout)
            assert t.clock() + 30 <= up["ends"], "the server's lifetime ran out during its runs"
            assert up["s"] == int(co.STARTUP_S + timeout + co.SPEC_OVERHEAD_S + co.SERVER_SLACK_S)
            return r
        return real_run(argv, timeout)

    t.server.spawn, host.run = spawn, run
    assert t.c.evaluate(CANDIDATE, "h")["success_rate"] == 1.0


@pytest.mark.parametrize("step", ["spec", "spawn", "copy", "cert read", "cert copy"])
def test_a_startup_past_its_allowance_never_runs_the_client(tmp_path, step):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    host = t.c.primary.host
    if step == "spawn":
        real = t.server.spawn
        t.server.spawn = lambda argv, out: (real(argv, out), setattr(t.clock, "t", t.clock.t + co.STARTUP_S))[0]
    else:
        h, name, end = {"spec": (t.server, "put", ".json"), "copy": (host, "put", ".json"),
                        "cert read": (t.server, "read", ".crt"), "cert copy": (host, "put", ".crt")}[step]
        _slow(h, name, co.STARTUP_S, t.clock, lambda p, *a: p.endswith(end))
    out = t.c.evaluate(CANDIDATE, "h")
    assert "took too long to be ready" in out["void"] and t.world.clients == []
    assert t.c.budget.state["runs_used"] == 0 and not any(s["live"] for s in t.world.servers.values())
    assert _records(t) == [{}, {}]


def test_no_server_starts_whose_spawn_might_not_fit(tmp_path):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    _slow(t.server, "put", co.STARTUP_S - co.SPAWN_S + 1, t.clock, lambda p, *a: p.endswith(".json"))
    assert "took too long" in t.c.evaluate(CANDIDATE, "h")["void"] and t.world.servers == {}


def test_each_startup_step_gets_what_is_left(tmp_path):
    t = make(tmp_path, country="ru")
    host = t.c.primary.host
    small = lambda p, *a: "/runs/" in p  # noqa: E731
    first = _slow(t.server, "put", 10, t.clock, small)
    then = _slow(host, "put", 10, t.clock, small)
    t.c.evaluate(CANDIDATE, "h")
    assert first[0] == co.STARTUP_S and then[:2] == [co.STARTUP_S - 10, co.STARTUP_S - 20]


@pytest.mark.parametrize("name", ["STARTUP_S", "CLIENT_SLACK_S", "SPEC_OVERHEAD_S"])
def test_every_budget_counts_what_a_spec_takes_beside_its_runs(tmp_path, name):
    t = make(tmp_path)
    c, v = t.c.cfg, t.c.primary
    live_ = evaluator.settings_from_dict(LIVE)
    with mock.patch.object(co, name, 0.0):
        batch, work, stage = c.batch_s(3.0), t.c._work_s(v, None), evaluator.live_s(live_)
    each = 3 * getattr(co, name)
    assert c.batch_s(3.0) - batch == t.c._work_s(v, None) - work == each
    # Two vantage points, each batch retried, twice over for a queue.
    assert evaluator.live_s(live_) - stage == 4 * (live.live_settings(live_.live).void_retries + 1) * each


# Every remote step of a spec, at its worst.

def _timed(host, clock, takes):
    """Makes each of host's commands take takes(name, timeout) of the clock,
    timeout being the one the coordinator really gave it (or the host's own
    default), and fail when it takes all of that."""
    def wrap(name, limit):
        real = getattr(host, name)

        def call(*a, **kw):
            t = limit(*a, **kw)
            spent = takes(name, t, a[0])
            clock.t += spent
            if spent >= t:
                raise vp.RemoteError("timed out")
            return real(*a, **kw)

        setattr(host, name, call)

    wrap("run", lambda argv, timeout: timeout)
    wrap("put", lambda path, data, mode=0, timeout=None: vp.put_timeout(len(data)) if timeout is None else timeout)
    wrap("read", lambda path, timeout=60.0: timeout)
    wrap("spawn", lambda argv, out: vp.SPAWN_S)
    wrap("kill", lambda handle, force=False: vp.KILL_S)


def _one_spec(tmp_path, takes, term_exits_after=0):
    """A spec's elapsed time and what batch_s counts for it."""
    t = make(tmp_path, country="ru")
    h = t.c._acquire(t.c.primary)
    for host in (t.server, h.lease.host):
        t.c._prepare(host)
        _timed(host, t.clock, takes)
    t.world.run_s, t.world.term_exits_after = 0.0, term_exits_after
    late, begun = 3.0, t.clock()
    try:
        t.c._run_spec(h, "k", co.POSITIVE, POSITIVE, late, False, t.c.budget.reserve(3))
        ok = True
    except vp.RemoteError:
        ok = False
    c = t.c.cfg
    one = co.spec_fixed_s() + c.k * c.per_run_s(late)
    neg = co.PROBE_S + c.ls.late_margin_s
    assert c.batch_s(late) == 3 * one + c.k * (neg - late)
    return t, ok, t.clock() - begun, one


def test_the_slowest_spec_fits_what_a_batch_counts(tmp_path):
    ran = []

    def takes(name, timeout, first):
        if name == "run" and first[1:2] == ["client"]:
            ran.append(1)
        if name == "put" and timeout == co.STARTUP_S:
            return 0.3 * timeout  # leaving room for the spawn
        if name == "run" and first[0] == "rm":
            return timeout
        return 0.999 * timeout if ran else 0.9 * timeout

    t, ok, took, counted = _one_spec(tmp_path, takes, term_exits_after=None)
    assert ran and not ok
    assert 0.95 * counted <= took <= counted, (took, counted)
    # Out of time, its server was still stopped, with SIGKILL, and its
    # directories, not confirmed removed, are recorded.
    assert not any(s["live"] for s in t.world.servers.values()) and len(t.server.killed) == 2
    assert len(_records(t)[1]) == 2


def test_no_mix_of_slow_steps_outlasts_what_a_batch_counts(tmp_path):
    import random

    most = 0.0
    for seed in range(150):
        rng = random.Random(seed)
        share = lambda name, timeout, first: timeout * rng.choice([0, 0, 0.1, 0.4, 0.97, 0.999, 1])  # noqa: E731
        _, ok, took, counted = _one_spec(tmp_path / str(seed), share, rng.choice([0, 1, None]))
        assert took <= counted, (seed, took, counted)
        most = max(most, took / counted)
    assert most > 0.6


def test_a_slow_removal_never_voids_a_finished_batch(tmp_path):
    def takes(name, timeout, first):
        return {"rm": timeout, "cat": 4.0}.get(first[0], 0.0) if name == "run" else 0.0

    # With the checks before it, past FINISH_S.
    t, ok, took, counted = _one_spec(tmp_path, takes)
    assert ok and took > co.FINISH_S and len(_records(t)[1]) == 2


def test_ssh_steps_take_no_longer_than_the_estimates_say():
    h = vp.SSHHost("a", "u", "k", host_key="ssh-ed25519 AAAAPinned")
    took = []
    h._exec = lambda cmd, timeout, stdin=None: took.append(timeout) or vp.CommandResult(0, "42", "")
    h.spawn(["x"], "/d/o")
    h.kill("42")
    h.kill("42", force=True)
    h.read("/x", timeout=3.0)
    h.put("/x", b"", timeout=4.0)
    assert took == [co.SPAWN_S, vp.KILL_S, vp.KILL_S, 3.0, 4.0]


@pytest.mark.parametrize("slow", ["/proc/", ".arrivals"])
def test_results_read_too_late_void_but_still_clean_up(tmp_path, slow):
    def takes(name, timeout, first):
        what = first if isinstance(first, str) else first[-1]
        return 0.999 * timeout if slow in what and name in ("run", "read") else 0.05

    t, ok, _, _ = _one_spec(tmp_path, takes)
    assert not ok and not any(s["live"] for s in t.world.servers.values()) and _records(t) == [{}, {}]


# Damaged records.

DAMAGE = {"torn": '{"1": {"ho', "a list": "[]", "no host": '{"1": {"dir": "/x"}}', "not entries": '{"1": 2}'}


def _damage(t, name, how):
    path = os.path.join(t.run_dir, "live", name)
    with open(path, "w") as f:
        f.write(DAMAGE[how])
    return path


@pytest.mark.parametrize("how", DAMAGE)
@pytest.mark.parametrize("name", ["servers.json", "dirs.json"])
def test_a_damaged_record_is_reported_and_kept(tmp_path, capsys, name, how):
    t = make(tmp_path)
    left = _leftover(t, "a")
    _damage(t, name, how)
    clean = co.Cleanup(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                       mono=t.clock)
    for _ in range(2):  # and again, until someone has looked into it
        with mock.patch.object(co, "for_cleanup", lambda run_dir: clean):
            assert co.main(["sweep", t.run_dir]) == 1
        out, err = capsys.readouterr()
        (one,) = json.loads(out)["servers_left"]
        assert f"{name}.damaged-" in one and one in err
        assert json.loads(out)["unresolved"] == [] and left not in t.ecs.instances, "instances are deleted all the same"
    aside = one.split("damaged record ")[1]
    with open(aside) as f:
        assert f.read() == DAMAGE[how]
    os.unlink(aside)
    assert clean.sweep_run()["servers_left"] == []


@pytest.mark.parametrize("lost", ["host", "binary", "ports", "dir", "dir's type"])
def test_a_server_record_that_cant_name_its_process_isnt_dropped(tmp_path, lost):
    """Without what is_server compares, a live server looks like another's
    process: its record is set aside, not taken as done with."""
    t = make(tmp_path)
    d = f"{BASE}/runs/r1/b-0a"
    t.server.put(f"{d}/s.json", b"{}")
    pid = t.server.spawn(["timeout", "300s", "/b", "server", "--spec", f"{d}/s.json", "--ports", "20001", "--sni", "b",
                          "--arrivals", f"{d}/a", "--cert", f"{d}/c.crt", "--cert-key", f"{d}/c.key"], f"{d}/o")
    info = {"host": t.server.address, "binary": "/b", "ports": "20001", "dir": d}
    if lost == "dir's type":
        info["dir"] = 5
    else:
        info.pop(lost)
    path = os.path.join(t.run_dir, "live", "servers.json")
    live.write_json(path, {pid: info})
    t.c.kill_survivors()
    if lost == "dir":  # as in an older record: its server is still found
        assert not t.world.servers[pid]["live"] and co._damaged(path) == []
        return
    (aside,) = co._damaged(path)
    with open(aside) as f:
        assert json.load(f) == {pid: info}
    assert t.c._sweep_servers() == [f"damaged record {aside}"]


@pytest.mark.parametrize("name", ["servers.json", "dirs.json"])
def test_a_run_goes_on_past_a_damaged_record_without_losing_it(tmp_path, name):
    t = make(tmp_path)
    _damage(t, name, "torn")
    assert t.c.evaluate(CANDIDATE, "h")["success_rate"] == 1.0
    (aside,) = co._damaged(os.path.join(t.run_dir, "live", name))
    with open(aside) as f:
        assert f.read() == DAMAGE["torn"]
    assert _records(t) == [{}, {}] and t.c.sweep_run()["servers_left"] == [f"damaged record {aside}"]


def test_a_damaged_record_that_cant_be_set_aside_is_reported(tmp_path):
    t = make(tmp_path)
    path = _damage(t, "servers.json", "torn")
    with mock.patch.object(co.os, "rename", side_effect=PermissionError("read-only")):
        assert any(path in x for x in t.c.sweep_run()["servers_left"])
        with pytest.raises(OSError):
            t.c._track_server("1", {"host": "h"})
    with open(path) as f:
        assert f.read() == DAMAGE["torn"]


def _unreadable(path, times):
    """Opening path fails this many times, as when the process has too many
    files open. Returns what is left of them."""
    real, left = open, [times]

    def opener(f, *a, **kw):
        if f == path and left[0]:
            left[0] -= 1
            raise OSError(24, "Too many open files")
        return real(f, *a, **kw)

    return mock.patch("builtins.open", opener), left


@pytest.mark.parametrize("name", ["servers.json", "dirs.json"])
def test_a_record_that_cant_be_read_isnt_damaged(tmp_path, capsys, name):
    t = make(tmp_path)
    d = f"{BASE}/runs/r1/b-0a"
    t.c._track_server("7", {"host": t.server.address, "binary": "/b", "ports": "1", "dir": d})
    t.c._note_dir(t.server, d)
    before, path = _records(t), os.path.join(t.run_dir, "live", name)
    # Tried again: a passing error changes nothing.
    patch, left = _unreadable(path, 1)
    with patch, mock.patch.object(co, "READ_RETRY_S", 0.0):
        assert t.c._recorded(path) and left == [0]
    # A lasting one is raised and reported, the file as it was, after the
    # instances are deleted: by a sweep, and by a start.
    _leftover(t, "a")
    clean = co.Cleanup(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                       mono=t.clock)
    patch, _ = _unreadable(path, 10 ** 6)
    with patch, mock.patch.object(co, "READ_RETRY_S", 0.0), mock.patch.object(co, "for_cleanup", lambda run_dir: clean):
        with pytest.raises(OSError):
            t.c._recorded(path)
        assert co.main(["sweep", t.run_dir]) == 1 and t.ecs.instances == {}
        assert any(path in x and "Too many open files" in x for x in json.loads(capsys.readouterr().out)["servers_left"])
        _leftover(t, "b")
        _restart(t)
        assert t.ecs.instances == {}
    assert co._damaged(path) == [] and _records(t)[name == "dirs.json"] == before[name == "dirs.json"]
    assert clean.sweep_run()["servers_left"] == []


def test_a_damaged_port_table_is_never_without_a_file(tmp_path):
    clock = Clock()
    p = co.PortTable(str(tmp_path / "ports.json"), 20000, 20010, 190.0, clock=clock, sleep=clock.sleep)
    with open(p.path, "w") as f:
        f.write("{torn")
    # Stopped before the resting table is written: the damaged one is still
    # there, so no port is taken for free, and the next try rests them all.
    with mock.patch.object(live, "write_json", side_effect=OSError(28, "No space left")), pytest.raises(OSError):
        p.try_lease("k", 3, 10.0)
    with open(p.path) as f:
        assert f.read() == "{torn"
    assert co._damaged(p.path) == [] and p.try_lease("k", 3, 10.0) is None
    # And killed there, with no cleanup of its own.
    with open(p.path, "w") as f:
        f.write("{torn")
    with mock.patch.object(live, "write_json", side_effect=KeyboardInterrupt), \
            mock.patch.object(co.os, "unlink"), pytest.raises(KeyboardInterrupt):
        p.try_lease("k", 3, 10.0)
    assert p.try_lease("k", 3, 10.0) is None


def test_a_port_table_that_cant_be_read_is_left_alone(tmp_path):
    clock = Clock()
    p = co.PortTable(str(tmp_path / "ports.json"), 20000, 20010, 190.0, clock=clock, sleep=clock.sleep)
    p.try_lease("k", 3, 10.0)
    with open(p.path) as f:
        before = f.read()
    patch, _ = _unreadable(p.path, co.READ_TRIES)
    with patch, mock.patch.object(co, "READ_RETRY_S", 0.0), pytest.raises(OSError):
        p.try_lease("k", 3, 10.0)
    with open(p.path) as f:
        assert f.read() == before
    assert co._damaged(p.path) == []


def test_a_damaged_port_table_rests_every_port(tmp_path):
    # Which ports a censor still blocks isn't known any more: a run on one
    # would be scored as blocked.
    clock = Clock()
    p = co.PortTable(str(tmp_path / "ports.json"), 20000, 20010, 190.0, clock=clock, sleep=clock.sleep)
    assert len(p.try_lease("k", 3, 10.0)) == 3
    with open(p.path, "w") as f:
        f.write("{torn")
    assert p.try_lease("k", 3, 10.0) is None
    clock.t += 189
    assert p.try_lease("k", 3, 10.0) is None
    clock.t += 2
    assert len(p.try_lease("k", 3, 10.0)) == 3 and len(co._damaged(p.path)) == 1


@pytest.mark.parametrize("run_id", ["", "..", "a/b", "../x"])
def test_a_run_id_that_leaves_its_directory_is_refused(run_id):
    with pytest.raises(ValueError, match="names a directory"):
        evaluator.settings_from_dict({**LIVE, "run_id": run_id})


@pytest.mark.parametrize("path, mine", [
    ("/tmp/qg-r1/b-0123456789ab", True), (BASE + "/runs/r1/b-0123456789ab", True),
    ("/root/.quic-glamour/runs/r1/b-0a", True), ("/tmp/qg-r2/b-0a", False), (BASE + "/runs/r2/b-0a", False),
    (BASE + "/runs/r1", False), (BASE + "/runs/r1/b-0a/../..", False), ("/tmp/qg-r1/b-", False), ("", False),
    ("/home/../.quic-glamour/runs/r1/b-0a/x", False),
])
def test_only_this_runs_own_directories_are_removed(path, mine):
    assert co.own_dir(path, "r1") is mine


@pytest.mark.skipif(os.environ.get("QUIC_GLAMOUR_DOCKER") != "1", reason="set QUIC_GLAMOUR_DOCKER=1")
@pytest.mark.parametrize("image", ["ubuntu:22.04", harnesses.GLAMOUR_EVAL.image])
def test_the_directory_checks_on_real_linux(tmp_path, image):
    import docker

    box = docker.from_env().containers.run(image, ["sleep", "300"], detach=True)
    try:
        t = make(tmp_path)

        class Box:
            address = "box"

            def run(self, argv, timeout):
                code, (out, err) = box.exec_run(argv, demux=True, user="1000", environment={"HOME": "/home/qg"})
                return vp.CommandResult(code, (out or b"").decode(), (err or b"").decode())

        def sh(cmd):
            code, out = box.exec_run(["sh", "-c", cmd])
            assert code == 0, out
            return out.decode().strip()

        reset = f"rm -rf /home/qg /tmp/evil; mkdir -p /home/qg /tmp/evil; chown 1000 /home/qg; chmod 755 /home/qg"
        sh(reset)
        assert t.c._dirs(Box()) == co.HostDirs(BASE + "/bin", BASE + "/runs/r1")
        assert sh(f"stat -c '%u %a' {BASE} {BASE}/bin {BASE}/runs {BASE}/runs/r1").splitlines() == ["1000 700"] * 4
        t.c._dirs(Box())  # and again, as after a restart
        # A symlinked home, and one in a sticky directory, are used by their
        # real path.
        env = {"home": "/srv/link"}

        class Moved(Box):
            def run(self, argv, timeout):
                code, (out, err) = box.exec_run(argv, demux=True, user="1000", environment={"HOME": env["home"]})
                return vp.CommandResult(code, (out or b"").decode(), (err or b"").decode())

        sh(f"{reset}; rm -rf /srv/link /tmp/qg; mkdir -p /srv /tmp/qg; chown 1000 /tmp/qg; ln -s /home/qg /srv/link")
        assert t.c._dirs(Moved()).bin == BASE + "/bin"
        env["home"] = "/tmp/qg"
        assert t.c._dirs(Moved()).bin == "/tmp/qg/.quic-glamour/bin"
        sh("mkdir -p /srv/open/qg /srv/ok; chown 1000 /srv/open/qg; chmod 777 /srv/open; ln -s /srv/open/qg /srv/ok/link; "
           "ln -s /home/qg /srv/open/link")
        for home in ("/srv/open/qg", "/srv/ok/link", "/srv/open/link"):
            env["home"] = home
            with pytest.raises(vp.RemoteError, match="/srv/open is writable"):
                t.c._dirs(Moved())
        env["home"] = "/nonexistent/qg"
        with pytest.raises(vp.RemoteError):
            t.c._dirs(Moved())
        for setup, why in ((f"ln -s /tmp/evil {BASE}", "symbolic link"),
                           (f"mkdir {BASE}", "belongs to uid 0"),
                           (f"mkdir {BASE}; chown 1000 {BASE}; chmod 777 {BASE}", "writable"),
                           ("chmod 777 /home/qg", "writable"),
                           (f"touch {BASE}", "file")):
            sh(f"{reset}; {setup}")
            with pytest.raises(vp.RemoteError, match=why):
                t.c._dirs(Box())
            assert sh(f"ls -A /tmp/evil; [ -d {BASE} ] && ls -A {BASE} || true") == "", setup
    finally:
        box.remove(force=True)


# Stopping and cleaning up test servers.

def _records(t):
    return [json.load(open(p)) if os.path.exists(p) else {} for p in (t.c._servers_path, t.c._dirs_path)]


def _restart(t):
    c = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                       mono=t.clock)
    c.start()
    return c


def test_a_pid_reused_after_sigterm_is_never_killed(tmp_path):
    t = make(tmp_path, country="ru")
    real = t.server.kill

    def kill(handle, force=False):
        real(handle, force)
        t.world.servers[handle].update(argv=["/usr/sbin/cron", "-f"], live=True)
        t.world.servers[handle].pop("dying", None)

    t.server.kill = kill
    assert t.c.evaluate(CANDIDATE, "h")["success_rate"] == 1.0
    # One SIGTERM each: the process found there next is another's, so ours is
    # gone, and isn't escalated against.
    assert sorted(t.server.killed) == sorted(t.world.servers) and _records(t) == [{}, {}]


def test_a_pid_replaced_just_before_the_escalation_is_spared(tmp_path):
    t = make(tmp_path)
    info = {"host": t.server.address, "binary": "/b", "ports": "1", "dir": f"{BASE}/runs/r1/b-01"}
    argv = ["/b", "server", "--spec", info["dir"] + "/s.json", "--ports", "1"]
    # Ours at each check up to the end of SIGTERM's grace, then another's.
    with mock.patch.object(co, "STOP_WAIT_S", 0.0), \
            mock.patch.object(t.c, "_argv", side_effect=[argv, argv, ["/usr/sbin/cron"]]), \
            mock.patch.object(t.server, "kill") as kill:
        assert t.c._stop_server("7", info)
    kill.assert_called_once_with("7", force=False)


@pytest.mark.parametrize("legacy", [False, True])
def test_another_runs_server_is_no_survivor(tmp_path, legacy):
    # The same harness and ports, once they cooled down, under a reused PID.
    t = make(tmp_path)
    theirs = "/tmp/qg-r2/b-0a" if legacy else f"{BASE}/runs/r2/b-0a"
    t.server.put(f"{theirs}/s.json", b"{}")
    pid = t.server.spawn(["timeout", "300s", binary_of(t.c), "server", "--spec", f"{theirs}/s.json", "--ports", "20001",
                          "--sni", "b", "--arrivals", "/a"], "/o")
    t.c._track_server(pid, {"host": t.server.address, "binary": binary_of(t.c), "ports": "20001", "started": 0,
                            **({} if legacy else {"dir": f"{BASE}/runs/r1/b-0a"})})
    _restart(t)
    assert t.world.servers[pid]["live"] and t.server.killed == [] and f"{theirs}/s.json" in t.server.files
    assert _records(t) == [{}, {}]


def _failing_rm(host, down):
    real = host.run

    def run(argv, timeout):
        if argv[0] == "rm" and down["on"]:
            raise vp.RemoteError("ssh: connection reset")
        return real(argv, timeout)

    host.run = run


@pytest.mark.parametrize("by", ["restart", "sweep"])
def test_a_directory_not_removed_stays_recorded_until_it_is(tmp_path, by):
    t = make(tmp_path, country="ru")
    down = {"on": True}
    _failing_rm(t.server, down)
    _failing_rm(t.c.primary.host, down)
    assert t.c.evaluate(CANDIDATE, "h")["success_rate"] == 1.0
    keys = [p for p in t.server.files if p.endswith(".key")]
    servers, dirs = _records(t)
    assert len(keys) == 6 and servers == {}
    assert {os.path.dirname(k) for k in keys} <= {d["dir"] for d in dirs.values()}
    # The standing vantage point's too; still failing, still recorded.
    assert {d["host"] for d in dirs.values()} == {t.server.address, t.c.primary.host.address}
    c = _restart(t)
    assert _records(t)[1] == dirs
    down["on"] = False
    if by == "restart":
        _restart(t)
    else:
        assert c.sweep_run()["servers_left"] == []
    assert _records(t) == [{}, {}] and not [p for h in (t.server, t.c.primary.host) for p in h.files if "/runs/" in p]


@pytest.mark.parametrize("where", ["_stop_server", "_remove", "spawn"])
def test_a_crash_leaves_no_key_behind(tmp_path, where):
    # The coordinator dies as its server stops, before its directory is
    # removed, or as the server starts.
    t = make(tmp_path)

    class Crash(BaseException):
        pass

    def crash_after(fn):
        def run(*a, **kw):
            fn(*a, **kw)
            raise Crash
        return run

    def die(*a, **kw):
        raise Crash

    if where != "_remove":
        obj = t.server if where == "spawn" else t.c
        setattr(obj, where, crash_after(getattr(obj, where)))
    t.c._remove = die  # and nothing after it runs
    with pytest.raises(Crash):
        t.c.evaluate(CANDIDATE, "h")
    assert [p for p in t.server.files if p.endswith(".key")] and _records(t)[1]
    _restart(t)
    assert not [p for p in t.server.files if "/runs/" in p] and _records(t)[1] == {}


@pytest.mark.parametrize("nth", [1, 2, 3])
@pytest.mark.parametrize("code", [-1, 255, 127])
def test_a_dropped_check_never_reads_as_a_dead_server(tmp_path, nth, code):
    # The nth look at the first server's /proc entry gets no answer: the
    # aliveness check, the one before SIGTERM, or the one after.
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    real, seen = t.server.run, []

    def run(argv, timeout):
        if argv[0] == "cat" and argv[1].startswith("/proc/1/"):
            seen.append(argv)
            if len(seen) == nth:
                return vp.CommandResult(code, "", "")
        return real(argv, timeout)

    t.server.run = run
    t.c.evaluate(CANDIDATE, "h")
    if nth == 1:  # void, and the stop's own checks went through
        assert not t.world.servers["1"]["live"] and _records(t) == [{}, {}]
        return
    d = os.path.dirname(t.world.servers["1"]["cert"])
    servers, dirs = _records(t)
    assert set(servers) == {"1"} and d in {e["dir"] for e in dirs.values()}
    assert [p for p in t.server.files if p.startswith(d) and p.endswith(".key")]
    # Its ports stay held for its lifetime.
    ports = set(t.world.servers["1"]["ports"])
    with open(t.c.ports.path) as f:
        held = json.load(f)
    assert any(str(p) in json.dumps(held) for p in ports)
    assert t.c.ports.hold(sorted(ports), t.server.address, "another", t.clock() + 10) is False
    if nth == 2:
        assert t.world.servers["1"]["live"] and "1" not in t.server.killed
    # A later sweep stops it and clears up.
    assert t.c.sweep_run()["servers_left"] == []
    assert not t.world.servers["1"]["live"] and _records(t) == [{}, {}] and d + "/" not in "".join(t.server.files)


def test_a_failed_removal_that_says_nothing_isnt_confirmed(tmp_path):
    t = make(tmp_path)
    t.server.run = lambda argv, timeout: vp.CommandResult(1, "", "")
    assert t.c._remove(t.server, "/x") is False


@pytest.mark.parametrize("code", [255, 127])
def test_a_hash_that_couldnt_be_read_uploads_nothing(tmp_path, code):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    host = t.c.primary.host
    real = host.run
    host.run = lambda argv, timeout: vp.CommandResult(code, "", "") if argv[0] == "sha256sum" else real(argv, timeout)
    assert "hashing" in t.c.evaluate(CANDIDATE, "h")["void"] and host.ever == []


def test_ssh_raises_when_the_connection_drops_mid_command():
    factory = fake_ssh_client([], channel=lambda: FakeChannel(code=-1))
    h = vp.SSHHost("a", "u", "k", host_key="ssh-ed25519 AAAAPinned", client_factory=factory)
    with pytest.raises(vp.RemoteError, match="dropped before it exited"):
        h.run(["cat", "/proc/1/cmdline"], 5)
    with pytest.raises(vp.RemoteError, match="dropped before it exited"):
        h.read("/x")  # not an empty file


@pytest.mark.parametrize("tracked", [True, False])
def test_a_start_deletes_instances_before_an_unreachable_test_servers_cleanup(tmp_path, tracked):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    assert t.ecs.instances
    _leftover(t, "unknown")  # and one only the sweep by tag finds
    for i in range(5):
        d = f"{BASE}/runs/r1/b-0{i}"
        t.c._note_dir(t.server, d)
        if tracked:
            t.c._track_server(str(90 + i), {"host": t.server.address, "binary": "/b", "ports": "1", "dir": d})
    before, order = _records(t), []

    def run(argv, timeout):
        order.append((argv[0], dict(t.ecs.instances)))
        t.clock.t += timeout
        raise vp.RemoteError("ssh: timed out")

    t.server.run = run
    at = t.clock()
    c = _restart(t)
    # One command tried, once every instance was gone, and all kept for later.
    assert order == [("cat" if tracked else "rm", {})] and t.ecs.instances == {}
    assert t.clock() - at <= co.CLEANUP_S + 5 and _records(t) == before
    order.clear()
    assert len(c.sweep_run()["servers_left"]) == (10 if tracked else 5) and len(order) == 1


@pytest.mark.parametrize("ends", [True, False])
def test_shutdown_leaves_no_server_listening(tmp_path, monkeypatch, ends):
    # A client still runs when the coordinator is told to stop. Its host's
    # release may end it, and then its own cleanup runs; if not, the server
    # is stopped all the same.
    monkeypatch.setattr(co, "DRAIN_S", 10.0 if ends else 0.2)
    t = make(tmp_path, country="ru")
    host, running, over = t.c.primary.host, threading.Event(), threading.Event()
    real, real_close = host.run, host.close

    def run(argv, timeout):
        if argv[1:2] == ["client"]:
            running.set()
            over.wait(20)
            threading.Event().wait(0.5)  # a shutdown that doesn't wait is gone by now
            raise vp.RemoteError("the channel closed")
        return real(argv, timeout)

    host.run = run
    host.close = lambda: (over.set() if ends else None, real_close())
    got = []
    th = threading.Thread(target=lambda: got.append(t.c.evaluate(CANDIDATE, "h")), daemon=True)
    th.start()
    assert running.wait(10)
    t.c.shutdown()
    if ends:
        assert got and got[0]["limit_reached"], "the evaluation was waited for"
    assert t.world.servers and not any(s["live"] for s in t.world.servers.values())
    assert not [p for p in t.server.files if "/runs/" in p]
    if ends:
        assert _records(t) == [{}, {}]
    n = len(t.world.servers)
    assert t.c.evaluate(CANDIDATE, "h2")["limit_reached"]
    over.set()
    th.join(10)
    assert len(t.world.servers) == n, "nothing starts after a shutdown"


def test_shutdown_deletes_instances_before_it_waits_for_evaluations(tmp_path, monkeypatch):
    monkeypatch.setattr(co, "DRAIN_S", 0.0)
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    assert t.ecs.instances
    left = []
    with mock.patch.object(t.c, "_sweep_servers", side_effect=lambda: left.append(dict(t.ecs.instances)) or []):
        t.c.shutdown()
    assert left == [{}]


def test_a_stop_ends_the_wait_between_batches(tmp_path):
    t = make(tmp_path, settings=ls(void_wait_s=3600))
    slept = []
    t.c.sleep = lambda s_: (slept.append(s_), t.c.halt("stopped") if len(slept) == 3 else None)
    t.c._pause(3600)
    assert sum(slept) == 3
    t.c.stopped, slept[:] = None, []
    t.c.sleep = slept.append
    t.c._pause(2.5)
    assert sum(slept) == 2.5


# Connections that closed under a run.

@pytest.mark.parametrize("spec, label", [(co.EMPTY_SPEC, "the empty spec"), (CANDIDATE, "a candidate's connection")])
@pytest.mark.parametrize("cause", ["", *co.harnesses.CUT, *co.harnesses.ENDED])
def test_a_closed_connection_is_scored_by_its_cause(tmp_path, spec, label, cause):
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    t.world.policy = lambda s: f"closed {cause}" if s == spec else "block" if s == co.EMPTY_SPEC else "pass"
    out = t.c.evaluate(CANDIDATE, "h")
    if not cause or (cause in co.harnesses.ENDED and spec == co.EMPTY_SPEC):
        assert "success_rate" not in out and label in out["void"] and "one flow" in out["void"]
    else:
        assert out["success_rate"] == (0.0 if spec == CANDIDATE else 1.0)


@pytest.mark.parametrize("cause", co.harnesses.CUT)
def test_a_dead_server_voids_a_run_it_cut(tmp_path, cause):
    # A server that died cuts a connection as a censor does.
    t = make(tmp_path, country="ru", settings=ls(void_retries=0))
    t.world.policy = lambda s: f"closed {cause}" if s == CANDIDATE else "block" if s == co.EMPTY_SPEC else "pass"
    t.world.dies = {CANDIDATE: "exits"}
    out = t.c.evaluate(CANDIDATE, "h")
    assert "success_rate" not in out and "exited before its runs ended" in out["void"], out


# Instances' lifetimes against what a batch needs.

def _uploads_to(t):
    return [p for v in t.c.held.values() for p, _ in v.lease.host.ever]


def test_admission_counts_replacing_an_instance_about_to_expire(tmp_path):
    t = make(tmp_path)
    t.c.cfg.remote_bin = b"x" * (66 << 20)
    t.c._bin_sha = hashlib.sha256(t.c.cfg.remote_bin).hexdigest()
    assert t.c.evaluate(CANDIDATE, "h")["success_rate"] == 1.0
    n, late = t.ecs.n, t.c.onsets.largest("cn-primary") + t.c.cfg.ls.late_margin_s
    t.c.held["cn-primary"].expires = t.clock() + 300
    c = t.c.cfg
    assert t.c._batch_need(t.c.primary, late) == c.ls.provision_timeout_s + c.batch_s(late) + c.deploy_s()
    out = t.c.evaluate(CANDIDATE, "h2", deadline=t.clock() + c.batch_s(late) + 60)
    assert "leaves no time" in out["void"] and t.ecs.n == n


def _slow_acquire(t, by):
    real = t.c.primary.acquire

    def acquire(*a, **kw):
        lease = real(*a, **kw)
        t.clock.t += by
        return lease

    t.c.primary.acquire = acquire


def test_the_deadline_is_checked_again_after_provisioning(tmp_path):
    t = make(tmp_path)
    _slow_acquire(t, 1000)
    late = t.c.onsets.largest("cn-primary") + t.c.cfg.ls.late_margin_s
    out = t.c.evaluate(CANDIDATE, "h", deadline=t.clock() + t.c._batch_need(t.c.primary, late) + 10)
    assert "deadline" in out["void"] and t.ecs.n == 1 and _uploads_to(t) == [] and t.server.ever == []


def test_the_lifetime_is_the_providers_not_ours(tmp_path):
    # The provider's clock 10 minutes ahead: of 45 minutes, 35 are left.
    t = make(tmp_path, one_vantage=True, settings=ls(instance_window_h=0.75))
    c = t.c.cfg
    c.remote_bin = b"x" * (15 << 20)
    need = c.ls.provision_timeout_s + t.c._work_s(t.c.primary, None)
    assert 35 * 60 < need < 44 * 60
    now = t.clock()
    assert t.c._release_by(t.c.primary, now) > now
    with pytest.raises(co.LimitReached, match="only 3[45] more minutes"):
        t.c._release_by(t.c.primary, now + 600)


def test_a_batch_needs_its_late_margin_and_provisioning(tmp_path):
    t = make(tmp_path, settings=ls(late_margin_s=100.0, provision_timeout_s=60))
    c, v = t.c.cfg, t.c.primary
    onset = t.c.onsets.largest(v.name)
    work = c.batch_s(onset + 100.0) + 2 * c.deploy_s() + co.AUTO_RELEASE_MARGIN_S
    assert t.c._work_s(v, None) == work > c.batch_s(onset) + 2 * c.deploy_s() + co.AUTO_RELEASE_MARGIN_S
    now = t.clock()
    # A window that holds the work, but not the provisioning before it.
    c.ls.instance_window_h = (work + 60) / 3600
    c.ls.provision_timeout_s = 300.0
    with pytest.raises(co.LimitReached, match="provisioning it"):
        t.c._release_by(v, now)


def test_an_instance_ready_too_late_for_a_batch_is_let_go(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    _slow_acquire(t, 2 * 3600 - 700)
    out = t.c.evaluate(CANDIDATE, "h")
    assert "too little of the instance's window" in out["void"]
    assert t.ecs.instances == {} and t.server.ever == [] and t.world.clients == []
    (e,) = t.c.budget.state["instances"].values()
    # Refunded only as its deletion was confirmed, down to its lifetime.
    assert e["delete_accepted"] and 2 * 3600 - 700 <= e["refunded_s"] <= e["window_s"]


# Cleaning up a run whose snapshot can't be loaded.

@pytest.mark.parametrize("damage", ["binary changed", "binary missing", "legacy", "manifest missing", "bad setting"])
def test_sweep_works_whatever_else_is_wrong_with_the_run(live_run, tmp_path, capsys, damage):
    run = live_run.run_dir
    path = os.path.join(live_run.dir, "settings.json")
    with open(path) as f:
        s_ = json.load(f)
    s_["live"]["state_dir"] = str(tmp_path / "state")
    if damage == "binary changed":
        with open(live_run.live_file("glamour-eval"), "wb") as f:
            f.write(b"damaged")
    elif damage == "binary missing":
        os.unlink(live_run.live_file("glamour-eval"))
    elif damage == "manifest missing":
        os.unlink(os.path.join(live_run.dir, "manifest.json"))
    elif damage == "legacy":
        del s_["harness"]  # a glamour-loop run from before the setting
    else:
        s_["live"]["late_margin_s"] = 0.0
    with open(path, "w") as f:
        json.dump(s_, f)
    co.approve(run, 10, 1.0, "tester")
    clock = Clock(__import__("time").time())
    ecs, world = FakeEcs(clock, polls=0), World(clock)
    at = datetime.fromtimestamp(clock() + 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    iid = ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "run"}, at, "x", "tok")
    # A test server a crashed coordinator left, too.
    server = FakeHost("203.0.113.10", world, "server")
    d = f"{BASE}/runs/run/b-0a"
    server.put(f"{d}/s.json", b"{}")
    pid = server.spawn(["timeout", "300s", "/b", "server", "--spec", f"{d}/s.json", "--ports", "20001", "--sni", "b",
                        "--arrivals", f"{d}/a", "--cert", f"{d}/c.crt", "--cert-key", f"{d}/c.key"], f"{d}/o")
    live.write_json(os.path.join(run, "live", "servers.json"),
                    {pid: {"host": hosts_cfg()["server"]["address"], "binary": "/b", "ports": "20001", "dir": d}})
    server.address = hosts_cfg()["server"]["address"]
    with mock.patch.object(vp, "AlibabaEcsApi", lambda: ecs), mock.patch.object(co, "STOP_POLL_S", 0.0), \
            mock.patch.object(vp, "SSHHost", lambda *a, **kw: server):
        with pytest.raises((SystemExit, snapshot.NoRun, FileNotFoundError)):
            co.from_snapshot(run)
        assert co.main(["sweep", run]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["deleted"] == [iid] and ecs.instances == {} and out["servers_left"] == []
    assert not world.servers[pid]["live"] and not [p for p in server.files if p.startswith(d)]
    assert ecs.n == 1, "nothing provisioned"


def test_a_cleanup_never_provisions_or_evaluates(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    # As a crash before its one resend left it.
    for k in [k for k in t.c.budget.state["instances"] if k.endswith("/resend")]:
        del t.c.budget.state["instances"][k]
    t.c.budget._save()
    down["on"] = False
    n = t.ecs.n
    before = dict(t.c.budget.state["instances"][key])
    c = co.Cleanup(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                   mono=t.clock)
    for call in (lambda: c.evaluate(CANDIDATE, "h"), lambda: c._acquire(c.primary), c.start,
                 lambda: c._prepare(t.server)):
        with pytest.raises(RuntimeError, match="never provisions"):
            call()
    # Nor does it resend RunInstances, which could create one: the entry
    # keeps its charge.
    assert not c._resolve(key) and t.ecs.n == n
    e = c.budget.state["instances"][key]
    assert e["window_s"] == before["window_s"] and e["refunded_s"] is None
    # Its stop is its own: the run's ledger records none.
    assert co.Budget(t.run_dir).state.get("stopped") == t.c.budget.state.get("stopped")


@pytest.mark.parametrize("value", [0.0, 0.0005, -1, float("nan")])
def test_the_live_late_margin_is_a_duration(value):
    with pytest.raises(ValueError, match="late_margin_s"):
        live.live_settings({"late_margin_s": value})


# The real glamour-eval, driven by the coordinator as on the live hosts, with
# both hosts this machine.

EVAL = os.path.join(HERE, "bin", "glamour-eval")


class LocalHost(vp.RemoteHost):
    """This machine as a host: commands run as processes, and the Linux tools
    macOS lacks (/proc, sha256sum, timeout) are answered here."""

    address = "127.0.0.1"

    def __init__(self, home):
        self.home, self.procs, self.on_client = str(home), {}, lambda: None

    def run(self, argv, timeout):
        if argv[:2] == ["sh", "-c"]:
            if argv[2] == co.HOME_CMD:
                return vp.CommandResult(0, f"{self.home}\n{os.getuid()}\n{os.path.realpath(self.home)}\n", "")
            out = ""
            for p in argv[4:]:
                if argv[2] == co.DIRS_CMD and not os.path.exists(p):
                    os.mkdir(p, 0o700)
                st = os.lstat(p)
                out += f"{'directory' if os.path.isdir(p) else 'other'}|{st.st_uid}|{st.st_mode & 0o7777:o}\n"
            return vp.CommandResult(0, out, "")
        if argv[0] == "sha256sum":
            if not os.path.exists(argv[1]):
                return vp.CommandResult(1, "", "no such file")
            return vp.CommandResult(0, middlebox.sha256_file(argv[1]) + "  " + argv[1], "")
        if argv[0] == "cat" and argv[1].startswith("/proc/"):
            p = self.procs[argv[1].split("/")[2]]
            return vp.CommandResult(0, "\0".join(p.args), "") if p.poll() is None else vp.CommandResult(1, "", "")
        if argv[1:2] == ["client"]:
            self.on_client()
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return vp.CommandResult(p.returncode, p.stdout, p.stderr)

    def put(self, path, data, mode=0o600, **kw):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)

    def read(self, path, timeout=60.0):
        if not os.path.exists(path):
            return b""
        with open(path, "rb") as f:
            return f.read()

    def spawn(self, argv, stdout_path):
        assert argv[0] == "timeout"
        with open(stdout_path, "wb") as f:
            p = subprocess.Popen(argv[2:], stdout=f, stderr=f)
        self.procs[str(p.pid)] = p
        return str(p.pid)

    def kill(self, handle, force=False):
        (self.procs[handle].kill if force else self.procs[handle].terminate)()


@pytest.mark.skipif(not os.path.exists(EVAL), reason="run build.sh first, without SKIP_GLAMOUR_EVAL")
def test_the_coordinator_drives_the_real_glamour_eval(tmp_path):
    s = ls(void_retries=0, runs=2, run_timeout_s=10, late_timeout_s=3)
    with open(os.path.join(HERE, "seeds", s.positive_control, "00-builtin-salamander-compat.json")) as f:
        positive = gs.strip_markers(f.read()).encode()
    with open(EVAL, "rb") as f:
        cfg = co.Config("r1", str(tmp_path / "run"), "ru", "blocked.example", 65536, 1500, s, positive, f.read())
    co.approve(cfg.run_dir, 100, 1.0, "tester")
    # Each host has its own home, so a file only the server has isn't there
    # for the client.
    (tmp_path / "server").mkdir(mode=0o700)
    (tmp_path / "vantage").mkdir(mode=0o700)
    server, vantage = LocalHost(tmp_path / "server"), LocalHost(tmp_path / "vantage")
    ports = co.PortTable(str(tmp_path / "ports.json"), s.port_low, s.port_high, s.cooldown("ru"))
    c = co.Coordinator(cfg, server, vp.StandingVantage("ru-primary", "ru", vantage), None, ports)
    c.start()
    h = c._acquire(c.primary)
    for host in (server, vantage):
        c._prepare(host)
    res = c.budget.reserve(20)

    def specs(late, probe, spec=positive, label=co.POSITIVE):
        return c._run_spec(h, "k", label, spec, late, probe, res)

    for spec, label in ((positive, co.POSITIVE), (b'{"shaping":1}', co.CANDIDATE)):
        got = specs(0.2, True, spec, label)
        assert [r["stage"] for r in got["runs"]] == ["done"] * 2, got["runs"]
        assert all(r["late_bytes"] for r in got["runs"])
        # The trace and the arrival log name datagrams alike, so the onset
        # reads: nothing was lost for good.
        assert co.batch_onset(got["runs"], got["arrivals"]) is None and co.arrived_by_port(got["arrivals"])
    # Nothing of a spec's is left on either side.
    for h_ in ("server", "vantage"):
        assert os.listdir(tmp_path / h_ / ".quic-glamour" / "runs" / "r1") == []

    # The server dies under the client: void, not a run the censor blocked.
    vantage.on_client = lambda: [p.kill() for p in server.procs.values()]
    with pytest.raises(vp.RemoteError, match="exited before its runs ended"):
        specs(0.2, False)
    assert all(p.wait(10) is not None for p in server.procs.values())


# The run's harness.

def test_a_live_run_must_use_glamour_eval(live_run, tmp_path):
    for sc in ({"fitness": "live"}, {"fitness": "live", "harness": "glamour-loop"}):
        with pytest.raises(ValueError, match="must use the glamour-eval harness"):
            evaluator.settings_from_dict(sc)
    with pytest.raises(SystemExit, match="must use the glamour-eval harness"):
        make_config.main(["--fitness", "live", "--out", str(tmp_path / "new"), "--approve-runs", "5",
                          "--approve-vps-hours", "1", "--approver", "a"])
    assert not (tmp_path / "new" / "snapshot").exists()
    # And at load, whatever wrote the snapshot.
    path = os.path.join(live_run.dir, "settings.json")
    with open(path) as f:
        s = json.load(f)
    with open(path, "w") as f:
        json.dump({**s, "harness": "glamour-loop"}, f)
    with pytest.raises(snapshot.NoRun, match="must use the glamour-eval harness"):
        snapshot.open_run(live_run.run_dir)
    with pytest.raises(snapshot.NoRun, match="must use the glamour-eval harness"):
        co.from_snapshot(live_run.run_dir)


def test_the_coordinator_deploys_the_frozen_harness(live_run, tmp_path):
    co.approve(live_run.run_dir, 10, 1.0, "tester")
    c = co.from_snapshot(live_run.run_dir, ecs=FakeEcs(Clock()), ssh=lambda *a, **k: FakeHost(a[0], None, "x"))
    assert c.cfg.harness is harnesses.GLAMOUR_EVAL and c.cfg.remote_bin == b"ELF remote"
    with open(live_run.live_file("glamour-eval"), "wb") as f:
        f.write(b"another build")
    with pytest.raises(SystemExit, match="isn't the one its manifest names"):
        co.from_snapshot(live_run.run_dir)


def test_a_passing_control_the_harness_refuses_is_refused(live_run, tmp_path):
    s = live_run.settings
    s.run_dir = str(tmp_path / "other")
    s.live["positive_control"] = "framing-h3-tagged"
    seen = []

    def refuse(st, binary, data, must_pass):
        assert must_pass
        seen.append(json.loads(data))
        return "spec class engine needs a server running the spec"

    with mock.patch.object(evaluator, "why_not_run", refuse), \
            pytest.raises(snapshot.NoRun, match="framing-h3-tagged.*can't run on glamour-eval.*class engine"):
        snapshot.create(s, freeze_images=False)
    assert seen[0]["framing"] and not os.path.exists(tmp_path / "other" / "snapshot")


def test_an_oversized_remote_binary_is_refused(live_run, tmp_path):
    import dataclasses

    s = live_run.settings
    s.run_dir = str(tmp_path / "other")
    small = dataclasses.replace(harnesses.GLAMOUR_EVAL, max_remote_bytes=5)
    with mock.patch.object(evaluator, "why_not_run", return_value=None), \
            mock.patch.dict(harnesses.HARNESSES, {"glamour-eval": small}), \
            pytest.raises(snapshot.NoRun, match="deadlines allow"):
        snapshot.create(s, freeze_images=False)


class _Hung:
    """A search that ignores SIGTERM, as OpenEvolve waiting on a hung pool."""

    def __init__(self, dies_on_kill=True):
        self.pid, self.terminated, self.killed, self.dies = 4242, False, False, dies_on_kill

    def poll(self):
        return -9 if self.killed and self.dies else None

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        if self.killed and self.dies:
            return -9
        raise __import__("subprocess").TimeoutExpired("openevolve", timeout)


def test_a_search_that_ignores_sigterm_is_killed_with_its_group():
    import signal

    s = _Hung()
    killed = []

    def killpg(pid, sig):
        if sig == 0:
            raise ProcessLookupError  # the group has emptied
        killed.append((pid, sig))
        s.killed = True

    run_search.stop_search(s, wait_s=0.01, killpg=killpg)
    assert s.terminated and killed == [(4242, signal.SIGKILL)]


def test_shutdown_and_sweep_run_even_if_the_search_wont_exit(tmp_path):
    calls = []

    def stop(search):
        raise RuntimeError("it won't die")

    with mock.patch.object(co.Client, "call", lambda self, req, timeout: calls.append(req["op"]) or {"ok": True}):
        code = run_search.with_coordinator(str(tmp_path), lambda: _Proc(polls=[None, 0]), popen=lambda argv: _Proc(),
                                           call=lambda argv: calls.append(argv[-2]), sleep=lambda s: None, stop=stop)
    assert code == 0 and calls[-3:] == ["shutdown", "sweep", "report"]


def test_a_resend_is_charged_from_the_originals_window_start(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    t.ecs.skew = -300  # the provider behind: the original's window starts by its clock
    hidden = {}

    def on_run(iid):
        hidden[iid] = t.ecs.instances.pop(iid)
        t.ecs.on_run = None
        t.clock.t += 600  # the call hangs ten minutes before failing
        raise TimeoutError("read timeout")

    t.ecs.on_run = on_run
    t.c.evaluate(CANDIDATE, "h")
    (key,) = [k for k in t.c.budget.state["instances"] if not k.endswith("/resend")]
    e, r = t.c.budget.state["instances"][key], t.c.budget.state["instances"][f"{key}/resend"]
    # The resend may hold the original call's instance, made back then.
    assert r["window_start"] == pytest.approx(e["window_start"]) and r["window_s"] >= e["window_s"] - 1


def test_a_resend_repeats_the_auto_release_first_asked_for(tmp_path):
    t = make(tmp_path, approval=(1000, 10.0), settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    e = t.c.budget.state["instances"][key]
    for k in [k for k in t.c.budget.state["instances"] if k.endswith("/resend")]:
        del t.c.budget.state["instances"][k]  # as if the resend hadn't gone out yet
    t.c.budget.set(key, auto_release=e["auto_release"] + 7200)  # raised since, as an adoption may
    asked = []
    inner = t.ecs.run_instance
    t.ecs.run_instance = lambda region, params, tags, auto, name, token: asked.append(auto) or \
        inner(region, params, tags, auto, name, token)
    down["on"] = False
    t.c._backoff.clear()
    t.c.tick()
    assert asked == [vp.auto_release_str(datetime.fromtimestamp(e["requested_auto"], timezone.utc))]
    r = t.c.budget.state["instances"][f"{key}/resend"]
    assert r["requested_auto"] == e["requested_auto"]


def test_notfound_counts_past_the_auto_release_by_the_providers_clock(tmp_path):
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    (iid, *_) = list(t.ecs.instances)
    key = t.c.budget.key_for(iid)
    t.ecs.instances.pop(iid)  # hidden from by-ID lookups: NotFound
    t.ecs.skew = -900  # the provider 15 minutes behind
    t.clock.t = t.c.budget.state["instances"][key]["auto_release"] + 60  # past it by our clock only
    t.c._backoff.clear()
    t.c.tick()
    assert key in t.c.budget.open_keys()
    t.clock.t += 900
    t.c._backoff.clear()
    t.c.tick()
    assert key not in t.c.budget.open_keys()


def test_a_duplicate_after_a_failed_resend_is_attached_to_the_resend(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    state = {"n": 0}
    inner = t.ecs.run_instance

    def first_creates_then_all_fail(*a, **k):
        state["n"] += 1
        if state["n"] == 1:
            iid = inner(*a, **k)  # created, then the call failed
            raise TimeoutError(f"read timeout after creating {iid}")
        raise TimeoutError("connect timeout")  # the resend: did it go out?

    t.ecs.run_instance = first_creates_then_all_fail
    t.c.evaluate(CANDIDATE, "h")
    (key,) = [k for k in t.c.budget.state["instances"] if not k.endswith("/resend")]
    rkey = f"{key}/resend"
    assert t.c.budget.state["instances"][rkey]["sent"] and not t.c.budget.state["instances"][rkey]["instance_id"]
    t.c.sweep(vp.sweep_tags("r1"))  # finds i-1: the original's
    assert t.c.budget.key_for("i-1") == key
    # The resend did create one after all: attached to it, not charged anew.
    t.ecs.instances["i-9"] = {**t.ecs.instances.get("i-1", {}), "region": "cn-hangzhou",
                              "tags": {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1", vp.TAG_TOKEN: key},
                              "polls": 0, "auto": "", "created": "", "token": key}
    t.c.sweep(vp.sweep_tags("r1"))
    assert t.c.budget.key_for("i-9") == rkey and f"{key}/i-9" not in t.c.budget.state["instances"]


# Copilot's round 3 and CodeRabbit on #13.

def test_a_stale_release_never_frees_another_leases_port(tmp_path):  # 4974004688
    clock = Clock()
    p = co.PortTable(str(tmp_path / "ports.json"), 20000, 20001, 10, clock=clock, sleep=clock.sleep)
    a = p.lease("v1|a|s", 1, hold_s=30, until=clock.t, server="s", owner="A")
    clock.t += 100  # A overruns its hold; B leases the port under another key
    b = p.lease("v2|b|s", 1, hold_s=300, until=clock.t, server="s", owner="B")
    assert a == b
    p.release("v1|a|s", a, server="s", owner="A")  # A's late release
    with pytest.raises(co.NoPorts):
        p.lease("v3|c|s", 1, hold_s=30, until=clock.t, server="s", owner="C")
    p.release("v2|b|s", b, server="s", owner="B")
    assert p.lease("v3|c|s", 1, hold_s=30, until=clock.t, server="s", owner="C") == b


def test_a_port_is_held_for_the_servers_whole_lifetime(tmp_path):  # 4974004770, 4974023499
    t = make(tmp_path)
    holds, lifetimes = [], []
    real_lease, real_spawn = t.c.ports.lease, t.server.spawn
    t.c.ports.lease = lambda *a, **k: holds.append(k["hold_s"]) or real_lease(*a, **k)
    t.server.spawn = lambda argv, out: lifetimes.append(int(argv[1].rstrip("s"))) or real_spawn(argv, out)
    t.c.evaluate(CANDIDATE, "h")
    assert holds and all(h >= l + co.STARTUP_S + co.SPAWN_S for h, l in zip(holds, lifetimes))


def test_a_server_not_confirmed_stopped_keeps_its_ports_held(tmp_path):  # 4974023499
    t = make(tmp_path, settings=ls(void_retries=0))
    t.server.kill = lambda handle, force=False: None  # neither signal takes
    t.c.evaluate(CANDIDATE, "h")
    table = json.load(open(t.c.ports.path))
    active = table[f"active|{t.server.address}"]
    assert active and all(isinstance(e, dict) and e["until"] > t.clock() for e in active.values())
    # And they stay tracked, for a restart to stop.
    assert json.load(open(t.c._servers_path))


def test_a_failed_registration_still_stops_the_server(tmp_path):  # 4974004785
    t = make(tmp_path, settings=ls(void_retries=0))
    real = t.c._track_server

    def broken(handle, info):
        if info is not None:
            raise OSError("disk full")
        return real(handle, info)

    t.c._track_server = broken
    with pytest.raises(OSError):
        t.c.evaluate(CANDIDATE, "h")
    assert t.world.servers and not any(s["live"] for s in t.world.servers.values())


def test_each_dispatch_rechecks_the_client(tmp_path):  # 4974004760
    t = make(tmp_path)
    alive = {"on": True}
    real = t.world.policy

    def gone_after_the_first(spec):
        alive["on"] = False  # the client disconnects during the first run
        return real(spec)

    t.world.policy = gone_after_the_first
    out = t.c.evaluate(CANDIDATE, "h", waiting=lambda: alive["on"])
    assert "stopped waiting" in out["void"] and len(t.world.clients) == 1


class OnsetLock(AdvancingLock):
    """A lock whose holder before us measured a much longer onset."""

    def __init__(self, clock, coordinator):
        super().__init__(clock, 0)
        self.c = coordinator

    def __enter__(self):
        super().__enter__()
        self.c.onsets.add("cn-primary", 2000.0)


def test_the_batch_estimate_is_recomputed_under_the_lock(tmp_path):  # 4974004747
    t = make(tmp_path)
    t.c._vp_locks["cn-primary"] = OnsetLock(t.clock, t.c)
    late = t.c.onsets.largest("cn-primary") + t.c.cfg.ls.late_margin_s
    out = t.c.evaluate(CANDIDATE, "h", deadline=t.clock() + t.c._batch_need(t.c.primary, late) + 60)
    assert "deadline passed while waiting" in out["void"] and t.world.clients == []


def test_the_failing_control_waits_out_its_probes(tmp_path):  # 4974023563
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    neg = t.world.clients[0]
    assert "--probe" in neg
    late_ms = int(neg[neg.index("--late-after") + 1].rstrip("ms"))
    assert late_ms >= (co.PROBE_S + t.c.cfg.ls.late_margin_s) * 1000


def test_an_unsent_resend_is_refunded(tmp_path):  # 4974004704
    t = make(tmp_path, settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    rkey = f"{key}/resend"
    t.c.budget.set(rkey, sent=False)  # a crash between its charge and its marker
    assert t.c._resolve(rkey) and t.c.budget.charge_s(rkey) == 0


def test_resend_recovery_is_claimed_once(tmp_path):  # 4974004717
    t = make(tmp_path, approval=(1000, 10.0), settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    for k in [k for k in t.c.budget.state["instances"] if k.endswith("/resend")]:
        del t.c.budget.state["instances"][k]
    calls = []
    gate = threading.Barrier(2)
    real = t.c.primary.recover

    def slow(*a, **k):
        calls.append(a)
        __import__("time").sleep(0.2)
        return real(*a, **k)

    t.c.primary.recover = slow
    real_now = t.c.primary.server_now
    first_two = [0]

    def together():
        # The two resolvers read the clock at once, then race for the claim.
        first_two[0] += 1
        if first_two[0] <= 2:
            gate.wait(2)
        return real_now()

    t.c.primary.server_now = together
    down["on"] = False
    errors = []

    def run():
        try:
            t.c._resolve(key)
        except BaseException as e:
            errors.append(e)

    ths = [threading.Thread(target=run) for _ in range(2)]
    for th in ths:
        th.start()
    for th in ths:
        th.join(10)
    assert not errors and not any(th.is_alive() for th in ths) and len(calls) == 1


def test_a_known_resend_instance_is_deleted_past_its_release(tmp_path):  # 4974004725
    t = make(tmp_path, settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    rkey = f"{key}/resend"
    iid = FakeEcs.run_instance(t.ecs, "cn-hangzhou", {}, {vp.TAG_TOKEN: key}, "", "x", "dup")
    t.c.budget.created(rkey, iid)
    t.ecs.undeletable = {iid}
    t.clock.t = t.c.budget.state["instances"][rkey]["auto_release"] + 10
    assert not t.c._resolve(rkey)  # not spent: its instance may still run
    t.ecs.undeletable = set()
    assert t.c._resolve(rkey) and iid not in t.ecs.instances


def test_in_flight_is_cleared_when_failure_handling_raises(tmp_path):  # 4974004732
    t = make(tmp_path, settings=ls(void_retries=0))
    broken_ssh(t)
    t.c._resolve = lambda *a, **k: (_ for _ in ()).throw(OSError("ledger write failed"))
    with pytest.raises(OSError):
        t.c.evaluate(CANDIDATE, "h")
    assert t.c._inflight == set()


def test_make_config_refuses_a_bad_approval_before_the_snapshot(tmp_path):  # 4974004801
    with pytest.raises(SystemExit, match="1000"):
        make_config.live_approval(SimpleNamespace(approve_runs=10, approve_vps_hours=1001.0, approver="op",
                                                  out=str(tmp_path / "run")))
    assert not (tmp_path / "run").exists()


def test_an_incomplete_ping_reply_is_retried(tmp_path):  # 4974004808
    replies = iter([ValueError("Expecting value"), {"ok": False}, {"ok": True}, {"ok": True}, {"ok": True}])

    def call(self, req, timeout):
        if req["op"] != "ping":
            return {"ok": True}
        r = next(replies)
        if isinstance(r, Exception):
            raise r
        return r

    with mock.patch.object(co.Client, "call", call):
        code = run_search.with_coordinator(str(tmp_path), lambda: _Proc(polls=[0]), popen=lambda argv: _Proc(),
                                           call=lambda argv: 0, sleep=lambda s: None)
    assert code == 0


def test_a_failed_shutdown_request_sends_sigterm_first():  # 4974004816
    events = []

    class P:
        def poll(self):
            return None

        def terminate(self):
            events.append("term")

        def kill(self):
            events.append("kill")

        def wait(self, timeout=None):
            events.append("wait")
            return 0

    class C:
        def call(self, req, timeout):
            raise OSError("socket gone")

    run_search.stop_coordinator(P(), C(), grace_s=1)
    assert events == ["term", "wait"]


def test_a_failed_cleanup_is_reported(tmp_path):  # 4974004826
    with mock.patch.object(co.Client, "call", lambda self, req, timeout: {"ok": True}):
        code = run_search.with_coordinator(str(tmp_path), lambda: _Proc(polls=[0]), popen=lambda argv: _Proc(),
                                           call=lambda argv: 3 if argv[-2] == "sweep" else 0, sleep=lambda s: None)
    assert code == 3


def test_ssh_commands_have_one_overall_deadline():  # 4974004856
    import time as _time

    class Chatty(FakeChannel):
        def recv_ready(self):
            return True

        def recv(self, n):
            _time.sleep(0.01)
            return b"."

        def exit_status_ready(self):
            return False

    chans = []
    h = vp.SSHHost("203.0.113.5", "root", "/k", host_key="ssh-ed25519 AAAAPinned",
                   client_factory=fake_ssh_client([], channel=lambda: chans.append(Chatty()) or chans[-1]))
    start = _time.monotonic()
    with pytest.raises(vp.RemoteError, match="no exit within"):
        h.run(["yes"], 0.3)
    assert _time.monotonic() - start < 2 and chans[0].closed


def test_release_times_are_whole_minutes_and_keep_the_floor(tmp_path):  # 4974004863
    t = make(tmp_path)
    t.clock.t = 1_000_058.0  # 58 s into a minute
    rb = t.c._release_by(t.c.primary)
    assert rb % 60 == 0 and rb - t.clock() >= vp.MIN_AUTO_RELEASE.total_seconds()
    utc = lambda: datetime.fromtimestamp(t.clock(), timezone.utc)  # noqa: E731
    v = vp.AlibabaVantage("x", {k: "x" for k in vp.AlibabaVantage.REQUIRED}, t.ecs, None, clock=t.clock,
                          sleep=t.clock.sleep, utcnow=utc)
    # 31 minutes and 5 s ahead, which ECS keeps as 30 minutes and some.
    with pytest.raises(ValueError, match="auto-release"):
        v.acquire({}, datetime.fromtimestamp(t.clock() + 31 * 60 + 5, timezone.utc))


def test_a_failing_created_callback_still_deletes(tmp_path):  # 4974004873
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    ecs = FakeEcs(clock, polls=0)
    v = vp.AlibabaVantage("x", {k: "x" for k in vp.AlibabaVantage.REQUIRED}, ecs,
                          lambda ip, k, tf: FakeHost(ip, None, "v"), clock=clock, sleep=clock.sleep, utcnow=utc)
    with pytest.raises(vp.ProvisionError) as e:
        v.acquire({}, datetime.fromtimestamp(clock() + 7200, timezone.utc),
                  created=lambda iid: (_ for _ in ()).throw(OSError("ledger write failed")))
    assert e.value.deleted and ecs.instances == {}


def test_an_instance_reporting_no_release_time_once_running_is_unbounded(tmp_path):  # 4974004885
    t = make(tmp_path, approval=(1000, 20.0), settings=ls(void_retries=0))
    t.ecs.report_auto = ""  # Running, with no AutoReleaseTime
    t.ecs.undeletable = {"i-1"}
    t.c.evaluate(CANDIDATE, "h")
    e = next(e for e in t.c.budget.state["instances"].values() if e.get("instance_id") == "i-1")
    assert e["unbounded"] and e["window_s"] >= t.c.teardown_at - e["start"]


def _unverified_provision(tmp_path, how):
    """A provision that fails before any describe returns its
    AutoReleaseTime, its deletion slow to take."""
    t = make(tmp_path, approval=(1000, 20.0), settings=ls(void_retries=0))
    t.ecs.undeletable = {"i-1"}
    if how == "timeout":
        real = t.ecs.describe
        t.ecs.describe = lambda region, ids=None, tags=None: [] if ids else real(region, ids, tags)  # never listed
    elif how == "pending":
        t.ecs.polls = 10 ** 6  # Pending past the provisioning deadline
        t.ecs.report_auto = ""  # with no AutoReleaseTime while Pending
    else:
        t.ecs.describe = lambda region, ids=None, tags=None: (_ for _ in ()).throw(RuntimeError("API down"))
    t.c.evaluate(CANDIDATE, "h")
    return t, next(e for e in t.c.budget.state["instances"].values() if e.get("instance_id") == "i-1")


@pytest.mark.parametrize("how", ["timeout", "pending", "failed lookup"])
def test_a_provision_never_verified_is_charged_through_teardown(tmp_path, how):  # 4993352906
    t, e = _unverified_provision(tmp_path, how)
    assert e["unbounded"] and not e.get("verified") and e["refunded_s"] is None
    assert e["window_s"] == pytest.approx(t.c.teardown_at - e["window_start"] + co.CHARGE_MARGIN_S, abs=1)
    t.c.tick()
    assert t.c.stopped is None  # one slow provision doesn't end the run


def test_a_provision_verified_while_pending_keeps_its_window(tmp_path):  # 4993352906
    t = make(tmp_path, approval=(1000, 20.0), settings=ls(void_retries=0))
    t.ecs.polls = 10 ** 6  # Pending throughout, but reporting the AutoReleaseTime it asked for
    t.ecs.undeletable = {"i-1"}
    t.c.primary.reported_auto = lambda iid: None  # any later lookup of it fails
    t.c.evaluate(CANDIDATE, "h")
    e = next(e for e in t.c.budget.state["instances"].values() if e.get("instance_id") == "i-1")
    assert not e.get("unbounded") and e["verified"] and e["window_s"] <= 2 * 3600 + co.CHARGE_MARGIN_S
    # Verified when it was: a lookup failing later doesn't unbound it.
    t.ecs.describe = lambda region, ids=None, tags=None: (_ for _ in ()).throw(RuntimeError("API down"))
    t.clock.t += 600
    t.c.tick()
    assert not e.get("unbounded") and e["window_s"] <= 2 * 3600 + co.CHARGE_MARGIN_S


def test_an_earlier_release_time_than_asked_is_unbounded_too(tmp_path):  # 4993352906
    t = make(tmp_path, approval=(1000, 20.0), settings=ls(void_retries=0))
    t.ecs.report_auto = "1970-01-01T00:00:00Z"  # not the time it asked for
    t.ecs.undeletable = {"i-1"}
    t.c.evaluate(CANDIDATE, "h")
    e = next(e for e in t.c.budget.state["instances"].values() if e.get("instance_id") == "i-1")
    assert e["unbounded"] and e["refunded_s"] is None


@pytest.mark.parametrize("s, want", [
    ("2026-12-18T01:02Z", 60.0), ("2026-12-18T01:02:03Z", 1.0), ("2026-12-18T01:02:03.5Z", 0.0),
])
def test_creation_times_are_intervals_at_their_precision(s, want):  # 4974004893
    lo, hi = vp.utc_interval(s)
    assert hi - lo == want and lo == vp.parse_utc(s)


def test_a_creation_minute_overlapping_the_resend_isnt_placed(tmp_path):  # 4974004893
    t = make(tmp_path, settings=ls(void_retries=0))

    def created_then_failed(iid):
        t.ecs.on_run = None
        t.clock.t += 20  # the resend comes within the minute its CreationTime covers
        raise TimeoutError("read timeout")

    t.ecs.on_run = created_then_failed
    t.c.evaluate(CANDIDATE, "h")
    (key,) = [k for k in t.c.budget.state["instances"] if not k.endswith("/resend")]
    # It may be the first call's, or the resend's: charged as the resend's,
    # and the original keeps its window.
    assert t.c.budget.state["instances"][f"{key}/resend"]["instance_id"] == "i-1"
    assert t.c.budget.state["instances"][key]["instance_id"] is None and key in t.c.budget.open_keys()


def test_nothing_is_charged_without_the_providers_clock(tmp_path):  # 4974023422
    t = make(tmp_path, settings=ls(void_retries=0))
    t.ecs.server_time = lambda region: None
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and "clock" in out["void"] and t.c.budget.state["instances"] == {} and t.ecs.calls == []


def test_a_resend_needs_the_providers_clock(tmp_path):  # 4974023422
    t = make(tmp_path, settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    rkey = f"{key}/resend"
    for k in [k for k in t.c.budget.state["instances"] if k.endswith("/resend")]:
        del t.c.budget.state["instances"][k]
    t.ecs.server_time = lambda region: None
    down["on"] = False
    assert not t.c._resolve(key) and rkey not in t.c.budget.state["instances"]


def test_an_entry_is_resolved_by_the_vantage_point_it_was_charged_under(tmp_path):  # 4974023473
    t = make(tmp_path)
    t.c.confirm.region = t.c.primary.region = "cn-hangzhou"  # both in one region
    assert t.c._vantage_for({"vantage": "cn-confirm", "region": "cn-hangzhou"}) is t.c.confirm
    assert t.c._vantage_for({"vantage": "cn-primary", "region": "cn-hangzhou"}) is t.c.primary


def test_the_coverage_oracle_rejects_one_charge_for_two_instances(tmp_path):  # 4974004839
    co.approve(str(tmp_path), 10, 10.0, "tester")
    c = TwoClocks()
    b = co.Budget(str(tmp_path), clock=lambda: c.wall, mono=lambda: c.mono)
    b.charge("tok", "v", "r", c.wall + 1000, {}, account="a")
    ecs = SimpleNamespace(life={"i-1": [0, 700, 1e9], "i-2": [0, 700, 1e9]}, token_of={"i-1": "tok", "i-2": "tok"},
                          lived=lambda iid: 700.0, skew=0.0)
    with pytest.raises(AssertionError, match="no charge of its own"):
        assert_covered(b, ecs, lambda: c.wall)
    b.charge("tok/resend", "v", "r", c.wall + 1000, {}, account="a")
    assert_covered(b, ecs, lambda: c.wall)


# Verification of b52c144.

def test_a_closed_resend_is_never_sent(tmp_path):
    t = make(tmp_path, approval=(1000, 10.0), settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    rkey = f"{key}/resend"
    # A crash between the resend's charge and its marker; on restart it was
    # closed at nothing, since it never went out.
    t.c.budget.set(rkey, sent=False)
    assert t.c._resolve(rkey) and t.c.budget.charge_s(rkey) == 0
    attempts = list(t.attempts)
    down["on"] = False
    assert not t.c._resolve(key)
    assert t.attempts == attempts  # the token's one resend is used: no RunInstances


def test_an_unbounded_charge_over_the_limit_blocks_without_stopping(tmp_path):
    t = make(tmp_path, approval=(1000, 4.0), settings=ls(void_retries=0))
    t.ecs.report_auto = ""  # Running with no AutoReleaseTime: unbounded, charged to the teardown deadline
    t.ecs.undeletable = {"i-1"}  # and its deletion slow to take
    t.c.evaluate(CANDIDATE, "h")
    t.c.tick()
    assert t.c.stopped is None and t.c.blocked
    assert t.c.evaluate(CANDIDATE, "h2").get("limit_reached")
    t.ecs.undeletable, t.ecs.report_auto = set(), None
    t.clock.t += 700
    t.c.tick()
    assert t.c.blocked is None and t.c.stopped is None


def test_a_lowered_approval_still_stops(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    t.c.tick()
    co.approve(t.run_dir, 1000, 0.1, "operator", "cut")
    t.c.tick()
    assert t.c.stopped and "lowered" in t.c.stopped


def test_a_server_that_ignores_sigterm_is_killed_and_confirmed(tmp_path):
    t = make(tmp_path)
    t.world.term_exits_after = None  # SIGTERM forwarded and ignored
    t.c.evaluate(CANDIDATE, "h")
    # Each server: SIGTERM, polled, then SIGKILL, and confirmed gone.
    assert t.server.killed and len(t.server.killed) == 2 * len(t.world.servers)
    assert not any(s["live"] for s in t.world.servers.values())
    assert json.load(open(t.c._servers_path)) == {}
    assert not json.load(open(t.c.ports.path)).get(f"active|{t.server.address}")


def test_a_server_exiting_a_moment_after_sigterm_is_confirmed(tmp_path):
    t = make(tmp_path)  # the fake exits after two /proc checks
    t.c.evaluate(CANDIDATE, "h")
    assert len(t.server.killed) == len(t.world.servers)  # no SIGKILL needed
    assert not json.load(open(t.c.ports.path)).get(f"active|{t.server.address}")


def test_port_holds_count_from_the_spawn(tmp_path):
    t = make(tmp_path)
    real_put, real_spawn, real_hold = t.server.put, t.server.spawn, t.c.ports.hold
    spawned, held = [], []

    def slow_put(path, data, mode=0o600, **kw):
        t.clock.t += 20  # a slow upload before the spawn
        return real_put(path, data, mode)

    def spawn(argv, out):
        spawned.append((t.clock(), int(argv[1].rstrip("s"))))
        return real_spawn(argv, out)

    t.server.put, t.server.spawn = slow_put, spawn
    t.c.ports.hold = lambda ports, server, owner, until: held.append(until) or real_hold(ports, server, owner, until)
    t.c.evaluate(CANDIDATE, "h")
    # Two holds per server, one before its spawn and one after, for every
    # server spawned: the one after runs timeout's lifetime from the spawn.
    assert spawned and len(held) == 2 * len(spawned)
    assert all(after >= at + life for after, (at, life) in zip(held[1::2], spawned))
    assert all(before >= at + life for before, (at, life) in zip(held[0::2], spawned))


def test_ssh_input_is_sent_within_the_deadline():
    import time as _time

    class Slow(FakeChannel):
        def send(self, b):
            _time.sleep(0.02)
            return 1  # one byte at a time

    h = vp.SSHHost("203.0.113.5", "root", "/k", host_key="ssh-ed25519 AAAAPinned",
                   client_factory=fake_ssh_client([], channel=lambda: Slow()))
    start = _time.monotonic()
    with pytest.raises(vp.RemoteError, match="input not sent"):
        h._exec("cat > /tmp/x", 0.3, stdin=b"x" * 10_000)
    assert _time.monotonic() - start < 2
    assert vp.put_timeout(12 * 1024 * 1024) > 120 + 60  # a binary gets a larger allowance


@pytest.mark.parametrize("s, want", [("2026-12-18T01:02-00:00", 60.0), ("2026-12-18T01:02:03-00:00", 1.0),
                                     ("2026-12-18T01:02:03+0000", 1.0)])
def test_utc_intervals_with_any_utc_offset(s, want):
    lo, hi = vp.utc_interval(s)
    assert hi - lo == want


@pytest.mark.parametrize("reported, unbounded", [("", True), (None, False)])
def test_a_timeout_after_the_instance_runs_checks_its_release_time(tmp_path, reported, unbounded):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    ecs = FakeEcs(clock, polls=0)
    ecs.no_ip, ecs.report_auto = True, reported  # running, no IP: the wait times out
    v = vp.AlibabaVantage("x", {k: "x" for k in vp.AlibabaVantage.REQUIRED}, ecs,
                          lambda ip, k, tf: FakeHost(ip, None, "v"), provision_timeout_s=30, clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    with pytest.raises(vp.ProvisionError) as e:
        v.acquire({}, datetime.fromtimestamp(clock() + 7200, timezone.utc))
    assert e.value.unbounded is unbounded


def test_put_gives_large_files_a_larger_allowance():
    h = vp.SSHHost("203.0.113.5", "root", "/k", host_key="ssh-ed25519 AAAAPinned",
                   client_factory=fake_ssh_client([]))
    seen = []
    h._exec = lambda cmd, timeout, stdin=None: seen.append(timeout) or vp.CommandResult(0, "", "")
    h.put("/tmp/small", b"x")
    h.put("/tmp/glamour-loop", b"x" * (12 * 1024 * 1024))
    assert seen[0] == pytest.approx(vp.put_timeout(1)) and seen[1] == pytest.approx(vp.put_timeout(12 * 1024 * 1024))
    assert seen[1] > seen[0] + 60


# CodeRabbit's last threads on #13.

def test_an_approval_out_of_bounds_on_disk_refuses_to_load(tmp_path):  # 4974974235
    co.approve(str(tmp_path), 10, 1.0, "op")
    with open(co.approvals_path(str(tmp_path)), "a") as f:
        f.write(json.dumps({"runs": 10, "vps_hours": 1001, "approver": "op"}) + "\n")
    with pytest.raises(co.StateCorrupt, match="1000"):
        co.current_approval(str(tmp_path))
    with pytest.raises(co.StateCorrupt):
        co.Budget(str(tmp_path))


def test_a_valid_zero_hour_approval_loads(tmp_path):
    co.approve(str(tmp_path), 10, 0.0, "op")
    assert co.current_approval(str(tmp_path))["vps_hours"] == 0.0


def test_a_cut_made_during_downtime_stops_the_run(tmp_path):  # 4975911300
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    t.c.tick()  # sees 3.0
    # The coordinator dies; the operator cuts the approval meanwhile.
    co.approve(t.run_dir, 1000, 0.5, "operator", "cut")
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock, sleep=t.clock.sleep,
                        mono=t.clock)
    t.ecs.undeletable = set(t.ecs.instances)  # its instances outstanding
    c2.start()
    c2.tick()
    assert c2.stopped and "lowered" in c2.stopped


def test_blocked_sheds_held_instances_without_stopping(tmp_path):
    t = make(tmp_path, approval=(1000, 4.0), settings=ls(void_retries=0))
    t.c.evaluate(CANDIDATE, "h")
    assert t.c.held
    # An unbounded adoption takes the charges past the limit.
    t.ecs.undeletable = {"i-9"}
    t.ecs.instances["i-9"] = {"region": "cn-hangzhou", "tags": {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"},
                              "polls": 0, "auto": "", "created": "", "token": "x"}
    t.c.sweep(vp.sweep_tags("r1"))
    t.c.tick()
    assert t.c.blocked and t.c.stopped is None and t.c.held == {}


def test_a_lost_spawn_reply_keeps_the_ports_held(tmp_path):  # 4974974276
    t = make(tmp_path, settings=ls(void_retries=0))
    real = t.server.spawn

    def lost_reply(argv, out):
        real(argv, out)  # the listener starts
        raise vp.RemoteError("ssh: connection reset")  # and the reply is lost

    t.server.spawn = lost_reply
    t.c.evaluate(CANDIDATE, "h")
    active = json.load(open(t.c.ports.path)).get(f"active|{t.server.address}")
    assert active and all(e["until"] > t.clock() for e in active.values())


def test_a_failed_upload_frees_the_ports(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    real = t.server.put
    t.server.put = lambda path, data, mode=0o600, **kw: (_ for _ in ()).throw(vp.RemoteError("disk full")) \
        if path.endswith(".json") else real(path, data, mode)
    t.c.evaluate(CANDIDATE, "h")
    assert not json.load(open(t.c.ports.path)).get(f"active|{t.server.address}")


def test_an_already_charged_resend_rechecks_the_approval(tmp_path):  # 4975911313
    t = make(tmp_path, approval=(1000, 10.0), settings=ls(void_retries=0))
    key, down = _no_id_entry(t)
    rkey = f"{key}/resend"
    t.c.budget.set(rkey, sent=False)  # charged, then a crash before the marker
    co.approve(t.run_dir, 1000, 0.5, "operator", "cut")  # and the approval cut meanwhile
    attempts = list(t.attempts)
    down["on"] = False
    assert not t.c._resolve(key)
    assert t.attempts == attempts and not t.c.budget.state["instances"][rkey]["sent"]


def test_admission_counts_the_failing_controls_longer_wait(tmp_path):  # 4974974241
    t = make(tmp_path)
    c = t.c.cfg
    late = t.c.onsets.largest("cn-primary") + c.ls.late_margin_s
    old = 3 * (co.SPEC_OVERHEAD_S + c.k * c.per_run_s(late))
    assert c.batch_s(late) > old
    out = t.c.evaluate(CANDIDATE, "h", deadline=t.clock() + (old + c.batch_s(late)) / 2 + 2 * c.deploy_s())
    assert "void" in out and t.world.clients == []


def test_cleanup_defers_a_second_signal(tmp_path):  # 4974974295
    import signal

    calls = []

    def call(argv):
        calls.append(argv[-2])
        if argv[-2] == "sweep":
            os.kill(os.getpid(), signal.SIGTERM)  # a second signal during cleanup
        return 0

    with mock.patch.object(co.Client, "call", lambda self, req, timeout: {"ok": True}):
        code = run_search.with_coordinator(str(tmp_path), lambda: _Proc(polls=[0]), popen=lambda argv: _Proc(),
                                           call=call, sleep=lambda s: None)
    assert calls == ["sweep", "report"] and code == 128 + signal.SIGTERM


def test_a_stalled_lease_is_not_spawned_on(tmp_path):  # 4975911321
    t = make(tmp_path, settings=ls(void_retries=0))
    real_put = t.server.put
    stolen = []

    def stall(path, data, mode=0o600, **kw):
        real_put(path, data, mode)
        if path.endswith(".json") and not stolen:
            t.clock.t += 10_000  # the coordinator stalls past its hold, and another run takes the ports
            table = json.load(open(t.c.ports.path))
            active = table[f"active|{t.server.address}"]
            for p in list(active):
                stolen.append(p)
                active[p] = {"until": t.clock() + 3600, "owner": "thief"}
            live.write_json(t.c.ports.path, table)

    t.server.put = stall
    spawned = []
    real_spawn = t.server.spawn
    t.server.spawn = lambda argv, out: spawned.append(argv) or real_spawn(argv, out)
    out = t.c.evaluate(CANDIDATE, "h")
    assert stolen and "void" in out and "lease was lost" in out["void"]
    assert all(set(a[a.index("--ports") + 1].split(",")).isdisjoint(stolen) for a in spawned)


def test_hold_reports_a_lost_lease(tmp_path):  # 4975911321
    clock = Clock()
    p = co.PortTable(str(tmp_path / "ports.json"), 20000, 20001, 10, clock=clock, sleep=clock.sleep)
    a = p.lease("k1", 1, hold_s=30, until=clock.t, server="s", owner="A")
    assert p.hold(a, "s", "A", clock.t + 60)
    clock.t += 100
    p.lease("k2", 1, hold_s=300, until=clock.t, server="s", owner="B")
    assert not p.hold(a, "s", "A", clock.t + 60)


def test_stop_checks_are_bounded_by_the_phase(tmp_path):  # 4975911333
    t = make(tmp_path)
    timeouts = []
    real = t.server.run
    t.server.run = lambda argv, timeout: (timeouts.append(timeout) if argv[0] == "cat" else None) or real(argv, timeout)
    t.c._check_alive = lambda *a: None  # its own check, before the stop
    t.c.evaluate(CANDIDATE, "h")
    assert timeouts and max(timeouts) <= co.STOP_WAIT_S + 1e-9


def test_a_zero_byte_send_fails_the_upload():  # 4975911357
    import time as _time

    class Closed(FakeChannel):
        def send(self, b):
            return 0

    h = vp.SSHHost("203.0.113.5", "root", "/k", host_key="ssh-ed25519 AAAAPinned",
                   client_factory=fake_ssh_client([], channel=lambda: Closed()))
    start = _time.monotonic()
    with pytest.raises(vp.RemoteError, match="closed during the upload"):
        h._exec("cat > /tmp/x", 30, stdin=b"x" * 1000)
    assert _time.monotonic() - start < 1


def test_a_bad_release_report_without_an_ip_is_kept(tmp_path):  # 4975911362
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    ecs = FakeEcs(clock, polls=0)
    ecs.no_ip, ecs.report_auto = True, ""  # running, no IP, no AutoReleaseTime
    v = vp.AlibabaVantage("x", {k: "x" for k in vp.AlibabaVantage.REQUIRED}, ecs,
                          lambda ip, k, tf: FakeHost(ip, None, "v"), provision_timeout_s=30, clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    real = ecs.describe
    seen = []

    def describe(region, ids=None, tags=None):
        seen.append(1)
        if len(seen) > 1:
            raise RuntimeError("API down")  # every lookup after the first fails
        return real(region, ids, tags)

    ecs.describe = describe
    with pytest.raises(vp.ProvisionError) as e:
        v.acquire({}, datetime.fromtimestamp(clock() + 7200, timezone.utc))
    assert e.value.unbounded


def test_an_instance_running_only_after_the_timeout_is_checked(tmp_path):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    # Pending for every lookup of the 30-second wait (one a second), then
    # Running with no AutoReleaseTime for the lookup after the timeout.
    ecs = FakeEcs(clock, polls=31)
    ecs.report_auto = ""
    v = vp.AlibabaVantage("x", {k: "x" for k in vp.AlibabaVantage.REQUIRED}, ecs,
                          lambda ip, k, tf: FakeHost(ip, None, "v"), provision_timeout_s=30, poll_s=1, clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    ecs.no_ip = True
    with pytest.raises(vp.ProvisionError) as e:
        v.acquire({}, datetime.fromtimestamp(clock() + 7200, timezone.utc))
    assert e.value.unbounded


# Review of fe3c6c5.

def test_shutdown_never_resends_runinstances(tmp_path):
    # An entry with no ID whose resend didn't fit; the approval is raised, so
    # it would fit now, but the coordinator is shutting down.
    t = make(tmp_path, approval=(1000, 1.0), settings=ls(void_retries=0), one_vantage=True)
    key, down = _no_id_entry(t)
    rkey = f"{key}/resend"
    assert rkey not in t.c.budget.state["instances"]
    down["on"] = False
    co.approve(t.run_dir, 1000, 5.0, "op")
    attempts = list(t.attempts)
    left = t.c.shutdown("the run ended", wait_s=0)
    assert t.attempts == attempts and key in left and rkey not in t.c.budget.state["instances"]
    # And no tick resends while stopped.
    t.clock.t += 700
    t.c.tick()
    assert t.attempts == attempts


def test_a_cut_approval_stays_stopped_across_a_restart(tmp_path):
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    t.c.tick()
    t.ecs.undeletable = set(t.ecs.instances)  # its instances outstanding: over the cut
    co.approve(t.run_dir, 1000, 1.5, "operator", "cut")
    t.c.tick()
    assert t.c.stopped and "lowered" in t.c.stopped

    def restart():
        c = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock,
                           sleep=t.clock.sleep, mono=t.clock)
        c.start()
        return c

    c2 = restart()
    assert c2.stopped and "lowered" in c2.stopped
    # The deletions resolve, and what is left would fit a new instance: still
    # nothing is provisioned.
    t.ecs.undeletable = set()
    t.clock.t += 700
    c2.tick()
    assert c2.budget.open_keys() == [] and c2.budget.left_s() > 2 * vp.MIN_AUTO_RELEASE.total_seconds()
    n = t.ecs.n
    assert c2.evaluate(CANDIDATE, "h2").get("limit_reached") and t.ecs.n == n
    # A new approval lifts it, from the next start.
    co.approve(t.run_dir, 1000, 1.5, "operator", "resume")
    assert restart().stopped is None


def test_a_lease_lost_during_the_spawn_stops_its_server(tmp_path):
    t = make(tmp_path, settings=ls(void_retries=0))
    real = t.server.spawn
    stolen = {}

    def stall(argv, out):
        h = real(argv, out)
        if not stolen:
            t.clock.t += 10_000  # the spawn stalls past the hold, and another run takes the ports
            table = json.load(open(t.c.ports.path))
            active = table[f"active|{t.server.address}"]
            for p in list(active):
                active[p] = stolen[p] = {"until": t.clock() + 3600, "owner": "thief"}
            live.write_json(t.c.ports.path, table)
            stolen["handle"] = h
        return h

    t.server.spawn = stall
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and "lease was lost" in out["void"]
    assert not t.world.servers[stolen.pop("handle")]["live"] and t.world.clients == []
    active = json.load(open(t.c.ports.path))[f"active|{t.server.address}"]
    assert all(active[p] == e for p, e in stolen.items())  # the thief's holds stand


def _signal_during_cleanup(tmp_path, at, sigs):
    calls = []

    def call(argv):
        calls.append(argv[-2])
        if argv[-2] in at:
            os.kill(os.getpid(), sigs[at.index(argv[-2])])
        return 0

    with mock.patch.object(co.Client, "call", lambda self, req, timeout: {"ok": True}):
        try:
            code = run_search.with_coordinator(str(tmp_path), lambda: _Proc(polls=[0]), popen=lambda argv: _Proc(),
                                               call=call, sleep=lambda s: None)
        except KeyboardInterrupt:
            pytest.fail(f"a SIGINT during cleanup wasn't deferred (calls {calls})")
    return code, calls


def test_a_cleanup_signal_sets_the_status_and_the_first_stands(tmp_path):
    import signal

    code, calls = _signal_during_cleanup(tmp_path, ["sweep"], [signal.SIGTERM])
    assert calls == ["sweep", "report"] and code == 143
    code, calls = _signal_during_cleanup(tmp_path, ["sweep", "report"], [signal.SIGTERM, signal.SIGHUP])
    assert calls == ["sweep", "report"] and code == 143


def test_sigint_during_cleanup_is_deferred(tmp_path):
    import signal

    before = signal.getsignal(signal.SIGINT)
    code, calls = _signal_during_cleanup(tmp_path, ["sweep", "report"], [signal.SIGINT, signal.SIGTERM])
    assert calls == ["sweep", "report"] and code == 128 + signal.SIGINT
    assert signal.getsignal(signal.SIGINT) == before


def test_a_later_release_time_reported_while_pending_is_unbounded(tmp_path):
    clock = Clock()
    utc = lambda: datetime.fromtimestamp(clock(), timezone.utc)  # noqa: E731
    # Pending through the whole wait, with a later AutoReleaseTime; every
    # lookup after the wait's fails.
    ecs = FakeEcs(clock, polls=10 ** 6)
    ecs.report_auto = "2999-01-01T00:00:00Z"
    v = vp.AlibabaVantage("x", {k: "x" for k in vp.AlibabaVantage.REQUIRED}, ecs,
                          lambda ip, k, tf: FakeHost(ip, None, "v"), provision_timeout_s=30, poll_s=1, clock=clock,
                          sleep=clock.sleep, utcnow=utc)
    real = ecs.describe
    seen = []

    def describe(region, ids=None, tags=None):
        seen.append(1)
        if len(seen) > 1:
            raise RuntimeError("API down")
        return real(region, ids, tags)

    ecs.describe = describe
    with pytest.raises(vp.ProvisionError) as e:
        v.acquire({}, datetime.fromtimestamp(clock() + 7200, timezone.utc))
    assert e.value.unbounded


def test_a_cut_made_during_downtime_holds_though_startup_refunds_under_it(tmp_path):  # 4981595268
    t = make(tmp_path, approval=(1000, 3.0))
    t.c.evaluate(CANDIDATE, "h")
    t.c.tick()  # sees 3.0
    # The coordinator dies holding both instances, their whole windows
    # charged; the operator cuts the approval below that meanwhile.
    assert t.c.budget.vps_hours() > 2.5
    co.approve(t.run_dir, 1000, 2.5, "operator", "cut")
    t.clock.t += 300

    def restart():
        c = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock,
                           sleep=t.clock.sleep, mono=t.clock)
        c.start()
        return c

    c2 = restart()
    # Startup's resolution deleted both and refunded them to their
    # lifetimes, well under the new limit: still a cut, and a stop.
    assert c2.budget.open_keys() == [] and t.ecs.instances == {}
    assert c2.budget.left_s() > 2 * vp.MIN_AUTO_RELEASE.total_seconds()
    assert c2.stopped and "lowered" in c2.stopped
    c2.tick()
    n = t.ecs.n
    assert c2.evaluate(CANDIDATE, "h2").get("limit_reached") and t.ecs.n == n
    assert restart().stopped and "lowered" in restart().stopped


def test_a_stopped_standing_only_run_dispatches_nothing(tmp_path):  # 4981595393
    # Stopped at the teardown deadline by a tick: refused at admission.
    t = make(tmp_path / "a", country="ru", one_vantage=True, settings=ls(teardown_after_h=1))
    t.c.evaluate(CANDIDATE, "h")
    n = len(t.world.clients)
    assert n > 0
    t.clock.t = t.c.teardown_at
    t.c.tick()
    assert "teardown" in t.c.stopped
    out = t.c.evaluate(CANDIDATE, "h2")
    assert out.get("limit_reached") and "used up" in out["void"] and len(t.world.clients) == n
    # Past the deadline with no tick yet: the standing host isn't acquired.
    t = make(tmp_path / "b", country="ru", one_vantage=True, settings=ls(teardown_after_h=1))
    t.clock.t = t.c.teardown_at + 1
    assert t.c.evaluate(CANDIDATE, "h").get("limit_reached") and t.world.clients == []
    assert "teardown" in t.c.stopped
    # Stopped mid-evaluation: the confirmation's standing host isn't used.
    t = make(tmp_path / "c", country="ru", settings=ls(void_retries=0))
    policy = t.world.policy

    def stop_during_the_candidate(spec):
        if spec == CANDIDATE and t.c.stopped is None:
            t.c.halt("stopped by its operator")
        return policy(spec)

    t.world.policy = stop_during_the_candidate
    confirm_cmds = []
    real_confirm = t.c.confirm.host.run
    t.c.confirm.host.run = lambda argv, timeout: confirm_cmds.append(argv) or real_confirm(argv, timeout)
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and "confirmation" in out["void"]
    assert confirm_cmds == []  # never even acquired
    # Stopped while the standing host was being acquired: given back unused.
    t = make(tmp_path / "d", country="ru", one_vantage=True)
    real = t.c.primary.host.run

    def stop_on_acquire(argv, timeout):
        if argv == ["true"]:
            t.c.halt("stopped by its operator")
        return real(argv, timeout)

    t.c.primary.host.run = stop_on_acquire
    out = t.c.evaluate(CANDIDATE, "h")
    assert out.get("limit_reached") and t.world.clients == [] and t.c.held == {}


def _leftover(t, token, run="r1"):
    at = datetime.fromtimestamp(t.clock() + 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: run}, at, "x", token)


@pytest.mark.parametrize("all_runs", [False, True])
def test_the_sweep_command_fails_while_anything_is_unresolved(tmp_path, capsys, all_runs):  # 4981595468
    t = make(tmp_path)
    argv = ["sweep", t.run_dir] + (["--all-runs"] if all_runs else [])
    scoped = t.ecs.describe  # DescribeInstances answers for its own region only
    t.ecs.describe = lambda region, ids=None, tags=None: [
        i for i in scoped(region, ids, tags) if t.ecs.instances[i.id]["region"] == region]

    def sweep():
        with mock.patch.object(co, "for_cleanup", lambda run_dir: t.c):
            code = co.main(argv)
        return code, json.loads(capsys.readouterr().out)

    # Found and deleted: success.
    ok = _leftover(t, "a")
    code, out = sweep()
    assert code == 0 and out["deleted"] == [ok] and out["unresolved"] == [] and out["errors"] == []
    # Found, and its deletion refused: unresolved, apart from the deleted.
    stuck, gone = _leftover(t, "b"), _leftover(t, "c")
    t.ecs.undeletable = {stuck}
    code, out = sweep()
    assert code == 1 and out["unresolved"] == [stuck] and out["deleted"] == [gone]
    t.ecs.undeletable = set()
    assert sweep()[0] == 0
    # A vantage point that can't be searched.
    real = t.ecs.describe
    t.ecs.describe = lambda region, ids=None, tags=None: (_ for _ in ()).throw(RuntimeError("API down")) \
        if tags else real(region, ids, tags)
    code, out = sweep()
    assert code == 1 and len(out["errors"]) == 2 and out["unresolved"] == []


def test_run_search_reports_a_failed_sweep(tmp_path):  # 4981595468
    t = make(tmp_path)

    def run(undeletable):
        _leftover(t, f"t-{undeletable}")
        t.ecs.undeletable = set(t.ecs.instances) if undeletable else set()
        calls = []

        def call(argv):
            calls.append(argv[-2])
            return co.main(argv[-2:]) if argv[-2] == "sweep" else 0

        with mock.patch.object(co.Client, "call", lambda self, req, timeout: {"ok": True}), \
                mock.patch.object(co, "for_cleanup", lambda run_dir: t.c):
            code = run_search.with_coordinator(t.run_dir, lambda: _Proc(polls=[0]), popen=lambda argv: _Proc(),
                                               call=call, sleep=lambda s: None)
        return code, calls

    assert run(False) == (0, ["sweep", "report"])
    assert run(True) == (1, ["sweep", "report"])


def test_ssh_deadline_bounds_connect_and_sends():  # 4981595543
    import socket

    clock = Clock(0.0)

    class Stalls(FakeChannel):
        """Its first send takes 15 s; the next stalls until the channel's
        timeout."""

        def send(self, b):
            self.sends = getattr(self, "sends", 0) + 1
            if self.sends == 1:
                clock.t += 15
                return len(b)
            clock.t += self.timeout
            raise socket.timeout("the window never opened")

    def host(connect_s, ch, seen):
        class Client:
            def connect(self, addr, **kw):
                seen.update(kw)
                clock.t += connect_s

            def get_transport(self):
                return SimpleNamespace(get_remote_server_key=lambda: _Key("ssh-ed25519 AAAAPinned"))

            def exec_command(self, cmd, timeout):
                seen.setdefault("exec", []).append(cmd)
                ch.settimeout(timeout)  # as paramiko does
                s = SimpleNamespace(channel=ch)
                return s, s, s

            def close(self):
                pass

        return vp.SSHHost("203.0.113.5", "root", "/k", host_key="ssh-ed25519 AAAAPinned", client_factory=Client,
                          clock=clock)

    # A slow connect: bounded by the budget, and nothing starts after it.
    seen = {}
    with pytest.raises(vp.RemoteError, match="not started"):
        host(12, FakeChannel(), seen).run(["true"], 10)
    assert seen["timeout"] <= 10 and seen["banner_timeout"] <= 10 and seen["auth_timeout"] <= 10
    assert "exec" not in seen
    # A slow send: each blocking send gets what is left of the budget.
    seen, start = {}, clock()
    data = b"x" * 40000
    with pytest.raises(vp.RemoteError):
        host(100, Stalls(), seen).put("/tmp/qg/x", data)
    assert clock() - start <= vp.put_timeout(len(data)) + 1e-6


def _ledger(tmp_path, **over):
    run_dir = str(tmp_path / "run")
    co.approve(run_dir, 100, 1.0, "tester")
    entry = {"vantage": "cn-primary", "region": "cn-hangzhou", "instance_id": "i-1", "start": 1000.0,
             "window_start": 990.0, "window_s": 3600.0, "refunded_s": None, "auto_release": 4600.0,
             "requested_auto": 4600.0, "provider_created": None}
    state = {"runs_used": 3, "instances": {"k": entry}, "limit_reached": [], "teardown_at": 50000.0, "stops": [],
             "approval_seen": 1.0}
    for f, v in over.items():
        if f.startswith("k."):
            entry[f[2:]] = v
        else:
            state[f] = v
    os.makedirs(os.path.join(run_dir, "live"), exist_ok=True)
    with open(os.path.join(run_dir, "live", "ledger.json"), "w") as f:
        f.write(json.dumps(state))  # NaN and Infinity as Python's json writes them
    return run_dir


@pytest.mark.parametrize("field,value", [
    ("runs_used", float("nan")), ("runs_used", float("inf")), ("runs_used", True), ("runs_used", 2.5),
    ("runs_used", -1), ("teardown_at", float("nan")), ("teardown_at", float("inf")), ("teardown_at", True),
    ("approval_seen", float("nan")), ("approval_seen", float("-inf")), ("approval_seen", False),
    ("k.window_s", float("nan")), ("k.window_s", True), ("k.refunded_s", float("inf")), ("k.refunded_s", True),
    ("k.start", float("nan")), ("k.start", None), ("k.window_start", float("inf")), ("k.auto_release", True),
    ("k.requested_auto", float("nan")), ("k.provider_created", float("-inf")),
    ("cut", {"why": "x", "approval": {"runs": 100, "vps_hours": float("nan"), "approver": "op"}}),
    ("cut", {"why": "x", "approval": {"runs": 100, "vps_hours": True, "approver": "op"}}),
])
def test_a_ledger_with_a_non_finite_or_bool_number_is_refused(tmp_path, field, value):  # 4986059315
    assert co.Budget(_ledger(tmp_path / "ok")).state["runs_used"] == 3
    with pytest.raises(co.StateCorrupt):
        co.Budget(_ledger(tmp_path / "bad", **{field: value}))


def test_a_bool_approval_is_refused(tmp_path):  # 4986059315
    with pytest.raises(ValueError):
        co.check_approval(10, True, "op")


def test_extend_and_adopt_charge_from_the_window_start(tmp_path):  # 4986059337
    clock = Clock()
    co.approve(str(tmp_path), 100, 10.0, "tester")
    b = co.Budget(str(tmp_path), clock, clock)
    now = clock()
    # The provider's clock is 600 s behind ours: the window starts there.
    b.charge("k", "cn-primary", "cn-hangzhou", now + 3600, {}, provider_now=now - 600, account="a")
    e = b.state["instances"]["k"]
    assert e["start"] == now and e["window_start"] == now - 600
    b.extend("k", now + 7200)
    assert e["window_s"] == pytest.approx(7200 + 600 + co.CHARGE_MARGIN_S)
    # A legacy entry, with no window_start, from its start.
    b.charge("old", "cn-primary", "cn-hangzhou", now + 3600, {}, account="a")
    del b.state["instances"]["old"]["window_start"]
    b.extend("old", now + 7200)
    assert b.state["instances"]["old"]["window_s"] == pytest.approx(7200 + co.CHARGE_MARGIN_S)
    # Adopted: from the earlier of the window's start and the creation.
    b.adopt("k", "cn-primary", "cn-hangzhou", "i-1", now - 300, now + 9000)
    assert e["window_s"] == pytest.approx(9000 + 600 + co.CHARGE_MARGIN_S)
    b.adopt("k", "cn-primary", "cn-hangzhou", "i-1", now - 900, now + 9000)
    assert e["window_s"] == pytest.approx(9000 + 900 + co.CHARGE_MARGIN_S)


def test_a_cut_before_the_first_tick_is_still_a_cut(tmp_path):  # 4986059354
    t = make(tmp_path, approval=(1000, 3.0))
    assert t.c.budget.state["approval_seen"] == 3.0  # saved by start(), before any tick
    t.c.evaluate(CANDIDATE, "h")
    assert t.c.budget.vps_hours() > 2.5
    # The coordinator dies before its first tick; the approval is cut.
    co.approve(t.run_dir, 1000, 2.5, "operator", "cut")
    c2 = co.Coordinator(t.c.cfg, t.server, t.c.primary, t.c.confirm, t.c.ports, clock=t.clock,
                        sleep=t.clock.sleep, mono=t.clock)
    c2.start()
    assert c2.stopped and "lowered" in c2.stopped
    n = t.ecs.n
    assert c2.evaluate(CANDIDATE, "h2").get("limit_reached") and t.ecs.n == n


@pytest.mark.parametrize("how", ["stopped", "deadline", "released"])
def test_nothing_is_dispatched_after_a_stop_during_a_control(tmp_path, how):  # 4986059363
    t = make(tmp_path, country="ru", one_vantage=True, settings=ls(void_retries=0))
    policy = t.world.policy

    def during_the_control(spec):
        if spec == co.EMPTY_SPEC:
            if how == "stopped":
                t.c.stopped = "stopped by its operator"  # the holder not yet detached
            elif how == "deadline":
                t.clock.t = t.c.teardown_at + 1  # no tick yet
            else:
                with t.c._lock:
                    t.c._detach("ru-primary")
        return policy(spec)

    t.world.policy = during_the_control
    used = t.c.budget.state["runs_used"]
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and len(t.world.clients) == 1  # the control alone
    assert t.c.budget.state["runs_used"] == used + 3
    if how != "released":
        assert out.get("limit_reached")


def test_corrupt_approvals_mid_run_stop_it_and_release_everything(tmp_path, monkeypatch):  # 4988948733
    monkeypatch.setattr(co.tempfile, "gettempdir", lambda: "/tmp")
    t = make(tmp_path)
    t.c.evaluate(CANDIDATE, "h")
    assert len(t.ecs.instances) == 2 and t.c.held
    srv = co.Server(t.c, co.socket_path(t.run_dir), tick_s=0.05)
    got = []
    th = threading.Thread(target=lambda: got.append(srv.serve()), daemon=True)
    try:
        with open(co.approvals_path(t.run_dir), "a") as f:
            f.write("not json\n")
        th.start()
        th.join(10)
        assert not th.is_alive() and got == [co.EXIT_FATAL]
    finally:
        srv.server_close()
    assert t.ecs.instances == {} and t.c.held == {} and t.c.budget.open_keys() == []
    assert "can't be read" in t.c.stopped
    assert "can't be read" in json.load(open(t.c.budget.path))["stops"][-1]["why"]


def test_a_corrupt_state_seen_by_a_request_stops_the_server_too(tmp_path, monkeypatch):  # 4988948733
    monkeypatch.setattr(co.tempfile, "gettempdir", lambda: "/tmp")
    t = make(tmp_path)
    path = co.socket_path(t.run_dir)
    srv = co.Server(t.c, path, tick_s=3600)
    got = []
    th = threading.Thread(target=lambda: got.append(srv.serve()), daemon=True)
    th.start()
    try:
        with open(co.approvals_path(t.run_dir), "a") as f:
            f.write("not json\n")
        out = co.Client(path).evaluate(CANDIDATE, "h", deadline=__import__("time").time() + 600)
        assert "stopped" in out["void"]
        th.join(10)
        assert not th.is_alive() and got == [co.EXIT_FATAL] and t.ecs.n == 0
    finally:
        srv.server_close()


def test_serve_exits_with_the_servers_status(tmp_path, monkeypatch):  # 4988948733
    monkeypatch.setattr(co.tempfile, "gettempdir", lambda: "/tmp")
    t = make(tmp_path)
    with mock.patch.object(co, "from_snapshot", lambda run_dir: t.c), \
            mock.patch.object(co.Server, "install_signals", lambda self: None), \
            mock.patch.object(co.Server, "serve", lambda self: (self.server_close(), co.EXIT_FATAL)[1]):
        assert co.main(["serve", t.run_dir]) == co.EXIT_FATAL


def test_run_search_stops_on_a_fatal_coordinator_exit(tmp_path):  # 4988948733
    search = _Proc(polls=[None] * 5 + [0])  # it would end on its own, later
    code, calls = _run_search(tmp_path, [_Proc(polls=[co.EXIT_FATAL] * 5), _Proc()], search)
    assert code == 1 and search.terminated and calls.count("serve") == 1 and calls[-2:] == ["sweep", "report"]


@pytest.mark.parametrize("value", ["false", "0", 1, 0, "yes", "true", None])
def test_first_use_trust_takes_only_a_real_bool(value):  # 4988948748
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    with pytest.raises(ValueError, match="allow_first_use_host_key"):
        vp.AlibabaVantage("cn-primary", {**cfg, "allow_first_use_host_key": value}, FakeEcs(Clock()), None)


def test_first_use_trust_true_enables_and_false_or_missing_disables():  # 4988948748
    cfg = {k: "x" for k in vp.AlibabaVantage.REQUIRED}
    v = lambda **kw: vp.AlibabaVantage("cn-primary", {**cfg, **kw}, FakeEcs(Clock()), None)  # noqa: E731
    assert v(allow_first_use_host_key=True).allow_tofu is True
    assert v(allow_first_use_host_key=False).allow_tofu is False and v().allow_tofu is False


def test_a_fatal_state_stops_the_run_at_once(tmp_path, monkeypatch):  # 4988948733
    monkeypatch.setattr(co.tempfile, "gettempdir", lambda: "/tmp")
    t = make(tmp_path)
    srv = co.Server(t.c, co.socket_path(t.run_dir), tick_s=3600)
    try:
        # Not serving: the shutdown it asks for can't finish yet, and an
        # evaluation racing it must still dispatch nothing.
        srv.fail(co.StateCorrupt("approvals.jsonl doesn't parse"))
        assert t.c.stopped and "can't be read" in t.c.stopped
        assert t.c.evaluate(CANDIDATE, "h").get("limit_reached") and t.ecs.n == 0
    finally:
        srv.server_close()


@pytest.mark.parametrize("parent", ["exits at once", "exits on SIGTERM"])
def test_stopping_the_search_kills_its_workers_after_the_parent_exits(tmp_path, parent):  # 4993216010
    import subprocess
    import time

    # A pool worker that ignores SIGTERM, left behind by a parent that has
    # already exited, or exits on the signal.
    worker = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)"
    code = ("import subprocess, sys, time\n"
            f"w = subprocess.Popen([sys.executable, '-c', {worker!r}])\n"
            "print(w.pid, flush=True)\n"
            + ("" if parent == "exits at once" else "time.sleep(120)\n"))
    search = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
                              start_new_session=True)
    wpid = int(search.stdout.readline())
    try:
        if parent == "exits at once":
            search.wait(10)
        run_search.stop_search(search, wait_s=10)
        until = time.monotonic() + 10
        while time.monotonic() < until:
            try:
                os.kill(wpid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        with pytest.raises(ProcessLookupError):
            os.kill(wpid, 0)
    finally:
        try:
            os.kill(wpid, 9)
        except ProcessLookupError:
            pass


def test_an_approval_is_published_whole_or_not_at_all(tmp_path):  # 4993215911
    run_dir = str(tmp_path)
    co.approve(run_dir, 10, 1.0, "op")
    path = co.approvals_path(run_dir)
    before, ino = open(path).read(), os.stat(path).st_ino
    # A crash mid-write: the published file is the old one, whole.
    with mock.patch.object(co.os, "fsync", side_effect=OSError("crash")), pytest.raises(OSError):
        co.approve(run_dir, 20, 2.0, "op")
    assert open(path).read() == before and co.current_approval(run_dir)["runs"] == 10
    assert [n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")] == []
    # A reader never sees a file being written: it is replaced, not extended.
    seen = []
    real_replace = os.replace

    def replace(src, dst):
        seen.append(co.current_approval(run_dir)["runs"])  # the old file, whole, until the rename
        real_replace(src, dst)

    with mock.patch.object(co.os, "replace", side_effect=replace):
        co.approve(run_dir, 30, 3.0, "op")
    assert seen == [10] and os.stat(path).st_ino != ino
    assert [a["runs"] for a in map(json.loads, open(path))] == [10, 30]


def test_an_unbounded_entry_isnt_refunded_on_notfound(tmp_path):  # 4993215936
    def gone_past_its_release(unbounded):
        t = make(tmp_path / str(unbounded), settings=ls(void_retries=0))
        t.c.evaluate(CANDIDATE, "h")
        h = t.c.held["cn-primary"]
        key, iid = h.key, h.lease.instance_id
        with t.c._lock:
            t.c._detach("cn-primary")
        t.ecs.instances.pop(iid)  # DeleteInstances will say NotFound
        e = t.c.budget.state["instances"][key]
        if unbounded:
            t.c.budget.set(key, unbounded=True)
        t.clock.t = e["auto_release"] + 60  # past the requested release by both clocks
        return t.c._resolve(key), t.c.budget.state["instances"][key]

    ok, e = gone_past_its_release(False)
    assert ok and e["refunded_s"] is not None  # bounded: NotFound past its release is evidence
    ok, e = gone_past_its_release(True)
    assert not ok and e["refunded_s"] is None and e["not_found"]  # unbounded: it keeps its window


def test_a_provider_clock_ahead_doesnt_extend_a_holders_reuse(tmp_path):  # 4993215958
    t = make(tmp_path, settings=ls(idle_release_s=10 ** 6))
    skew = t.c.cfg.batch_s(t.c.onsets.largest("cn-primary") + t.c.cfg.ls.late_margin_s) + 600
    t.ecs.skew = skew  # the provider's clock runs ahead of ours
    t.c.evaluate(CANDIDATE, "h")
    h = t.c.held["cn-primary"]
    e = t.c.budget.state["instances"][h.key]
    # Released by the provider when its clock reaches auto_release: on ours,
    # skew earlier. That is the expiry kept, and persisted.
    assert h.expires <= h.auto_release - skew + 1
    assert e["local_expiry"] <= h.auto_release - skew + 1 and e["clock_offset"] == pytest.approx(skew, abs=1)
    n = t.ecs.n
    # Short of auto_release by our clock, past the provider's release: a new
    # instance, not the released one.
    t.clock.t = h.auto_release - skew + 10
    t.c.evaluate(CANDIDATE, "h2")
    assert t.ecs.n > n and t.c.held["cn-primary"] is not h
    # And tick lets an idle holder go by the same expiry.
    h2 = t.c.held["cn-primary"]
    h2.busy = 0
    t.clock.t = h2.expires - co.AUTO_RELEASE_MARGIN_S + 1
    assert h2.auto_release - t.clock() > co.AUTO_RELEASE_MARGIN_S  # by auto_release it would stay
    t.c.tick()
    assert "cn-primary" not in t.c.held


def test_a_failed_arrival_log_voids_the_batch(tmp_path):  # 4993215982
    t = make(tmp_path, settings=ls(void_retries=0))
    real = t.server.spawn

    def full_disk(argv, out):
        h = real(argv, out)
        t.server.files[out] += b"arrivals-error write /tmp/qg/a.arrivals: no space left on device\n"
        return h

    t.server.spawn = full_disk
    out = t.c.evaluate(CANDIDATE, "h")
    assert "void" in out and "couldn't log arrivals" in out["void"] and "success_rate" not in out
    assert "no space left" in out["void"]


def test_a_swept_instance_with_a_reported_release_is_verified(tmp_path):  # 4993352906
    # Found by a sweep, never in the ledger: its reported release time,
    # charged through, verifies it, though every later lookup fails.
    t = make(tmp_path, approval=(1000, 20.0))
    at = datetime.fromtimestamp(t.clock() + 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    iid = t.ecs.run_instance("cn-hangzhou", {}, {vp.TAG_SCENARIO: "quic-glamour", vp.TAG_RUN: "r1"}, at, "x", "s1")
    t.ecs.undeletable = {iid}
    t.c.primary.reported_auto = lambda i: None
    t.c.sweep(vp.sweep_tags("r1"))
    e = t.c.budget.state["instances"][t.c.budget.key_for(iid)]
    assert e["verified"] and not e["unbounded"] and e["window_s"] <= 3600 + 600 + co.CHARGE_MARGIN_S
    # Left by a crash before verification, then found by a sweep: the same.
    m, c, key, iid2, rb = _crash_with_open(tmp_path / "crash")
    m.ecs.undeletable = {iid2}
    c.primary.reported_auto = lambda i: None
    c.sweep(vp.sweep_tags("r1"))
    e = c.budget.state["instances"][key]
    assert e["verified"] and not e.get("unbounded") and e["window_s"] < c.teardown_at - e["window_start"]
