"""Vantage points and the hosts the coordinator drives (glamour DESIGN.md
§19.4, §19.10).

Everything that touches a provider or a machine is behind two interfaces,
so the coordinator is tested with fakes:

- RemoteHost: a machine the coordinator runs commands on and copies files
  to: an in-country vantage point, or the test server outside the country.
  SSHHost drives one over SSH with paramiko, as CircumVolve's remote mode
  does.
- VantagePoint: where in-country runs come from. acquire() hands back a
  Lease on a host; release() gives it back; sweep() releases every
  instance carrying a set of tags, for instances a crashed coordinator
  left behind.
  - AlibabaVantage, for China: an ECS instance provisioned for each lease,
    with tags and an auto-release time at the run's teardown deadline, and
    released after it, through EcsApi. AlibabaEcsApi implements EcsApi on
    the Alibaba Cloud SDK; tests use a fake, and nothing here runs without
    credentials the SDK finds on its own (its default credential chain).
  - StandingVantage, for Russia: a machine we already have. It is never
    provisioned or released, so it costs no VPS-hours.
  - Iran has no vantage point, and is refused.

The hosts file (live-hosts.yaml, outside the repository) names the test
server and each country's primary and confirmation vantage points by
address, SSH user and key path. It holds no secret: a key that looks like
one (a password, a secret, an access key) is refused.
"""

import json
import logging
import os
import posixpath
import shlex
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, NamedTuple, Optional

logger = logging.getLogger(__name__)

# The tags every instance a live run provisions carries.
TAG_SCENARIO = "circumvolve"
TAG_SCENARIO_VALUE = "quic-glamour"
TAG_RUN = "circumvolve-run"
TAG_ROLE = "circumvolve-role"
TAG_DEADLINE = "circumvolve-teardown"


class RemoteError(Exception):
    """A host or provider failed: the batch is void, never the spec's
    fault."""


class Refused(ValueError):
    """A vantage point that can't be used."""


class CommandResult(NamedTuple):
    code: int
    stdout: str
    stderr: str


class RemoteHost(ABC):
    """A machine the coordinator drives. address is where it is reached,
    and for the test server, the address clients dial."""

    address: str

    @abstractmethod
    def run(self, argv: List[str], timeout: float) -> CommandResult:
        """Runs argv to completion within timeout; RemoteError if it can't
        be run or doesn't finish."""

    @abstractmethod
    def put(self, path: str, data: bytes, mode: int = 0o644) -> None:
        """Writes data to path, creating its directory."""

    @abstractmethod
    def read(self, path: str) -> bytes:
        """The file's bytes, or b"" when it doesn't exist."""

    @abstractmethod
    def spawn(self, argv: List[str], stdout_path: str) -> str:
        """Starts argv in the background, its stdout and stderr to
        stdout_path, and returns a handle for kill()."""

    @abstractmethod
    def kill(self, handle: str) -> None:
        """Stops what spawn() started; no error if it already ended."""

    def close(self) -> None:
        pass


class SSHHost(RemoteHost):
    """A RemoteHost over SSH (paramiko). The private key is a file the
    hosts file names; host keys go to known_hosts, a file of the run's
    own, accepting a new host's key on first use, since a fresh instance's
    key can't be known before it exists."""

    def __init__(self, address: str, user: str, key_file: str, port: int = 22,
                 known_hosts: Optional[str] = None, connect_timeout: float = 15.0,
                 client_factory: Optional[Callable[[], object]] = None):
        self.address, self.user, self.port = address, user, port
        self.key_file = os.path.expanduser(key_file)
        self.known_hosts, self.connect_timeout = known_hosts, connect_timeout
        self._factory = client_factory
        self._client = None

    def _connect(self):
        if self._client is not None:
            return self._client
        if self._factory is None:
            import paramiko

            c = paramiko.SSHClient()
            if self.known_hosts and os.path.exists(self.known_hosts):
                c.load_host_keys(self.known_hosts)
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            c = self._factory()
        try:
            c.connect(self.address, port=self.port, username=self.user, key_filename=self.key_file,
                      timeout=self.connect_timeout, allow_agent=False, look_for_keys=False)
        except Exception as e:
            raise RemoteError(f"ssh {self.user}@{self.address}: {e}") from e
        if self.known_hosts and self._factory is None:
            os.makedirs(os.path.dirname(self.known_hosts) or ".", exist_ok=True)
            c.save_host_keys(self.known_hosts)
        self._client = c
        return c

    def _exec(self, command: str, timeout: float, stdin: Optional[bytes] = None) -> CommandResult:
        c = self._connect()
        try:
            i, o, e = c.exec_command(command, timeout=timeout)
            if stdin is not None:
                i.write(stdin)
                i.channel.shutdown_write()
            out, err = o.read(), e.read()
            code = o.channel.recv_exit_status()
        except Exception as ex:
            self.close()
            raise RemoteError(f"ssh {self.address}: {command[:80]}: {ex}") from ex
        return CommandResult(code, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))

    def run(self, argv: List[str], timeout: float) -> CommandResult:
        return self._exec(shlex.join(argv), timeout)

    def put(self, path: str, data: bytes, mode: int = 0o644) -> None:
        d = posixpath.dirname(path)
        cmd = f"mkdir -p {shlex.quote(d)} && cat > {shlex.quote(path)} && chmod {mode:o} {shlex.quote(path)}"
        r = self._exec(cmd, 120, stdin=data)
        if r.code != 0:
            raise RemoteError(f"writing {path} on {self.address}: {r.stderr.strip()[-300:]}")

    def read(self, path: str) -> bytes:
        r = self._exec(f"cat {shlex.quote(path)} 2>/dev/null || true", 60)
        return r.stdout.encode("utf-8")

    def spawn(self, argv: List[str], stdout_path: str) -> str:
        q = shlex.quote(stdout_path)
        r = self._exec(f"mkdir -p {shlex.quote(posixpath.dirname(stdout_path))} && "
                       f"nohup {shlex.join(argv)} > {q} 2>&1 < /dev/null & echo $!", 30)
        pid = r.stdout.strip()
        if r.code != 0 or not pid.isdigit():
            raise RemoteError(f"starting {argv[0]} on {self.address}: {r.stderr.strip()[-300:]}")
        return pid

    def kill(self, handle: str) -> None:
        if handle.isdigit():
            self._exec(f"kill {handle} 2>/dev/null || true", 30)

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None


@dataclass
class Lease:
    """A vantage point's host, held from acquire() to release()."""

    vantage: str
    host: RemoteHost
    instance_id: Optional[str]  # None for a standing machine
    region: str = ""
    provisioned: bool = False  # it costs VPS-hours while it exists


class VantagePoint(ABC):
    name: str
    country: str
    # Whether acquire() creates something that costs while it exists.
    provisioned: bool = False

    @abstractmethod
    def acquire(self, tags: Dict[str, str], release_by: datetime) -> Lease:
        """A host to run a batch from. A provisioned vantage point creates
        an instance carrying tags, set to be released by the provider at
        release_by at the latest, and waits for it to take commands; on any
        failure it releases what it created before raising RemoteError."""

    @abstractmethod
    def release(self, lease: Lease) -> None:
        """Gives the host back; a provisioned instance is deleted."""

    def sweep(self, tags: Dict[str, str]) -> List["Instance"]:
        """Releases every instance carrying all of tags, and returns them.
        A standing machine has none."""
        return []


class StandingVantage(VantagePoint):
    """A machine we already have (Russia's): acquired and released without
    provisioning, so its runs count against the run limit only."""

    provisioned = False

    def __init__(self, name: str, country: str, host: RemoteHost):
        self.name, self.country, self.host = name, country, host

    def acquire(self, tags, release_by) -> Lease:
        r = self.host.run(["true"], 30)
        if r.code != 0:
            raise RemoteError(f"{self.name}: the standing host {self.host.address} doesn't take commands")
        return Lease(self.name, self.host, None)

    def release(self, lease: Lease) -> None:
        lease.host.close()


class Instance(NamedTuple):
    id: str
    status: str
    public_ip: str
    region: str
    tags: Dict[str, str]
    created: str = ""


class EcsApi(ABC):
    """The three Alibaba Cloud ECS calls a vantage point needs."""

    @abstractmethod
    def run_instance(self, region: str, params: dict, tags: Dict[str, str], auto_release: str, name: str) -> str:
        """RunInstances for one pay-as-you-go instance; returns its ID."""

    @abstractmethod
    def describe(self, region: str, ids: Optional[List[str]] = None,
                 tags: Optional[Dict[str, str]] = None) -> List[Instance]:
        """DescribeInstances, by IDs or by tags (all of them)."""

    @abstractmethod
    def delete(self, region: str, ids: List[str]) -> None:
        """DeleteInstances, forced, so a running instance goes too."""


# Alibaba Cloud refuses an auto-release time sooner than half an hour
# ahead.
MIN_AUTO_RELEASE = timedelta(minutes=31)


class AlibabaVantage(VantagePoint):
    """An Alibaba Cloud ECS instance per lease (China, §19.10): a fresh IP
    each time, in the region the hosts file names. Each lease's instance
    carries the run's tags and an auto-release time at the run's teardown
    deadline, so the provider releases it even if every coordinator is
    gone."""

    provisioned = True
    REQUIRED = ("region", "image_id", "instance_type", "security_group_id", "vswitch_id", "key_pair_name",
                "ssh_user", "ssh_key_file")

    def __init__(self, name: str, cfg: dict, api: EcsApi, host_factory: Callable[[str], RemoteHost],
                 country: str = "cn", provision_timeout_s: float = 600.0, poll_s: float = 5.0,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep):
        missing = [k for k in self.REQUIRED if not cfg.get(k)]
        if missing:
            raise ValueError(f"vantage point {name}: missing {', '.join(missing)}")
        self.name, self.country, self.cfg, self.api = name, country, cfg, api
        self.region = cfg["region"]
        self.host_factory = host_factory
        self.timeout, self.poll_s, self.clock, self.sleep = provision_timeout_s, poll_s, clock, sleep

    def params(self) -> dict:
        c = self.cfg
        return {
            "image_id": c["image_id"], "instance_type": c["instance_type"],
            "security_group_id": c["security_group_id"], "vswitch_id": c["vswitch_id"],
            "key_pair_name": c["key_pair_name"],
            "internet_max_bandwidth_out": int(c.get("bandwidth_out_mbps", 10)),
        }

    def acquire(self, tags: Dict[str, str], release_by: datetime) -> Lease:
        at = max(release_by, datetime.now(timezone.utc) + MIN_AUTO_RELEASE)
        auto = at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            iid = self.api.run_instance(self.region, self.params(), tags, auto, f"qg-{self.name}")
        except Exception as e:
            raise RemoteError(f"{self.name}: RunInstances: {e}") from e
        try:
            ip = self._wait_running(iid)
            host = self.host_factory(ip)
            self._wait_commands(host)
            return Lease(self.name, host, iid, self.region, provisioned=True)
        except BaseException as e:
            try:
                self.api.delete(self.region, [iid])
            except Exception as de:
                raise RemoteError(f"{self.name}: {e}; and releasing {iid} failed too ({de}): the sweep must "
                                  "catch it") from e
            if isinstance(e, RemoteError):
                raise
            raise RemoteError(f"{self.name}: {e}") from e

    def _wait_running(self, iid: str) -> str:
        until = self.clock() + self.timeout
        while True:
            got = self.api.describe(self.region, ids=[iid])
            if got and got[0].status == "Running" and got[0].public_ip:
                return got[0].public_ip
            if self.clock() >= until:
                raise RemoteError(f"{self.name}: instance {iid} not running with a public IP after {self.timeout:.0f}s")
            self.sleep(self.poll_s)

    def _wait_commands(self, host: RemoteHost) -> None:
        until = self.clock() + self.timeout
        while True:
            try:
                if host.run(["true"], 30).code == 0:
                    return
            except RemoteError:
                pass
            if self.clock() >= until:
                raise RemoteError(f"{self.name}: {host.address} took no SSH command within {self.timeout:.0f}s")
            self.sleep(self.poll_s)

    def release(self, lease: Lease) -> None:
        lease.host.close()
        try:
            self.api.delete(self.region, [lease.instance_id])
        except Exception as e:
            raise RemoteError(f"{self.name}: DeleteInstances {lease.instance_id}: {e}") from e

    def sweep(self, tags: Dict[str, str]) -> List["Instance"]:
        found = self.api.describe(self.region, tags=tags)
        if found:
            self.api.delete(self.region, [i.id for i in found])
        return found


class AlibabaEcsApi(EcsApi):
    """EcsApi on the Alibaba Cloud SDK (alibabacloud_ecs20140526). The
    client finds its credentials through the SDK's default chain
    (environment, profile or instance role): none are passed in or kept
    here. sdk, for tests, stands in for the SDK's modules."""

    def __init__(self, sdk=None):
        self._sdk = sdk
        self._clients = {}

    def _modules(self):
        if self._sdk is None:
            from alibabacloud_credentials.client import Client as CredentialClient
            from alibabacloud_ecs20140526 import models
            from alibabacloud_ecs20140526.client import Client
            from alibabacloud_tea_openapi import models as openapi

            class _Sdk:
                pass

            s = _Sdk()
            s.models, s.Client, s.Config, s.Credential = models, Client, openapi.Config, CredentialClient
            self._sdk = s
        return self._sdk

    def _client(self, region: str):
        if region not in self._clients:
            s = self._modules()
            self._clients[region] = s.Client(s.Config(credential=s.Credential(),
                                                      endpoint=f"ecs.{region}.aliyuncs.com"))
        return self._clients[region]

    def run_instance(self, region, params, tags, auto_release, name) -> str:
        m = self._modules().models
        req = m.RunInstancesRequest(
            region_id=region, amount=1, instance_charge_type="PostPaid", internet_charge_type="PayByTraffic",
            auto_release_time=auto_release, instance_name=name,
            tag=[m.RunInstancesRequestTag(key=k, value=v) for k, v in sorted(tags.items())],
            **params,
        )
        ids = self._client(region).run_instances(req).body.instance_id_sets.instance_id_set
        if len(ids) != 1:
            raise RemoteError(f"RunInstances returned {len(ids)} instances, not one")
        return ids[0]

    def describe(self, region, ids=None, tags=None) -> List[Instance]:
        m = self._modules().models
        out, page = [], 1
        while True:
            req = m.DescribeInstancesRequest(region_id=region, page_size=100, page_number=page)
            if ids:
                req.instance_ids = json.dumps(list(ids))
            if tags:
                req.tag = [m.DescribeInstancesRequestTag(key=k, value=v) for k, v in sorted(tags.items())]
            body = self._client(region).describe_instances(req).body
            for i in body.instances.instance or []:
                ips = list(getattr(i.public_ip_address, "ip_address", None) or [])
                eip = getattr(getattr(i, "eip_address", None), "ip_address", None)
                got = {t.tag_key: t.tag_value for t in (getattr(i.tags, "tag", None) or [])} if i.tags else {}
                out.append(Instance(i.instance_id, i.status, (ips or [eip or ""])[0], region, got,
                                    getattr(i, "creation_time", "") or ""))
            if page * 100 >= (body.total_count or 0):
                return out
            page += 1

    def delete(self, region, ids) -> None:
        if not ids:
            return
        m = self._modules().models
        self._client(region).delete_instances(m.DeleteInstancesRequest(region_id=region, instance_id=list(ids),
                                                                       force=True))


# Keys a hosts file must not carry: it names key files, never secrets.
SECRET_WORDS = ("password", "passwd", "secret", "access_key", "accesskey", "token", "private_key")


def _no_secrets(d, where="hosts file") -> None:
    if isinstance(d, dict):
        for k, v in d.items():
            if any(w in str(k).lower() for w in SECRET_WORDS):
                raise Refused(f"{where}: {k!r} looks like a secret; the hosts file names key files and "
                              "addresses only, and Alibaba Cloud credentials come from the SDK's own chain")
            _no_secrets(v, f"{where}.{k}")
    elif isinstance(d, list):
        for v in d:
            _no_secrets(v, where)


@dataclass
class Hosts:
    server: RemoteHost
    primary: VantagePoint
    # None when the country has one vantage point so far: its results stay
    # unconfirmed (§19.10, G4c).
    confirm: Optional[VantagePoint]


# Countries whose live runs must confirm within the run: China's vantage
# points are provisioned per run, so a second costs nothing to arrange.
CONFIRM_REQUIRED = ("cn",)


def load_hosts(cfg: dict, country: str, known_hosts: str, provision_timeout_s: float = 600.0,
               ecs: Optional[EcsApi] = None,
               ssh: Optional[Callable[[str, str, str], RemoteHost]] = None) -> Hosts:
    """The test server and the country's vantage points from a hosts file's
    contents: a primary, and a confirmation vantage point where there is
    one. Russia starts on one standing machine (§19.8, §19.10), and its
    results stay unconfirmed until a second at another ISP is configured;
    China provisions both per run, so it must name both. Refuses Iran, and
    anything that looks like a secret."""
    _no_secrets(cfg)
    if country == "ir":
        raise Refused("Iran has no vantage point yet (§19.10): it comes later")
    ssh = ssh or (lambda addr, user, key: SSHHost(addr, user, key, known_hosts=known_hosts))
    srv = cfg.get("server") or {}
    for k in ("address", "ssh_user", "ssh_key_file"):
        if not srv.get(k):
            raise ValueError(f"hosts file: server.{k} is required")
    server = ssh(srv["address"], srv["ssh_user"], srv["ssh_key_file"])
    vps = cfg.get(country) or {}
    out = {}
    for role in ("primary", "confirm"):
        v = vps.get(role)
        if not v:
            if role == "confirm" and country not in CONFIRM_REQUIRED:
                out[role] = None
                continue
            raise ValueError(f"hosts file: {country}.{role} is required: a spec at a success rate of one half "
                             "is confirmed at a second vantage point before it counts (§19.3)")
        name = f"{country}-{role}"
        kind = v.get("kind")
        if kind == "alibaba":
            if country != "cn":
                raise Refused(f"{name}: Alibaba Cloud instances are China's vantage points")
            out[role] = AlibabaVantage(name, v, ecs or AlibabaEcsApi(),
                                       lambda ip, v=v: ssh(ip, v["ssh_user"], v["ssh_key_file"]),
                                       country=country, provision_timeout_s=provision_timeout_s)
        elif kind == "standing":
            for k in ("address", "ssh_user", "ssh_key_file"):
                if not v.get(k):
                    raise ValueError(f"hosts file: {country}.{role}.{k} is required")
            out[role] = StandingVantage(name, country, ssh(v["address"], v["ssh_user"], v["ssh_key_file"]))
        else:
            raise ValueError(f"hosts file: {country}.{role}.kind must be alibaba or standing, not {kind!r}")
    c = out["confirm"]
    if c is not None and not out["primary"].provisioned and not c.provisioned and \
            vps["primary"].get("address") == vps["confirm"].get("address"):
        raise ValueError(f"hosts file: {country}'s confirmation vantage point must be a second machine")
    if c is not None and out["primary"].provisioned and c.provisioned and \
            vps["primary"].get("region") == vps["confirm"].get("region"):
        logger.warning("%s's two vantage points share region %s: confirm in another where the provider allows it",
                       country, vps["primary"].get("region"))
    return Hosts(server, out["primary"], out["confirm"])


def run_tags(run_id: str, role: str, deadline: datetime) -> Dict[str, str]:
    return {TAG_SCENARIO: TAG_SCENARIO_VALUE, TAG_RUN: run_id, TAG_ROLE: role,
            TAG_DEADLINE: deadline.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def sweep_tags(run_id: Optional[str]) -> Dict[str, str]:
    """The tags a sweep matches: one run's instances, or every instance
    any live run of the scenario provisioned."""
    t = {TAG_SCENARIO: TAG_SCENARIO_VALUE}
    if run_id:
        t[TAG_RUN] = run_id
    return t
