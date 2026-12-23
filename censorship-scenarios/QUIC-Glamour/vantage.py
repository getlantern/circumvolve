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
    with tags, an idempotency token and a provider-side auto-release time
    the coordinator bounds by the run's remaining VPS-hours, and deleted
    after it, through EcsApi. AlibabaEcsApi implements EcsApi on
    the Alibaba Cloud SDK; tests use a fake, and nothing here runs without
    credentials the SDK finds on its own (its default credential chain).
  - StandingVantage, for Russia: a machine we already have. It is never
    provisioned or released, so it costs no VPS-hours.
  - Iran has no vantage point, and is refused.

The hosts file (live-hosts.yaml, outside the repository) names the test
server and each country's primary and confirmation vantage points by
address, SSH user, key path and pinned host key. It holds no secret: a
key that looks like one (a password, a secret, an access key) is refused.
"""

import json
import logging
import os
import posixpath
import re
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
        be run, doesn't finish, or its exit code never arrives."""

    @abstractmethod
    def put(self, path: str, data: bytes, mode: int = 0o600, timeout: Optional[float] = None) -> None:
        """Writes data to path, creating its directory, for this user
        alone, within timeout (put_timeout by default)."""

    @abstractmethod
    def read(self, path: str, timeout: float = 60.0) -> bytes:
        """The file's bytes, or b"" when it doesn't exist."""

    @abstractmethod
    def spawn(self, argv: List[str], stdout_path: str) -> str:
        """Starts argv in the background, its stdout and stderr to
        stdout_path, and returns a handle for kill(). What it writes is
        this user's alone (umask 077)."""

    @abstractmethod
    def kill(self, handle: str, force: bool = False) -> None:
        """Signals what spawn() started, and its children (SIGTERM, or
        SIGKILL when force); no error if it already ended. The process may
        exit a moment later: the caller confirms."""

    def close(self) -> None:
        pass


def norm_key(line: str) -> str:
    """A host key as "type base64", whatever follows it on its line."""
    parts = (line or "").split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-")):
        raise ValueError(f"not an SSH host key: {line!r}")
    return f"{parts[0]} {parts[1]}"


# A put()'s allowance: a base, and enough for a slow link to carry the file
# (glamour-eval is 66 MB).
PUT_BASE_S = 120.0
PUT_BYTES_PER_S = 128 * 1024


# How long starting a process, and signalling one, may each take.
SPAWN_S, KILL_S = 30.0, 10.0


def put_timeout(size: int) -> float:
    return PUT_BASE_S + size / PUT_BYTES_PER_S


class SSHHost(RemoteHost):
    """A RemoteHost over SSH (paramiko), with the server's host key pinned:
    the hosts file gives it for a standing machine and the test server,
    and a freshly provisioned instance's comes from its console output
    (AlibabaVantage). Without a pinned key it refuses to connect, unless
    tofu is set, which only an instance this run just created gets: then
    the first key seen is pinned for the instance's lifetime. Either way the
    key the server presents is checked against the pin after connecting,
    and paramiko itself rejects an unknown key (RejectPolicy)."""

    def __init__(self, address: str, user: str, key_file: str, port: int = 22,
                 host_key: Optional[str] = None, tofu: bool = False, connect_timeout: float = 15.0,
                 client_factory: Optional[Callable[[], object]] = None,
                 clock: Callable[[], float] = time.monotonic):
        self.address, self.user, self.port = address, user, port
        self.clock = clock
        self.key_file = os.path.expanduser(key_file)
        self.host_key = norm_key(host_key) if host_key else None
        self.tofu, self.connect_timeout = tofu, connect_timeout
        self._factory = client_factory
        self._client = None

    def _paramiko_client(self):
        import paramiko

        c = paramiko.SSHClient()
        name = self.address if self.port == 22 else f"[{self.address}]:{self.port}"
        if self.host_key:
            entry = paramiko.hostkeys.HostKeyEntry.from_line(f"{name} {self.host_key}")
            c.get_host_keys().add(name, entry.key.get_name(), entry.key)
            c.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            # tofu only: the key is checked and pinned below.
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return c

    def _connect(self, budget_s: Optional[float] = None):
        """The connected client. budget_s, what is left of the caller's
        deadline, bounds the TCP connect, the banner and the
        authentication."""
        if self._client is not None:
            return self._client
        if not self.host_key and not self.tofu:
            raise RemoteError(f"ssh {self.address}: no pinned host key; the hosts file must give host_key")
        c = self._factory() if self._factory else self._paramiko_client()
        t = self.connect_timeout if budget_s is None else min(self.connect_timeout, budget_s)
        limits = {} if budget_s is None else {"banner_timeout": budget_s, "auth_timeout": budget_s}
        try:
            c.connect(self.address, port=self.port, username=self.user, key_filename=self.key_file,
                      timeout=t, allow_agent=False, look_for_keys=False, **limits)
            k = c.get_transport().get_remote_server_key()
            got = f"{k.get_name()} {k.get_base64()}"
        except Exception as e:
            c.close()
            raise RemoteError(f"ssh {self.user}@{self.address}: {e}") from e
        if self.host_key and got != self.host_key:
            c.close()
            raise RemoteError(f"ssh {self.address}: host key mismatch: pinned {self.host_key[:40]}..., "
                              f"offered {got[:40]}...")
        if not self.host_key:
            self.host_key, self.tofu = got, False  # pinned for the instance's lifetime
        self._client = c
        return c

    def _exec(self, command: str, timeout: float, stdin: Optional[bytes] = None) -> CommandResult:
        """Runs command, finishing or raising RemoteError within timeout in
        all: paramiko's own timeout bounds each channel read, not the
        command, so one that keeps writing would outlast it. The connection
        and every blocking send get only what is left of timeout."""
        deadline = self.clock() + timeout

        def left(what: str) -> float:
            got = deadline - self.clock()
            if got <= 0:
                raise RemoteError(f"ssh {self.address}: {command[:80]}: {what} within {timeout:.0f}s")
            return got

        c = self._connect(left("not connected"))
        try:
            # Connecting may have used the whole budget: nothing starts then.
            i, o, e = c.exec_command(command, timeout=left("not started"))
            ch = o.channel
            if stdin is not None:
                data = memoryview(stdin)
                while data:
                    try:
                        budget = left("input not sent")
                    except RemoteError:
                        ch.close()
                        raise
                    ch.settimeout(budget)
                    n = ch.send(bytes(data[:32768]))
                    if n == 0:
                        raise RemoteError(f"ssh {self.address}: {command[:80]}: the channel closed during the upload")
                    data = data[n:]
                ch.shutdown_write()
            out, err = bytearray(), bytearray()
            while True:
                if self.clock() >= deadline:
                    ch.close()
                    raise RemoteError(f"ssh {self.address}: {command[:80]}: no exit within {timeout:.0f}s")
                drained = False
                if ch.recv_ready():
                    out += ch.recv(65536)
                    drained = True
                if ch.recv_stderr_ready():
                    err += ch.recv_stderr(65536)
                    drained = True
                if ch.exit_status_ready() and not ch.recv_ready() and not ch.recv_stderr_ready():
                    break
                if not drained:
                    time.sleep(0.05)
            code = ch.recv_exit_status()
            if code < 0:
                # paramiko's -1: the channel closed with no exit status, so
                # the command's outcome is unknown.
                raise RemoteError(f"ssh {self.address}: {command[:80]}: the connection dropped before it exited")
        except RemoteError:
            self.close()
            raise
        except Exception as ex:
            self.close()
            raise RemoteError(f"ssh {self.address}: {command[:80]}: {ex}") from ex
        return CommandResult(code, bytes(out).decode("utf-8", "replace"), bytes(err).decode("utf-8", "replace"))

    def run(self, argv: List[str], timeout: float) -> CommandResult:
        return self._exec(shlex.join(argv), timeout)

    def put(self, path: str, data: bytes, mode: int = 0o600, timeout: Optional[float] = None) -> None:
        d = posixpath.dirname(path)
        cmd = f"umask 077; mkdir -p {shlex.quote(d)} && cat > {shlex.quote(path)} && chmod {mode:o} {shlex.quote(path)}"
        r = self._exec(cmd, put_timeout(len(data)) if timeout is None else timeout, stdin=data)
        if r.code != 0:
            raise RemoteError(f"writing {path} on {self.address}: {r.stderr.strip()[-300:]}")

    def read(self, path: str, timeout: float = 60.0) -> bytes:
        r = self._exec(f"cat {shlex.quote(path)} 2>/dev/null || true", timeout)
        return r.stdout.encode("utf-8")

    def spawn(self, argv: List[str], stdout_path: str) -> str:
        q = shlex.quote(stdout_path)
        # mkdir runs in the foreground; only nohup is backgrounded, with all
        # its output redirected, so $! is the server's own PID and nothing
        # holds SSH's pipes open.
        r = self._exec(f"umask 077; mkdir -p {shlex.quote(posixpath.dirname(stdout_path))} || exit 1; "
                       f"nohup {shlex.join(argv)} > {q} 2>&1 < /dev/null & echo $!", SPAWN_S)
        pid = r.stdout.strip()
        if r.code != 0 or not pid.isdigit():
            raise RemoteError(f"starting {argv[0]} on {self.address}: {r.stderr.strip()[-300:]}")
        return pid

    def kill(self, handle: str, force: bool = False) -> None:
        if handle.isdigit():
            # The handle is timeout's PID: its child, the server, is
            # signalled too, rather than left to timeout's forwarding.
            sig = "KILL" if force else "TERM"
            self._exec(f"pkill -{sig} -P {handle} 2>/dev/null; kill -{sig} {handle} 2>/dev/null; true", KILL_S)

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
    host_key: str = ""
    host_key_source: str = ""  # "pinned", "console" or "first use"


class ProvisionError(RemoteError):
    """A provision failed. instance_ids names what it created (empty when
    RunInstances never answered with an ID), and deleted says whether a
    deletion of each was accepted and DescribeInstances by its ID then
    showed it gone. Anything less leaves the charge open: the coordinator
    keeps resolving it."""

    def __init__(self, msg: str, instance_ids: List[str], deleted: bool, unbounded: bool = False):
        super().__init__(msg)
        self.instance_ids, self.deleted, self.unbounded = instance_ids, deleted, unbounded


class VantagePoint(ABC):
    name: str
    country: str
    # Whether acquire() creates something that costs while it exists.
    provisioned: bool = False

    @abstractmethod
    def acquire(self, tags: Dict[str, str], release_by: datetime, token: str = "",
                created: Callable[[str], None] = lambda iid: None, sending: Callable[[], None] = lambda: None,
                now: Optional[datetime] = None) -> Lease:
        """A host to run a batch from. A provisioned vantage point creates
        an instance carrying tags, with token as RunInstances' idempotency
        key, set to be released by the provider at release_by (at least
        MIN_AUTO_RELEASE after now, by default the local clock), calls
        sending() just before RunInstances goes out and created(id) as
        soon as it has the instance's ID, and waits for it
        to take commands within one deadline; on any failure it tries to
        delete what it created and raises ProvisionError."""

    @abstractmethod
    def release(self, lease: Lease) -> None:
        """Gives the host back; a provisioned instance is deleted, and
        RemoteError raised unless its deletion is confirmed."""

    # The primitives the coordinator resolves an open charge with. Only a
    # provisioned vantage point has instances.

    def delete(self, instance_id: str) -> Optional[str]:
        """Asks the provider to delete the instance: "accepted", or
        "not_found" when the provider says it has no such instance, or None
        when the call failed otherwise."""
        raise NotImplementedError

    def confirm_gone(self, instance_id: str) -> Optional[bool]:
        """DescribeInstances by the ID: True when it answers without the
        instance, False when the instance is there, None when it can't
        tell. Absence counts only after an accepted deletion (the
        coordinator's rule): a just-created instance can be invisible."""
        raise NotImplementedError

    def account(self) -> Optional[str]:
        """The account the vantage point's credentials act as, or None."""
        return None

    def server_now(self) -> Optional[float]:
        """The provider's clock now, or None when it can't be read."""
        return None

    def created_at(self, instance_id: str) -> Optional[float]:
        """The instance's creation time by the provider's clock, from a
        DescribeInstances by its ID, or None: the start of the interval
        its CreationTime covers (created_interval), the earliest it can
        have been, for a refund's baseline."""
        iv = self.created_interval(instance_id)
        return iv[0] if iv else None

    def created_interval(self, instance_id: str) -> Optional[tuple]:
        """The interval [start, end) the instance's CreationTime covers:
        Alibaba gives whole minutes, so a time without seconds spans its
        minute. None when it can't be read."""
        return None

    def recover(self, token: str, tags: Dict[str, str], release_by: datetime) -> str:
        """The ID RunInstances gave, or gives, under token: the same call
        again, which the provider answers idempotently with the same
        instance. Raises when it doesn't answer."""
        raise NotImplementedError

    def find(self, tags: Dict[str, str]) -> List["Instance"]:
        """Every instance carrying all of tags, without deleting any."""
        return []

    def reported_auto(self, instance_id: str) -> Optional[float]:
        """The AutoReleaseTime a describe by the ID returns, or None when it
        returns none or fails."""
        return None


class StandingVantage(VantagePoint):
    """A machine we already have (Russia's): acquired and released without
    provisioning, so its runs count against the run limit only."""

    provisioned = False

    def __init__(self, name: str, country: str, host: RemoteHost):
        self.name, self.country, self.host = name, country, host

    def acquire(self, tags, release_by, token="", created=lambda iid: None, sending=lambda: None,
                now=None) -> Lease:
        r = self.host.run(["true"], 30)
        if r.code != 0:
            raise RemoteError(f"{self.name}: the standing host {self.host.address} doesn't take commands")
        return Lease(self.name, self.host, None, host_key=getattr(self.host, "host_key", "") or "",
                     host_key_source="pinned")

    def release(self, lease: Lease) -> None:
        lease.host.close()


class Instance(NamedTuple):
    id: str
    status: str
    public_ip: str
    region: str
    tags: Dict[str, str]
    created: str = ""
    auto_release: str = ""  # the provider's AutoReleaseTime, when set


class EcsApi(ABC):
    """The Alibaba Cloud ECS calls a vantage point needs."""

    @abstractmethod
    def run_instance(self, region: str, params: dict, tags: Dict[str, str], auto_release: str, name: str,
                     client_token: str) -> str:
        """RunInstances for one pay-as-you-go instance, idempotent under
        client_token; returns its ID."""

    @abstractmethod
    def describe(self, region: str, ids: Optional[List[str]] = None,
                 tags: Optional[Dict[str, str]] = None) -> List[Instance]:
        """DescribeInstances, by IDs or by tags (all of them)."""

    @abstractmethod
    def delete(self, region: str, ids: List[str]) -> None:
        """DeleteInstances, forced, so a running instance goes too."""

    def console_output(self, region: str, instance_id: str) -> str:
        """GetInstanceConsoleOutput, decoded; "" when there is none yet."""
        return ""

    def account(self) -> Optional[str]:
        """The account the credentials act as (STS GetCallerIdentity), or
        None when it can't be told."""
        return None

    def server_time(self, region: str) -> Optional[float]:
        """The provider's clock, from an API response's Date header, or
        None when no response gives one."""
        return None


class EcsError(Exception):
    """An ECS API error, with its error code."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


# DeleteInstances' error for an ID the account has no instance under.
NOT_FOUND_CODE = "InvalidInstanceId.NotFound"
# How far the reported AutoReleaseTime may differ from the requested one.
AUTO_RELEASE_SLACK_S = 60.0


def auto_matches(at: Optional[float], requested: float) -> bool:
    """Whether a reported AutoReleaseTime verifies the requested one."""
    return at is not None and abs(at - requested) <= AUTO_RELEASE_SLACK_S


def error_code(e: Exception) -> Optional[str]:
    """An API error's code: the SDK's TeaException and EcsError carry it
    as .code."""
    code = getattr(e, "code", None)
    return code if isinstance(code, str) else None


def parse_utc(s) -> Optional[float]:
    """An ISO 8601 time in UTC, as Alibaba Cloud gives AutoReleaseTime and
    CreationTime: with or without seconds or fractions of one, ending in Z
    or +00:00. Anything else, a time without a zone or in another one
    included, is None: callers treat that as unknown (fail closed)."""
    if not isinstance(s, str) or not s.strip():
        return None
    t = s.strip()
    if t.endswith(("Z", "z")):
        t = t[:-1] + "+00:00"
    try:
        d = datetime.fromisoformat(t)
    except ValueError:
        return None
    if d.tzinfo is None or d.utcoffset() != timedelta(0):
        return None
    return d.timestamp()


def utc_interval(s) -> Optional[tuple]:
    """The interval a UTC time covers at its precision: a minute when it
    has no seconds, a second when it has whole seconds, and its own
    instant with fractions."""
    t = parse_utc(s)
    if t is None:
        return None
    body = re.sub(r"(?:[Zz]|[+-]\d\d:?\d\d)$", "", s.strip())
    clock = body.split("T", 1)[1] if "T" in body else ""
    if clock.count(":") == 1:
        return (t, t + 60.0)
    return (t, t + (0.0 if "." in clock else 1.0))


class Unbounded(RemoteError):
    """An instance that doesn't report the auto-release it asked for: its
    cost isn't bounded by its window."""


# Alibaba Cloud refuses an auto-release time sooner than half an hour
# ahead.
MIN_AUTO_RELEASE = timedelta(minutes=31)
TAG_TOKEN = "circumvolve-token"
# The statuses DescribeInstances may give an instance on its way out.
GONE_STATUSES = ("Deleted", "Released", "Terminated")


def console_host_key(text: str) -> Optional[str]:
    """The host key cloud-init prints to the console between its SSH HOST
    KEY KEYS markers, ed25519 first."""
    if "-----BEGIN SSH HOST KEY KEYS-----" not in text:
        return None
    block = text.split("-----BEGIN SSH HOST KEY KEYS-----", 1)[1].split("-----END SSH HOST KEY KEYS-----", 1)[0]
    keys = []
    for line in block.splitlines():
        try:
            keys.append(norm_key(line))
        except ValueError:
            continue
    keys.sort(key=lambda k: not k.startswith("ssh-ed25519"))
    return keys[0] if keys else None


def auto_release_str(release_by: datetime) -> str:
    return release_by.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AlibabaVantage(VantagePoint):
    """An Alibaba Cloud ECS instance per lease (China, §19.10): a fresh IP
    each time, in the region the hosts file names. Each instance carries
    the run's tags and its RunInstances token as a tag, and an auto-release
    time the coordinator sets from the run's remaining VPS-hours, so the
    provider releases it even if every coordinator is gone. Its SSH host key
    comes from its console output. Only when the hosts file opts this
    vantage point in (allow_first_use_host_key) is the first key seen
    pinned, for an instance the run just created, when the console shows
    none within half the provisioning deadline; otherwise the provision
    fails, and the instance is deleted."""

    provisioned = True
    REQUIRED = ("region", "image_id", "instance_type", "security_group_id", "vswitch_id", "key_pair_name",
                "ssh_user", "ssh_key_file")

    def __init__(self, name: str, cfg: dict, api: EcsApi,
                 host_factory: Callable[[str, Optional[str], bool], RemoteHost],
                 country: str = "cn", provision_timeout_s: float = 600.0, poll_s: float = 5.0,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 utcnow: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        missing = [k for k in self.REQUIRED if not cfg.get(k)]
        if missing:
            raise ValueError(f"vantage point {name}: missing {', '.join(missing)}")
        self.name, self.country, self.cfg, self.api = name, country, cfg, api
        self.region = cfg["region"]
        self.allow_tofu = cfg.get("allow_first_use_host_key", False)
        if not isinstance(self.allow_tofu, bool):
            # A quoted "false" or a 0 must not turn first-use trust on.
            raise ValueError(f"vantage point {name}: allow_first_use_host_key must be true or false, "
                             f"not {self.allow_tofu!r}")
        self.host_factory = host_factory
        self.timeout, self.poll_s, self.clock, self.sleep, self.utcnow = \
            provision_timeout_s, poll_s, clock, sleep, utcnow

    def params(self) -> dict:
        c = self.cfg
        return {
            "image_id": c["image_id"], "instance_type": c["instance_type"],
            "security_group_id": c["security_group_id"], "vswitch_id": c["vswitch_id"],
            "key_pair_name": c["key_pair_name"],
            "internet_max_bandwidth_out": int(c.get("bandwidth_out_mbps", 10)),
        }

    def _run(self, token: str, tags: Dict[str, str], release_by: datetime) -> str:
        return self.api.run_instance(self.region, self.params(), {**tags, TAG_TOKEN: token},
                                     auto_release_str(release_by), f"qg-{self.name}", token)

    def recover(self, token, tags, release_by) -> str:
        return self._run(token, tags, release_by)

    def acquire(self, tags, release_by, token="", created=lambda iid: None, sending=lambda: None,
                now=None) -> Lease:
        # ECS keeps whole minutes, rounding down: the floor holds for what it
        # keeps.
        if release_by.replace(second=0, microsecond=0) < (now or self.utcnow()) + MIN_AUTO_RELEASE:
            raise ValueError(f"{self.name}: an auto-release before {MIN_AUTO_RELEASE} from now isn't allowed")
        token = token or os.urandom(8).hex()
        sending()  # from here on, an instance may exist under the token
        try:
            iid = self._run(token, tags, release_by)
        except Exception as e:
            # The call may have created an instance before failing. It isn't
            # asked again here: a resend can create a second instance if the
            # token's idempotency record has expired, so only the
            # coordinator resends, after charging a second window for it.
            raise ProvisionError(f"{self.name}: RunInstances: {e}; no ID under token {token}", [], False) from e
        verified = []  # set once a describe returns the auto-release it asked for
        try:
            created(iid)
            until = self.clock() + self.timeout  # one deadline for both waits
            ip = self._wait_running(iid, until, release_by, verified)
            host, key, source = self._wait_commands(iid, ip, until)
            return Lease(self.name, host, iid, self.region, provisioned=True, host_key=key or "",
                         host_key_source=source)
        except BaseException as e:
            # Bounded only once a describe has returned the release time it
            # asked for: a timeout, a pending instance, a failed lookup, a
            # missing or a mismatched time all leave it unbounded, unless one
            # more lookup now shows the time.
            unbounded = isinstance(e, Unbounded) or not (verified or auto_matches(
                self.reported_auto(iid), release_by.timestamp()))
            raise ProvisionError(f"{self.name}: {e}", [iid], self.delete_confirmed(iid),
                                 unbounded=unbounded) from e

    def reported_auto(self, instance_id: str) -> Optional[float]:
        try:
            got = [i for i in self.api.describe(self.region, ids=[instance_id]) if i.id == instance_id]
        except Exception:
            return None
        return parse_utc(got[0].auto_release) if got else None

    def _wait_running(self, iid: str, until: float, release_by: datetime, verified: list) -> str:
        while True:
            got = self.api.describe(self.region, ids=[iid])
            if got:
                # The run's whole VPS-hour bound rests on the provider
                # releasing the instance when asked: it must report that,
                # checked in every lookup, IP or not, so a bad report isn't
                # lost to a later lookup that fails. A mismatched time is
                # wrong in any status; a missing one only once it runs.
                at = parse_utc(got[0].auto_release)
                if at is not None and not auto_matches(at, release_by.timestamp()):
                    raise Unbounded(f"instance {iid} reports auto-release {got[0].auto_release}, not "
                                    f"{auto_release_str(release_by)}: its cost isn't bounded")
                if at is None and got[0].status == "Running":
                    raise Unbounded(f"instance {iid} reports no auto-release, not "
                                    f"{auto_release_str(release_by)}: its cost isn't bounded")
                if at is not None and not verified:
                    verified.append(True)
            if got and got[0].status == "Running" and got[0].public_ip:
                return got[0].public_ip
            if self.clock() >= until:
                raise RemoteError(f"instance {iid} not running with a public IP within {self.timeout:.0f}s")
            self.sleep(min(self.poll_s, max(0.0, until - self.clock())))

    def _wait_commands(self, iid: str, ip: str, until: float):
        tofu_after = until - self.timeout / 2
        host, source = None, ""
        while True:
            if host is None:
                try:
                    key = console_host_key(self.api.console_output(self.region, iid))
                except Exception:
                    key = None
                if key:
                    host, source = self.host_factory(ip, key, False), "console"
                elif self.allow_tofu and self.clock() >= tofu_after:
                    logger.warning("%s: %s showed no host key on its console; pinning the first key seen, as "
                                   "the hosts file allows", self.name, iid)
                    host, source = self.host_factory(ip, None, True), "first-use"
            if host is not None:
                try:
                    if host.run(["true"], 30).code == 0:
                        return host, getattr(host, "host_key", None), source
                except RemoteError:
                    pass
            if self.clock() >= until:
                if host is None:
                    raise RemoteError(f"{iid} showed no SSH host key on its console within {self.timeout:.0f}s, "
                                      "and first use isn't allowed for this vantage point")
                raise RemoteError(f"{ip} took no SSH command within {self.timeout:.0f}s")
            self.sleep(min(self.poll_s, max(0.0, until - self.clock())))

    def delete(self, instance_id: str) -> Optional[str]:
        try:
            self.api.delete(self.region, [instance_id])
            return "accepted"
        except Exception as e:
            if error_code(e) == NOT_FOUND_CODE:
                return "not_found"
            logger.error("%s: deleting %s: %s", self.name, instance_id, e)
            return None

    def account(self) -> Optional[str]:
        try:
            return self.api.account()
        except ImportError:
            raise  # a missing SDK is a broken install, not an unknown account
        except Exception as e:
            logger.error("%s: reading the account: %s", self.name, e)
            return None

    def created_interval(self, instance_id: str) -> Optional[tuple]:
        try:
            got = [i for i in self.api.describe(self.region, ids=[instance_id]) if i.id == instance_id]
        except Exception:
            return None
        return utc_interval(got[0].created) if got else None

    def server_now(self) -> Optional[float]:
        try:
            return self.api.server_time(self.region)
        except Exception as e:
            logger.error("%s: reading the provider's clock: %s", self.name, e)
            return None

    def confirm_gone(self, instance_id: str) -> Optional[bool]:
        try:
            got = self.api.describe(self.region, ids=[instance_id])
        except Exception as e:
            logger.error("%s: describing %s: %s", self.name, instance_id, e)
            return None
        return not any(i.id == instance_id and i.status not in GONE_STATUSES for i in got)

    def delete_confirmed(self, instance_id: str) -> bool:
        """A deletion accepted, then the instance's absence by its ID."""
        return self.delete(instance_id) == "accepted" and self.confirm_gone(instance_id) is True

    def release(self, lease: Lease) -> None:
        lease.host.close()
        if not self.delete_confirmed(lease.instance_id):
            raise RemoteError(f"{self.name}: {lease.instance_id} isn't confirmed deleted")

    def find(self, tags: Dict[str, str]) -> List["Instance"]:
        return self.api.describe(self.region, tags=tags)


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

    def run_instance(self, region, params, tags, auto_release, name, client_token) -> str:
        m = self._modules().models
        req = m.RunInstancesRequest(
            region_id=region, amount=1, instance_charge_type="PostPaid", internet_charge_type="PayByTraffic",
            auto_release_time=auto_release, instance_name=name, client_token=client_token,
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
                                    getattr(i, "creation_time", "") or "", getattr(i, "auto_release_time", "") or ""))
            if page * 100 >= (body.total_count or 0):
                return out
            page += 1

    def console_output(self, region, instance_id) -> str:
        import base64

        m = self._modules().models
        body = self._client(region).get_instance_console_output(
            m.GetInstanceConsoleOutputRequest(region_id=region, instance_id=instance_id)).body
        out = getattr(body, "console_output", "") or ""
        return base64.b64decode(out).decode("utf-8", "replace") if out else ""

    def account(self) -> Optional[str]:
        if not hasattr(self, "_account"):
            from alibabacloud_sts20150401.client import Client as StsClient

            s = self._modules()
            sts = StsClient(s.Config(credential=s.Credential(), endpoint="sts.aliyuncs.com"))
            self._account = str(sts.get_caller_identity().body.account_id)
        return self._account

    def server_time(self, region) -> Optional[float]:
        from email.utils import parsedate_to_datetime

        m = self._modules().models
        resp = self._client(region).describe_instances(m.DescribeInstancesRequest(region_id=region, page_size=1))
        date = {k.lower(): v for k, v in (getattr(resp, "headers", None) or {}).items()}.get("date")
        return parsedate_to_datetime(date).timestamp() if date else None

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


def load_hosts(cfg: dict, country: str, provision_timeout_s: float = 600.0, ecs: Optional[EcsApi] = None,
               ssh: Optional[Callable[..., RemoteHost]] = None) -> Hosts:
    """The test server and the country's vantage points from a hosts file's
    contents: a primary, and a confirmation vantage point where there is
    one. Russia starts on one standing machine (§19.8, §19.10), and its
    results stay unconfirmed until a second at another ISP is configured;
    China provisions both per run, so it must name both. The test server
    and a standing machine need a pinned host_key. Refuses Iran, and
    anything that looks like a secret."""
    _no_secrets(cfg)
    if country == "ir":
        raise Refused("Iran has no vantage point yet (§19.10): it comes later")
    ssh = ssh or (lambda addr, user, key, host_key=None, tofu=False:
                  SSHHost(addr, user, key, host_key=host_key, tofu=tofu))

    def pinned(where, d):
        if not d.get("host_key"):
            raise ValueError(f"hosts file: {where}.host_key is required: its SSH host key, pinned "
                             "(ssh-keyscan it over a trusted path)")
        try:
            return norm_key(d["host_key"])
        except ValueError as e:
            raise ValueError(f"hosts file: {where}.host_key: {e}") from e

    srv = cfg.get("server") or {}
    for k in ("address", "ssh_user", "ssh_key_file"):
        if not srv.get(k):
            raise ValueError(f"hosts file: server.{k} is required")
    server = ssh(srv["address"], srv["ssh_user"], srv["ssh_key_file"], pinned("server", srv))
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
                                       lambda ip, key, tofu, v=v: ssh(ip, v["ssh_user"], v["ssh_key_file"], key, tofu),
                                       country=country, provision_timeout_s=provision_timeout_s)
        elif kind == "standing":
            for k in ("address", "ssh_user", "ssh_key_file"):
                if not v.get(k):
                    raise ValueError(f"hosts file: {country}.{role}.{k} is required")
            out[role] = StandingVantage(name, country, ssh(v["address"], v["ssh_user"], v["ssh_key_file"],
                                                           pinned(f"{country}.{role}", v)))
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
