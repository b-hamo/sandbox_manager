"""Sandbox Manager: the Windows Sandbox part of the Runtime/Lifecycle Manager (WBS 3.1~3.3, 4.8, 5.9).

The Host (b-hamo/host_control) calls this in its own process (SCRP: Broker and Runtime Manager are
in-process function calls). Order proven end to end on 2026-09-29 (poc/sandbox-launch/tools/e2e_real.py):

    Host                                        SandboxManager
    ----                                        --------------
                                           ->   prepare()           workspace + Runner package
                                           ->   start()             wsb start, window, Host address
                                                                    from the running Sandbox, firewall check
    certificate with SAN = s.host_address,
    register session, write bootstrap to
    s.bootstrap_path (--bootstrap-out)     ->   publish_bootstrap() certificate + address, ready marker LAST
    Runner connects, Startup Verification,
    READY                                  ->   mark_ready()        delete the spent token file
    TERMINATE / failure / kill             ->   stop()              wsb stop, confirmed by `wsb list`
                                           ->   cleanup()           package, bootstrap, .wsb removed

Recovery while the Host is alive (the Host decides when; at most max_restarts per session, both counted):
    Runner died, Sandbox fine              ->   restart_runner(s, generation+1)   old Runner ended in the Guest,
                                                                    start script waits for a new bootstrap
    Sandbox unresponsive                   ->   reset_sandbox(s, generation+1)    old Sandbox stopped (confirmed),
                                                                    a new one started; returns its Host address
    then, as above: new bootstrap (new token, the new generation) -> publish_bootstrap() -> READY -> mark_ready()
The Guest is touched only through `wsb exec` with one fixed command (config.restart_command()).

Why the address comes after start: after a reboot the Default Switch does not exist until the first
Sandbox starts, and it comes back on a different subnet. The Guest start script therefore waits for
the ready marker instead of taking the address on its command line.

If the Host process dies its Sandbox can keep running. A new start preserves it
and reports occupied capacity. Explicit maintenance can call reclaim_orphans;
ordinary startup never authorizes recovery or termination of another session.

READY is never decided here: only the Host, after its own checks, may say so (SCRP).
The workspace holds a live token between publish_bootstrap() and mark_ready(), so it must not be
synced (OneDrive); the Guest sees only the two read-only folders.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import ssl
import threading
import time
from dataclasses import asdict, dataclass, field
from functools import wraps
from pathlib import Path
from typing import Callable, TypeVar

from . import config, window
from .errors import (INVALID_ARGUMENT, RUNTIME_START_FAILED, RUNTIME_UNAVAILABLE,
                                    SandboxManagerError)
from .firewall import FIX_COMMAND, FirewallCheck
from .inbox import InboxScanner, _within, check_inbox_root
from .shared import sweep_share
from .inputs import InputFile, check_file, sha256_of
from .programs import FoundProgram, check_program_root, cmd_setup, find_program, find_program_path
from .network import HostNetwork
from .process import process_started
from .wsb import WsbCli

RUNTIME_TYPE = "WINDOWS_SANDBOX"
TERMINATION_REASONS = ("TASK_COMPLETE", "USER_STOP", "SECURITY_VIOLATION", "TIMEOUT", "RUNTIME_ERROR")
ID_RE = re.compile(r"^[A-Z]{2,5}-[A-Za-z0-9]+(?:-[A-Za-z0-9]+){0,3}$")

PREPARED, STARTING, STARTED, RUNNING, RESTARTING, TERMINATED, FAILED = (
    "PREPARED", "STARTING", "STARTED", "RUNNING", "RESTARTING", "TERMINATED", "FAILED")
# A Sandbox may be up; stop() has not confirmed it gone. RESTARTING is live: a dead Runner is not a dead Host.
LIVE_STATES = (STARTING, STARTED, RUNNING, RESTARTING)


def default_root() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "SecureCUA" / "sandbox-manager"


F = TypeVar("F", bound=Callable)


def _locked(fn: F) -> F:
    """One call at a time per session (issue #3).

    The Host calls this class from worker threads (asyncio.to_thread). Right after READY a session
    can end, so mark_ready() and stop() may arrive together from two threads and interleave their
    state.json writes. Reentrant: start() calls stop() itself when it fails.
    A stop() that arrives while start() is still running waits for it; the Host does not do that
    (host_control lifecycle.py waits for start() first).
    """
    @wraps(fn)
    def wrapper(self: "SandboxManager", s: "SandboxSession", *args, **kwargs):
        with self._lock_for(s.session_id):
            return fn(self, s, *args, **kwargs)
    return wrapper  # type: ignore[return-value]


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


_sha256 = sha256_of


@dataclass
class SandboxSession:
    session_id: str
    runtime_id: str
    generation: int
    dir: Path
    state: str = PREPARED
    runtime_type: str = RUNTIME_TYPE
    host_address: str | None = None
    sandbox_id: str | None = None
    guest_ip: str | None = None
    runner_sha256: str | None = None
    termination_reason: str | None = None
    owner: dict | None = None                    # {"pid", "started"} of the Host process that prepared it
    restarts: int = 0                            # restart_runner() + reset_sandbox() calls so far
    # Copies of user files the task needs: [{"name", "size", "sha256"}, plus "source" and "registered_at"
    # for a registered file (inputs.register_input)]. The Host path is not kept: it can be sensitive,
    # and the Guest only ever sees the copy.
    input_files: list = field(default_factory=list)
    # The shared inbox folder (prepare(inbox=...)), mapped read-only at config.GUEST_INBOX; its finished
    # files, as listed by scan_inbox(): [{"name", "size", "sha256", "from": "inbox", "registered_at"}].
    inbox: str | None = None
    inbox_files: list = field(default_factory=list)
    # The per-session shared folder (prepare(shared=...), shared.make_share), mapped writable at
    # config.GUEST_SHARED. Not removed by cleanup(): the Host calls shared.finish_shared() for it.
    shared: str | None = None
    # Programs installed on this PC, shared read-only into the running Sandbox (share_program, programs.py):
    # [{"name", "host_root", "guest_root", "hard_links", "shared_at"}]. Not part of the .wsb: added while running.
    programs: list = field(default_factory=list)
    app_preparations: dict = field(default_factory=dict)
    timings: dict = field(default_factory=dict)
    events: list = field(default_factory=list)
    micro_vm: dict | None = None               # immutable VM ownership + relay binding for this session

    @property
    def package_dir(self) -> Path:
        return self.dir / "package"

    @property
    def bootstrap_dir(self) -> Path:
        return self.dir / "bootstrap"

    @property
    def bootstrap_path(self) -> Path:
        """Where the Host must write bootstrap.json (host/sender.py --bootstrap-out)."""
        return self.bootstrap_dir / config.BOOTSTRAP_NAME

    @property
    def ready_path(self) -> Path:
        return self.bootstrap_dir / config.READY_NAME

    @property
    def wsb_path(self) -> Path:
        return self.dir / "sandbox.wsb"

    @property
    def input_dir(self) -> Path:
        return self.dir / "input"

    @property
    def guest_input_paths(self) -> list[str]:
        """Where the Guest sees each input file (read-only), to tell the Agent."""
        return [f"{config.GUEST_INPUT}\\{f['name']}" for f in self.input_files]

    @property
    def inputs_enabled(self) -> bool:
        return bool(self.input_files) or self.inbox is not None

    def to_json(self) -> dict:
        d = asdict(self)
        d["dir"] = str(self.dir)
        return d


class SandboxManager:
    def __init__(self, root: Path | None = None, *, wsb: WsbCli | None = None, network: HostNetwork | None = None,
                 firewall: FirewallCheck | None = None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 ip_wait_s: float = 120, stop_verify_s: float = 30, firewall_wait_s: float = 20,
                 process_started: Callable[[int], int | None] = process_started, max_restarts: int = 3,
                 log: Callable[[str], None] | None = None, window_behind: bool = True):
        self.root = (root or default_root()).resolve()
        onedrive = os.environ.get("OneDrive")
        if onedrive and str(self.root).lower().startswith(str(Path(onedrive).resolve()).lower()):
            # PoC finding: a synced folder would upload the live session token.
            raise SandboxManagerError(INVALID_ARGUMENT, f"workspace must not be inside OneDrive: {self.root}")
        self.wsb = wsb or WsbCli()
        self.net = network or HostNetwork()
        self.firewall = firewall or FirewallCheck()
        self.clock, self.sleep = clock, sleep
        # First start after a reboot took 51 s to get an address (it creates the switch).
        self.ip_wait_s, self.stop_verify_s = ip_wait_s, stop_verify_s
        # tools/install_firewall.ps1's watcher rebinds rules within ~5 s of the adapter appearing.
        self.firewall_wait_s = firewall_wait_s
        self.process_started = process_started
        # Safety cap per session (D-7). The Host's own policy decides when to restart; this only stops a loop.
        self.max_restarts = max_restarts
        self.log = log or (lambda msg: None)
        # 배주한 요청 2026-10-12: the Sandbox window opens behind the user's work, not in front (window.py).
        self.window_behind = window_behind
        self._t0: dict[str, float] = {}
        self._locks: dict[str, threading.RLock] = {}
        self._locks_guard = threading.Lock()
        self._inbox_scanners: dict[str, InboxScanner] = {}
        self._window_monitors: dict[str, object] = {}

    def _lock_for(self, session_id: str) -> threading.RLock:
        with self._locks_guard:
            return self._locks.setdefault(session_id, threading.RLock())

    # ------------------------------------------------------------------ bookkeeping
    def _save(self, s: SandboxSession) -> None:
        # A name no other thread or process uses, so two writers never share one temp file.
        tmp = s.dir / f"state.json.{os.getpid()}.{threading.get_ident()}.tmp"
        tmp.write_text(json.dumps(s.to_json(), ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(s.dir / "state.json")

    def _event(self, s: SandboxSession, kind: str, **fields) -> None:
        s.events.append({"at": _now(), "kind": kind, **fields})
        self._save(s)
        detail = " ".join(f"{k}={v}" for k, v in fields.items())
        self.log(f"[{s.session_id}] {kind} {detail}".rstrip())

    def _state(self, s: SandboxSession, new: str, **fields) -> None:
        old, s.state = s.state, new
        self._event(s, "STATE", **{"from": old, "to": new}, **fields)

    def _mark(self, s: SandboxSession, name: str) -> None:
        """Seconds since prepare() in this process (timings are for reports, not decisions)."""
        s.timings[name] = round(self.clock() - self._t0.setdefault(s.session_id, self.clock()), 2)

    def _need(self, s: SandboxSession, *states: str) -> None:
        if s.state not in states:
            raise SandboxManagerError(INVALID_ARGUMENT, f"session is {s.state}, expected {' or '.join(states)}")

    def load(self, session_id: str) -> SandboxSession:
        if not ID_RE.match(session_id):
            raise SandboxManagerError(INVALID_ARGUMENT, f"bad session id {session_id!r}")
        path = self.root / "sessions" / session_id / "state.json"
        if not path.exists():
            raise SandboxManagerError(INVALID_ARGUMENT, f"unknown session {session_id}")
        d = json.loads(path.read_text(encoding="utf-8"))
        d["dir"] = Path(d["dir"])
        return SandboxSession(**d)

    # ------------------------------------------------------------------ orphans
    def _me(self) -> dict:
        pid = os.getpid()
        try:
            started = self.process_started(pid)
        except OSError:
            started = None
        return {"pid": pid, "started": started}

    def _owner_alive(self, owner: dict | None) -> bool:
        """False only when the owner is surely gone. When in doubt, alive: never stop a live Host's Sandbox."""
        if not owner:
            return False                              # recorded before owners were (orphan from an older version)
        try:
            now = self.process_started(owner["pid"])
        except OSError:
            return True
        if now is None:
            return False
        return owner.get("started") is None or now == owner["started"]   # different start time: PID reused

    def reclaim_orphans(self) -> list[str]:
        """Stop and clean up Sandboxes whose Host process died before stop(). Returns their session IDs.

        Explicit maintenance only, never called by start(). Only sessions recorded here are touched;
        a Sandbox without a record (started by hand or another tool) is left alone.
        """
        reclaimed = []
        sessions = self.root / "sessions"
        for path in sorted(sessions.glob("*/state.json")) if sessions.is_dir() else ():
            sid = path.parent.name
            try:
                d = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                self.log(f"[{sid}] ORPHAN_SCAN_SKIPPED unreadable state.json: {exc}")
                continue
            if d.get("state") not in LIVE_STATES or self._owner_alive(d.get("owner")):
                continue
            with self._lock_for(sid):
                s = self.load(sid)                            # re-read under the lock
                if s.state not in LIVE_STATES or self._owner_alive(s.owner):
                    continue
                self._event(s, "ORPHAN_RECLAIMED", owner=s.owner, sandbox_id=s.sandbox_id)
                try:
                    self.stop(s, "RUNTIME_ERROR", emergency=True)
                except SandboxManagerError as exc:
                    self.log(f"[{sid}] ORPHAN_STOP_FAILED {exc.message}")   # still listed: start() will refuse
                    continue
                self.cleanup(s)
                reclaimed.append(sid)
        return reclaimed

    # ------------------------------------------------------------------ lifecycle
    def prepare(self, session_id: str, runtime_id: str, generation: int, runner_exe: Path, *,
                input_files: list | None = None, inbox: Path | str | None = None,
                shared: Path | str | None = None) -> SandboxSession:
        """Create the session workspace with the Runner package. Starts nothing.

        inbox: a fixed Host folder the Agent downloads into, mapped read-only and live at
        config.GUEST_INBOX (see inbox.py; the Host runs an inbox.InboxWatcher for the session).

        shared: this session's new shared folder from shared.make_share(), mapped writable at
        config.GUEST_SHARED; the Guest mirrors its Desktop\\Shared into it (see shared.py).

        input_files: user files the task needs, each an inputs.InputFile (register_input: size and
        SHA-256 recorded when the Host approved it) or a plain path (hashed now). Each is COPIED into
        the workspace and shown to the Guest read-only under config.GUEST_INPUT (s.guest_input_paths);
        the original is never mapped. A registered file whose copy is not the registered bytes is
        refused. The Guest start script copies them on to the Guest desktop and checks size and
        SHA-256 again (config.START_PS1). Whether a file may be handed over at all is the Host's
        policy decision; this only refuses what cannot be copied safely.
        """
        for value, what in ((session_id, "session_id"), (runtime_id, "runtime_id")):
            if not isinstance(value, str) or not ID_RE.match(value):
                raise SandboxManagerError(INVALID_ARGUMENT, f"bad {what} {value!r}")
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
            raise SandboxManagerError(INVALID_ARGUMENT, f"generation must be an integer >= 1, got {generation!r}")
        runner_exe = Path(runner_exe)
        if not runner_exe.is_file():
            raise SandboxManagerError(INVALID_ARGUMENT, f"Runner exe not found: {runner_exe}")
        sources = self._check_inputs(input_files or [])
        inbox_root = check_inbox_root(inbox) if inbox is not None else None
        if inbox_root is not None and (_within(self.root, inbox_root) or _within(inbox_root, self.root)):
            raise SandboxManagerError(INVALID_ARGUMENT, f"inbox must be separate from the workspace: {inbox_root}")
        shared_root = check_inbox_root(shared) if shared is not None else None
        if shared_root is not None:
            if _within(self.root, shared_root) or _within(shared_root, self.root):
                raise SandboxManagerError(INVALID_ARGUMENT, f"shared folder must be separate from the workspace: {shared_root}")
            if inbox_root is not None and (_within(shared_root, inbox_root) or _within(inbox_root, shared_root)):
                raise SandboxManagerError(INVALID_ARGUMENT, f"shared folder must be separate from the inbox: {shared_root}")

        with self._lock_for(session_id):
            return self._prepare_locked(session_id, runtime_id, generation, runner_exe, sources, inbox_root,
                                        shared_root)

    @staticmethod
    def _check_inputs(files: list) -> list[tuple[Path, InputFile | None]]:
        sources, names, total = [], set(), 0
        for f in files:
            registered = f if isinstance(f, InputFile) else None
            p = Path(registered.path if registered else f)
            st = check_file(p)
            if p.name.lower() in names:                     # Windows names are case-insensitive
                raise SandboxManagerError(INVALID_ARGUMENT, f"two input files are both named {p.name!r}")
            total += st.st_size
            if total > config.INPUT_TOTAL_MAX:
                raise SandboxManagerError(INVALID_ARGUMENT, f"input files exceed {config.INPUT_TOTAL_MAX} bytes in total")
            names.add(p.name.lower())
            sources.append((p, registered))
        return sources

    def _prepare_locked(self, session_id: str, runtime_id: str, generation: int, runner_exe: Path,
                        sources: list[tuple[Path, InputFile | None]], inbox_root: Path | None = None,
                        shared_root: Path | None = None) -> SandboxSession:
        directory = self.root / "sessions" / session_id
        if directory.exists():
            raise SandboxManagerError(INVALID_ARGUMENT, f"session {session_id} already exists")
        s = SandboxSession(session_id, runtime_id, generation, directory, owner=self._me(),
                           inbox=str(inbox_root) if inbox_root else None,
                           shared=str(shared_root) if shared_root else None)
        s.package_dir.mkdir(parents=True)
        s.bootstrap_dir.mkdir()
        self._t0[session_id] = self.clock()

        shutil.copy2(runner_exe, s.package_dir / config.RUNNER_NAME)
        (s.package_dir / config.START_SCRIPT).write_text(config.START_PS1, encoding="utf-8-sig")
        (s.package_dir / config.RESTART_SCRIPT).write_text(config.RESTART_PS1, encoding="utf-8-sig")
        s.runner_sha256 = _sha256(s.package_dir / config.RUNNER_NAME)   # J-3: this session runs this exact build
        if sources:
            try:
                self._copy_inputs(s, sources)
            except (OSError, SandboxManagerError) as exc:
                shutil.rmtree(directory, ignore_errors=True)  # nothing half-prepared is left behind
                if isinstance(exc, SandboxManagerError):
                    raise
                raise SandboxManagerError(INVALID_ARGUMENT, f"could not copy input file: {exc}") from None
        if s.inputs_enabled:
            (s.package_dir / config.INPUT_WATCH_SCRIPT).write_text(config.INPUT_WATCH_PS1, encoding="utf-8-sig")
            self._write_manifest(s)
            if s.inbox:
                self._inbox_scanners[session_id] = InboxScanner(Path(s.inbox), self.clock)
        if s.shared:
            (s.package_dir / config.SHARED_MIRROR_SCRIPT).write_text(config.SHARED_MIRROR_PS1, encoding="utf-8-sig")
        self._event(s, "PREPARED", runner_sha256=s.runner_sha256, inbox=s.inbox, shared=s.shared)
        return s

    def _write_manifest(self, s: SandboxSession) -> None:
        """What the Guest watcher checks its desktop copies against. In the package folder (live), not among
        the user's files. Written in place: the Host cannot rename inside a mapped folder; a half-written file
        fails to parse in the Guest, which simply reads it again a second later."""
        manifest = [{k: f[k] for k in ("name", "size", "sha256")} | {"from": f.get("from", "input")}
                    for f in s.input_files + s.inbox_files]
        (s.package_dir / config.INPUT_MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")

    @_locked
    def scan_inbox(self, s: SandboxSession) -> list[tuple[str, dict]]:
        """One look at the shared inbox (inbox.InboxWatcher calls this every second): delete links, list
        finished files with their SHA-256, update the manifest the Guest reads. Returns the events."""
        if not s.inbox or s.state not in LIVE_STATES + (PREPARED,):
            return []
        scanner = self._inbox_scanners.setdefault(s.session_id, InboxScanner(Path(s.inbox), self.clock))
        changed, events = scanner.scan()
        if changed:
            s.inbox_files = [{k: v for k, v in e.items() if k != "mtime_ns"} for e in scanner.listed.values()]
            self._write_manifest(s)
        for kind, fields in events:
            self._event(s, kind, **fields)
        return events

    @_locked
    def sweep_shared(self, s: SandboxSession) -> list[tuple[str, dict]]:
        """One look at the shared folder (SharedWatcher, every second): delete any link that appeared."""
        if not s.shared or s.state not in LIVE_STATES + (PREPARED,):
            return []
        events = sweep_share(s.shared)
        for kind, fields in events:
            self._event(s, kind, **fields)
        return events

    @_locked
    def prepare_apps(self, s: SandboxSession, apps: list[str]) -> dict:
        from .app_preparation import prepare_apps
        self._need(s, STARTED, RUNNING)
        if (not isinstance(apps, list) or len(apps) > 16 or
                any(not isinstance(name, str) or not 1 <= len(name.strip()) <= 64 for name in apps)):
            raise SandboxManagerError(INVALID_ARGUMENT, "apps must contain at most 16 application names")
        if not self.is_running(s):
            raise SandboxManagerError(RUNTIME_UNAVAILABLE, "bound runtime is not running")
        return prepare_apps(self, s, apps)

    def _sync_app_package(self, s: SandboxSession) -> None:
        config.check_contents(s.package_dir)

    def _app_guest_exit(self, s: SandboxSession, script: str) -> int:
        import base64
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        return self.wsb.exec(s.sandbox_id,
                            "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encoded,
                            logon_wait_s=0, timeout=120)

    @_locked
    def share_program(self, s: SandboxSession, name: str | None = None,
                      executable: str | None = None, install_root: str | None = None) -> dict:
        """Share an installed program (programs.PROGRAMS) into the running Sandbox, read-only.

        Returns programs.FoundProgram.for_agent(): Guest folder, exe, PATH entries, env and a cmd line
        that sets them, plus "cmd_setup_all" for every program shared so far. Asking the person first
        is the Host's job. Sharing the same program again returns the same answer.
        """
        self._need(s, STARTED, RUNNING)
        if not self.is_running(s):
            raise SandboxManagerError(RUNTIME_UNAVAILABLE, f"sandbox {s.sandbox_id} is not running")
        if bool(name) == bool(executable) or (install_root is not None and executable is None):
            raise SandboxManagerError(INVALID_ARGUMENT, "provide either program or executable, with optional install_root")
        explicit = find_program_path(executable, install_root) if executable else None
        if explicit:
            name = explicit.name
        for p in s.programs:
            if p["name"] == name:
                if p.get("status") == "UNKNOWN":
                    raise SandboxManagerError(RUNTIME_UNAVAILABLE, "previous application mount is uncertain; inspect it without replay")
                return self._program_answer(s, FoundProgram(name, Path(p["host_root"]), p["exe"], source=p.get("source", "installed")))
        found = explicit or find_program(name, check=check_program_root)
        row = {"name": name, "host_root": str(found.root), "exe": found.exe,
                           "guest_root": found.guest_root, "hard_links": found.hard_links, "source": found.source,
                           "shared_at": _now()}
        if explicit:
            row["status"] = "UNKNOWN"
            s.programs.append(row)
            self._event(s, "PROGRAM_SHARE_PENDING", name=name, host_root=str(found.root), read_only=True)
        self.wsb.share(s.sandbox_id, str(found.root.resolve()), found.guest_root)
        if explicit:
            row["status"] = "SHARED"
        else:
            s.programs.append(row)
        self._event(s, "PROGRAM_SHARED", name=name, host_root=str(found.root), guest_root=found.guest_root,
                    read_only=True, hard_links=found.hard_links, source=found.source)
        return self._program_answer(s, found)

    def _program_answer(self, s: SandboxSession, found: FoundProgram) -> dict:
        from .program_dependencies import prepare
        answer = found.for_agent()
        answer["cmd_setup_all"] = cmd_setup([FoundProgram(p["name"], Path(p["host_root"]), p["exe"], source=p.get("source", "installed"))
                                             for p in s.programs if p.get("status") != "UNKNOWN"])
        answer["dependencies"] = prepare(self, s, found)
        return answer

    def _reshare_programs(self, s: SandboxSession) -> None:
        """A reset Sandbox is a new one: give it the programs the old one had (checked again)."""
        for p in list(s.programs):
            try:
                if p.get("source") == "explicit_path":
                    found = find_program_path(str(Path(p["host_root"]) / p["exe"]), p["host_root"])
                else:
                    found = find_program(p["name"], check=check_program_root)
                self.wsb.share(s.sandbox_id, str(found.root.resolve()), found.guest_root)   # real path (MSIX redirects AppData)
                self._event(s, "PROGRAM_SHARED", name=p["name"], host_root=str(found.root),
                            guest_root=found.guest_root, read_only=True, again=True)
                self._program_answer(s, found)  # reprepare new Guest generation
            except SandboxManagerError as exc:
                s.programs.remove(p)
                self._event(s, "PROGRAM_SHARE_FAILED", name=p["name"], error=exc.message)

    def _copy_inputs(self, s: SandboxSession, sources: list[tuple[Path, InputFile | None]]) -> None:
        s.input_dir.mkdir()
        total = 0
        for src, registered in sources:
            dst = s.input_dir / src.name
            shutil.copyfile(src, dst)                         # a new file: no link back to the original
            size = dst.stat().st_size
            total += size
            if size > config.INPUT_FILE_MAX or total > config.INPUT_TOTAL_MAX:   # it grew after the check
                raise SandboxManagerError(INVALID_ARGUMENT, f"input file {src.name!r} grew past the size limit")
            entry = {"name": src.name, "size": size, "sha256": _sha256(dst)}
            if registered is not None:
                if (entry["size"], entry["sha256"]) != (registered.size, registered.sha256):
                    raise SandboxManagerError(INVALID_ARGUMENT,
                                              f"input file {src.name!r} changed since it was registered")
                entry.update(source=registered.source, registered_at=registered.registered_at)
            s.input_files.append(entry)
        config.check_contents(s.input_dir)
        self._event(s, "INPUT_FILES_COPIED", count=len(s.input_files), total_bytes=total,
                    names=[f["name"] for f in s.input_files])

    @_locked
    def start(self, s: SandboxSession) -> str:
        """Start the Sandbox and return the Host address the Runner must dial.

        The Runner cannot start yet: the Guest script waits for publish_bootstrap().
        """
        from .allocation import windows_sandbox_slot
        with windows_sandbox_slot():
            return self._start_reserved(s)

    def _start_reserved(self, s: SandboxSession) -> str:
        self._need(s, PREPARED)
        running = self.wsb.running()
        if running:
            # One Windows Sandbox per PC (PoC). A second session needs another Runtime (미결 13).
            # Either a live Host owns it, or nobody here started it: refuse, never stop it.
            raise SandboxManagerError(RUNTIME_UNAVAILABLE, f"a Windows Sandbox is already running: {sorted(running)}"
                                      " (preserved; no compatible alternative runtime is configured)")

        mappings = [config.Mapping(s.package_dir, config.GUEST_PACKAGE), config.Mapping(s.bootstrap_dir, config.GUEST_BOOTSTRAP)]
        if s.input_files:
            mappings.append(config.Mapping(s.input_dir, config.GUEST_INPUT))
        inbox = config.Mapping(Path(s.inbox), config.GUEST_INBOX) if s.inbox else None
        shared = config.Mapping(Path(s.shared), config.GUEST_SHARED) if s.shared else None
        xml = config.build_wsb(mappings, config.logon_command(), workspace=s.dir, inbox=inbox, shared=shared)
        s.wsb_path.write_text(xml, encoding="utf-8")        # no secrets in it; kept until cleanup for audit
        self._state(s, STARTING)
        try:
            s.sandbox_id = self.wsb.start(xml)
            self._mark(s, "sandbox_started")
            self._event(s, "SANDBOX_STARTED", sandbox_id=s.sandbox_id)
            # Observe before connect so a quick user close during startup is not missed.
            watch = getattr(self.wsb, "watch_window", None)
            if watch is not None:
                self._window_monitors[s.session_id] = watch(s.sandbox_id, log=self.log)
            user_window = window.foreground() if self.window_behind else None
            self.wsb.connect(s.sandbox_id)                   # LogonCommand waits for the window (PoC)
            if user_window:
                window.keep_behind(user_window, log=self.log)  # never minimized: the Guest screen must stay drawn

            deadline = self.clock() + self.ip_wait_s
            while not s.guest_ip and self.clock() < deadline:
                s.guest_ip = self.wsb.ip(s.sandbox_id)
                if not s.guest_ip:
                    self.sleep(2)
            if not s.guest_ip:
                raise SandboxManagerError(RUNTIME_START_FAILED, f"no Guest IPv4 within {self.ip_wait_s}s")
            toward = self.net.toward(s.guest_ip)
            switch = self.net.switch_ipv4()
            if toward != switch:
                # Only the switch path is covered by the Host firewall rules; a LAN route is not (NAT).
                raise SandboxManagerError(RUNTIME_START_FAILED,
                                          f"Guest is reached via {toward}, not the Sandbox switch address {switch}")
            s.host_address = config.check_ipv4(toward)
            self._mark(s, "network_confirmed")

            # The adapter exists only now after a reboot; give the rebind watcher time to catch up.
            deadline = self.clock() + self.firewall_wait_s
            problems = self.firewall.problems()
            while problems and self.clock() < deadline:
                self.sleep(2)
                problems = self.firewall.problems()
            if problems:
                raise SandboxManagerError(RUNTIME_UNAVAILABLE,
                                          "firewall not ready: " + "; ".join(problems)
                                          + f". Fix as administrator: {FIX_COMMAND} "
                                          "(or run tools/install_firewall.ps1 once so this is repaired automatically)")
            self._state(s, STARTED, guest_ip=s.guest_ip, host_address=s.host_address)
            return s.host_address
        except SandboxManagerError as exc:
            self._fail(s, exc)
            raise

    @_locked
    def publish_bootstrap(self, s: SandboxSession, host_cert_pem: str) -> None:
        """Hand the Guest what the Runner needs, after the Host wrote bootstrap.json. Marker goes last.

        Files are written directly: while a folder is mapped, the Host cannot rename inside it (PoC),
        so write-then-rename is impossible and the marker plays that role.
        Also the second half of restart_runner(): the Guest start script is waiting for this marker.
        """
        self._need(s, STARTED, RESTARTING)
        try:
            cert_der = ssl.PEM_cert_to_DER_cert(host_cert_pem)
        except (ValueError, TypeError):
            raise SandboxManagerError(INVALID_ARGUMENT, "host_cert_pem is not a PEM certificate") from None
        if "PRIVATE KEY" in host_cert_pem:
            raise SandboxManagerError(INVALID_ARGUMENT, "host_cert_pem contains a private key; pass the certificate only")
        if not s.bootstrap_path.is_file():
            raise SandboxManagerError(INVALID_ARGUMENT, f"Host has not written the bootstrap yet: {s.bootstrap_path}")
        try:
            json.loads(s.bootstrap_path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise SandboxManagerError(INVALID_ARGUMENT, "bootstrap.json is not complete JSON yet") from None

        (s.bootstrap_dir / config.CERT_NAME).write_bytes(cert_der)
        (s.bootstrap_dir / config.ADDRESS_NAME).write_text(s.host_address, encoding="ascii")
        for mapped in (s.package_dir, s.bootstrap_dir) + ((s.input_dir,) if s.input_files else ()):   # re-check
            config.check_contents(mapped)
        s.ready_path.write_text("", encoding="ascii")
        self._mark(s, "bootstrap_published")
        self._state(s, RUNNING)

    @_locked
    def mark_ready(self, s: SandboxSession) -> None:
        """The Host has verified the Runner. The bootstrap token is spent; remove the file the Guest can read.

        If the session already ended (stop() won the race), stop() has removed the file: nothing to do.
        """
        if s.state in (TERMINATED, FAILED):
            return
        self._need(s, RUNNING)
        s.ready_path.unlink(missing_ok=True)
        if s.bootstrap_path.exists():
            s.bootstrap_path.unlink()          # delete works on a mapped folder while running; rename does not (PoC)
            self._event(s, "BOOTSTRAP_TOKEN_REMOVED")
        self._mark(s, "ready")

    @_locked
    def is_running(self, s: SandboxSession) -> bool:
        return bool(s.sandbox_id) and s.sandbox_id in self.wsb.running()

    def window_state(self, s: SandboxSession) -> str:
        """UNSEEN/OPEN/MISSING/CLOSED/UNKNOWN; UNAVAILABLE for a backend without window observation.

        Nonblocking: Host may poll while start/recovery holds the session lock.
        MISSING is a close grace period; defer recovery until it resolves.
        """
        monitor = self._window_monitors.get(s.session_id)
        return monitor.state if monitor is not None else "UNAVAILABLE"

    @_locked
    def stop(self, s: SandboxSession, reason: str, *, emergency: bool = False) -> SandboxSession:
        """Stop and confirm on the Host. The Host sends TERMINATE first unless it is an emergency;
        a Runner's TERMINATE_RESULT is never proof that the Sandbox is gone."""
        if reason not in TERMINATION_REASONS:
            raise SandboxManagerError(INVALID_ARGUMENT, f"reason must be one of {TERMINATION_REASONS}")
        if s.state in (TERMINATED, FAILED):
            return s
        self._event(s, "STOP_REQUESTED", reason=reason, emergency=emergency)
        t0 = self.clock()
        self._stop_sandbox(s)
        s.termination_reason = reason
        self._mark(s, "terminated")
        self._state(s, TERMINATED, reason=reason, verified_by="wsb list", stop_s=round(self.clock() - t0, 2))
        return s

    def _stop_sandbox(self, s: SandboxSession) -> None:
        """Remove what the Guest could still read, stop the Sandbox, return only once `wsb list` drops it."""
        monitor = self._window_monitors.pop(s.session_id, None)
        if monitor is not None:
            monitor.stop()
        s.ready_path.unlink(missing_ok=True)
        s.bootstrap_path.unlink(missing_ok=True)
        if not s.sandbox_id:
            return
        if s.sandbox_id in self.wsb.running():
            try:
                self.wsb.stop(s.sandbox_id)
            except SandboxManagerError as exc:
                self._event(s, "WSB_STOP_ERROR", error=exc.message)
        deadline = self.clock() + self.stop_verify_s
        while s.sandbox_id in self.wsb.running():
            if self.clock() > deadline:
                self._event(s, "STOP_NOT_CONFIRMED", sandbox_id=s.sandbox_id)
                raise SandboxManagerError(RUNTIME_UNAVAILABLE,
                                          f"sandbox {s.sandbox_id} still listed after {self.stop_verify_s}s")
            self.sleep(1)

    # ------------------------------------------------------------------ recovery (Host decides when)
    def _begin_recovery(self, s: SandboxSession, generation: int, *states: str) -> None:
        if self.window_state(s) in ("MISSING", "CLOSED"):
            raise SandboxManagerError(RUNTIME_UNAVAILABLE, "Sandbox window is closing; recovery refused")
        self._need(s, *states)
        if not isinstance(generation, int) or isinstance(generation, bool) or generation <= s.generation:
            raise SandboxManagerError(INVALID_ARGUMENT,
                                      f"generation must be an integer above {s.generation}, got {generation!r}")
        if s.restarts >= self.max_restarts:
            raise SandboxManagerError(RUNTIME_UNAVAILABLE,
                                      f"restart limit reached ({s.restarts}/{self.max_restarts}); stop the session")

    @_locked
    def restart_runner(self, s: SandboxSession, generation: int) -> None:
        """The Runner died or stopped answering; the Sandbox itself is fine.

        Ends the old Runner in the Guest and starts the Guest start script again, which waits for the
        new ready marker. The Host then writes bootstrap.json for `generation` (new token) and calls
        publish_bootstrap(); after READY, mark_ready(). Clicks or keys in flight are not replayed here.
        """
        self._begin_recovery(s, generation, RUNNING, RESTARTING)
        if not self.is_running(s):
            raise SandboxManagerError(RUNTIME_UNAVAILABLE, f"sandbox {s.sandbox_id} is gone; use reset_sandbox() or stop()")
        s.ready_path.unlink(missing_ok=True)                 # the Guest must wait for the NEW bootstrap
        s.bootstrap_path.unlink(missing_ok=True)
        s.restarts += 1
        old, s.generation = s.generation, generation
        self._state(s, RESTARTING, recovery="runner", generation_from=old, generation=generation, restarts=s.restarts)
        code = self.wsb.exec(s.sandbox_id, config.restart_command())
        if code != 0:
            self._event(s, "RUNNER_RESTART_FAILED", exit_code=code)
            raise SandboxManagerError(RUNTIME_START_FAILED,
                                      f"Guest restart script exit {code} (3: old Runner would not end); "
                                      "try reset_sandbox() or stop()")
        self._event(s, "RUNNER_RESTARTED", detail="waiting for the new bootstrap")

    @_locked
    def reset_sandbox(self, s: SandboxSession, generation: int) -> str:
        """The Sandbox is unresponsive: stop it (confirmed by `wsb list`) and start a fresh one.

        Returns the new Host address, exactly like start(); the Host then makes a certificate for it
        (the address may change), writes bootstrap.json for `generation` and calls publish_bootstrap().
        If the old Sandbox will not stop, raises RUNTIME_UNAVAILABLE and changes nothing else.
        """
        self._begin_recovery(s, generation, STARTED, RUNNING, RESTARTING)
        old_id = s.sandbox_id
        self._stop_sandbox(s)
        s.restarts += 1
        old, s.generation = s.generation, generation
        s.sandbox_id = s.guest_ip = s.host_address = None
        self._state(s, PREPARED, recovery="sandbox", old_sandbox_id=old_id, generation_from=old, generation=generation,
                    restarts=s.restarts)
        address = self.start(s)
        self._reshare_programs(s)
        return address

    def _fail(self, s: SandboxSession, exc: SandboxManagerError) -> None:
        """Never leave a Sandbox running after a failed start."""
        self._event(s, "START_FAILED", code=exc.code, error=exc.message)
        try:
            self.stop(s, "RUNTIME_ERROR", emergency=True)
        except SandboxManagerError as stop_exc:
            self._event(s, "STOP_AFTER_FAILURE_FAILED", error=stop_exc.message)
            return                                        # still listed: do not claim FAILED-and-gone
        self._state(s, FAILED)

    @_locked
    def cleanup(self, s: SandboxSession) -> dict:
        if s.state not in (TERMINATED, FAILED, PREPARED):
            raise SandboxManagerError(INVALID_ARGUMENT, f"session is {s.state}; stop it first")
        removed, failed = [], []
        for target in (s.bootstrap_dir, s.package_dir, s.input_dir, s.wsb_path, s.dir / "app-staging"):
            if not target.exists():
                continue
            try:
                if not target.resolve().is_relative_to(s.dir.resolve()):
                    raise OSError("cleanup target escapes session directory")
                shutil.rmtree(target) if target.is_dir() else target.unlink()
                removed.append(target.name)
            except OSError as exc:
                failed.append(f"{target.name}: {exc}")
        result = {"at": _now(), "removed": removed, "failed": failed}
        self._event(s, "CLEANUP", removed=removed, failed=failed)   # state.json stays as the audit record
        return result
