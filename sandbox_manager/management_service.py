"""Medium client of the installed micro_VM management worker.

Only bytes cross the privilege boundary for file projection. Neither local
source paths nor native CLI arguments are sent to the privileged service.
The protected native client authenticates the same-SID High server executable
before sending a capability. Mutating RPCs are never automatically replayed.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import threading
import uuid
from pathlib import Path

from . import config
from .errors import INVALID_ARGUMENT, RUNTIME_UNAVAILABLE, SandboxManagerError
from .transfer_limits import CHUNK_BYTES, check_service


class ManagementService:
    def __init__(self, package: Path, vm_root: Path, state: Path):
        self.exe = package / "MinoVmService.exe"
        installed = json.loads((package / "management.json").read_text(encoding="utf-8-sig"))
        if installed.get("schema_version") != 1 or Path(installed.get("root", "")).resolve() != vm_root:
            raise SandboxManagerError(INVALID_ARGUMENT, "installed management root does not match this Host")
        if not self.exe.is_file():
            raise SandboxManagerError(INVALID_ARGUMENT, "installed VM management client is missing")
        self.owner_sid = installed.get("owner_sid")
        self.vm_root = vm_root
        self.state = state / "service-leases"
        self.state.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.leases = {}
        self.mappings = {}
        self.hashes = {}
        self.stopping = threading.Event()
        self.thread = None
        self.failure = None
        self.viewer_registration_error = None

    def _lease(self, session):
        if len(session) != 36 or not session.startswith("SES-") or any(c not in "0123456789abcdef" for c in session[4:]):
            raise SandboxManagerError(INVALID_ARGUMENT, "service requires a canonical SCRP session ID")
        if session not in self.leases:
            path = self.state / (session + ".json")
            config.check_contents(self.state)
            if path.exists():
                lease = json.loads(path.read_text(encoding="utf-8"))
            else:
                lease = {"session": session, "capability": secrets.token_hex(32), "start_request_id": str(uuid.uuid4())}
                with path.open("x", encoding="utf-8") as output:
                    json.dump(lease, output)
            if lease.get("session") != session:
                raise SandboxManagerError(RUNTIME_UNAVAILABLE, "local management lease mismatch")
            self.leases[session] = lease
        return self.leases[session]

    def rpc(self, session, operation, payload=None, *, request_id=None):
        with self.lock:
            lease = self._lease(session)
            request = {"protocol": "minobox-management-v1", "request_id": request_id or str(uuid.uuid4()),
                       "op": operation, "session": session, "capability": lease["capability"],
                       "payload": payload or {}}
            try:
                process = subprocess.run([str(self.exe), "--client"], input=json.dumps(request).encode("utf-8"),
                    capture_output=True, timeout=3610 if operation == "put_commit" else 45, creationflags=subprocess.CREATE_NO_WINDOW)
                reply = json.loads(process.stdout.decode("utf-8-sig"))
            except (OSError, subprocess.TimeoutExpired, ValueError, UnicodeError) as error:
                raise SandboxManagerError(RUNTIME_UNAVAILABLE,
                    f"management {operation} outcome unknown; request {request['request_id']} not replayed") from error
            if process.returncode or reply.get("ok") is not True:
                if operation in ("window_list", "window_capture"):
                    result = reply.get("result")
                    if isinstance(result, dict) and result.get("acknowledged") is False:
                        guest = result.get("reply", {})
                        reason = guest.get("error", "Guest window query failed") if isinstance(guest, dict) else "invalid Guest reply"
                        raise SandboxManagerError("WINDOW_UNAVAILABLE", str(reason)[:256])
                    if isinstance(reply.get("error"), dict) and reply["error"].get("code") == "service_operation_denied":
                        raise SandboxManagerError(RUNTIME_UNAVAILABLE, "installed management service needs the window-inspection update; existing VM preserved")
                raise SandboxManagerError(RUNTIME_UNAVAILABLE, f"management {operation} refused: {reply.get('error', reply)}")
            result = reply["result"]
            if operation in ("start", "status") and isinstance(result, dict) and result.get("id"):
                try:
                    self._register_viewer(session, result)
                    self.viewer_registration_error = None
                except (OSError, ValueError, SandboxManagerError):
                    # Optional UI discovery must not turn an acknowledged VM
                    # start/status into a failed operation or trigger recovery.
                    self.viewer_registration_error = "viewer registration failed; existing VM preserved"
            return result

    def _register_viewer(self, session, record):
        """Publish a locator, never a capability, for the same-user native viewer."""
        local = os.environ.get("LOCALAPPDATA")
        if not local:
            return
        if record.get("owner_sid") != self.owner_sid or record.get("label") != session:
            raise SandboxManagerError(RUNTIME_UNAVAILABLE, "viewer registration ownership mismatch")
        workspace = str(uuid.UUID(record["id"]))
        container = record.get("container_id")
        if container is not None:
            container = str(uuid.UUID(container))
        folder = Path(local) / "MinoBox" / "management-viewer"
        folder.mkdir(parents=True, exist_ok=True)
        config.check_contents(folder)
        target = folder / (session + ".json")
        value = {"schema_version": 1, "session": session, "root": str(self.vm_root),
                 "owner_sid": self.owner_sid, "workspace_id": workspace,
                 "container_id": container, "lease_path": str(self.state / (session + ".json"))}
        if target.exists():
            previous = json.loads(target.read_text(encoding="utf-8"))
            if any(previous.get(k) != value[k] for k in ("session", "root", "owner_sid", "workspace_id", "lease_path")):
                raise SandboxManagerError(RUNTIME_UNAVAILABLE, "viewer registration binding changed")
            if previous.get("container_id") is not None and container is not None and previous["container_id"] != container:
                raise SandboxManagerError(RUNTIME_UNAVAILABLE, "viewer container binding changed")
            # The GUI owns mutation journals and pins the first container itself.
            # Never rewrite its file while it may be committing a stop intent.
            return
        temp = folder / (str(uuid.uuid4()) + ".tmp")
        with temp.open("x", encoding="utf-8") as output:
            json.dump(value, output)
        os.replace(temp, target)

    def start(self, session):
        with self.lock:
            # Check the live worker before creating a capability or starting a VM.
            # A new binary beside an old worker must not look like an upgrade.
            try:
                check_service(self.exe)
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                raise SandboxManagerError(RUNTIME_UNAVAILABLE, str(error)) from error
            lease = self._lease(session)
            return self.rpc(session, "start", request_id=lease["start_request_id"])

    def publish(self, session, source: Path, bucket: str):
        with self.lock:
            self.mappings[(session, bucket)] = source
            self.sync(session)
            return self.rpc(session, "share", {"bucket": bucket})

    def _put(self, session, bucket, name, stream, size, digest):
        lease = self._lease(session)
        request = {"protocol": "minobox-management-v1", "request_id": str(uuid.uuid4()),
                   "op": "put_stream", "session": session, "capability": lease["capability"],
                   "payload": {"bucket": bucket, "name": name, "size": size, "sha256": digest}}
        committed = self._stream(request, stream, size)
        if committed.get("published") is not True or committed.get("sha256") != digest or committed.get("size") != size:
            raise SandboxManagerError(RUNTIME_UNAVAILABLE, "management publication hash/size mismatch")
        self.hashes[(session, bucket, name)] = digest

    def _stream(self, request, source, size):
        """One native client and one authenticated pipe for the entire file.

        Closing stdin is the explicit successful end marker. On source errors
        kill only our client first: a disconnect discards the private staging
        file. Never turn source failure into a valid end marker or retry it.
        """
        process = None
        try:
            process = subprocess.Popen([str(self.exe), "--stream"], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            process.stdin.write(json.dumps(request).encode("utf-8") + b"\n")
            remaining = size
            while remaining:
                data = source.read(min(CHUNK_BYTES, remaining))
                if not data or len(data) > remaining:
                    raise ValueError("source truncated during streaming publication")
                process.stdin.write(data)
                remaining -= len(data)
            if source.read(1):
                raise ValueError("source grew during streaming publication")
            process.stdin.close()
            process.stdin = None
            stdout, _ = process.communicate(timeout=3610)
            reply = json.loads(stdout.decode("utf-8-sig"))
        except (OSError, subprocess.TimeoutExpired, ValueError, UnicodeError) as error:
            raise SandboxManagerError(RUNTIME_UNAVAILABLE,
                f"management put_stream outcome unknown; request {request['request_id']} not replayed: {error}") from error
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
                for pipe in (process.stdin, process.stdout, process.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
        if process.returncode or reply.get("ok") is not True:
            raise SandboxManagerError(RUNTIME_UNAVAILABLE,
                f"management put_stream refused; request {request['request_id']}: {reply.get('error', reply)}")
        return reply["result"]

    def sync(self, session):
        with self.lock:
            if self.failure:
                raise SandboxManagerError(RUNTIME_UNAVAILABLE, f"management projection stopped after an uncertain update: {self.failure}")
            for (owner, bucket), source in sorted(self.mappings.items(), key=lambda item: item[0][1] == "package"):
                if owner != session:
                    continue
                config.check_contents(source)
                names = set()
                # Publish manifests last so Guest verification sees complete bytes.
                files = sorted((p for p in source.rglob("*") if p.is_file()),
                               key=lambda p: (p.name in {"inputs.json", "bootstrap.json"}, str(p)))
                for path in files:
                    name = path.relative_to(source).as_posix()
                    names.add(name)
                    before = path.stat()
                    # These reads execute in the ordinary Host, never as the High
                    # service. A concurrent replacement cannot expose privileged
                    # files that this caller could not already read.
                    with path.open("rb") as stream:
                        digest = hashlib.file_digest(stream, "sha256").hexdigest()
                        after = path.stat()
                        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
                            # No publication has started for these bytes. A writer
                            # can still be filling a newly imported local file;
                            # inspect it again on the next watch pass. Errors after
                            # _put starts remain fatal and are never replayed.
                            continue
                        if self.hashes.get((session, bucket, name)) != digest:
                            stream.seek(0)
                            if bucket == "package" and name == config.INPUT_MANIFEST:
                                try:
                                    entries = json.load(stream)
                                except json.JSONDecodeError:
                                    continue  # Manager is rewriting its live manifest.
                                if any(self.hashes.get((session, row["from"], row["name"].replace("\\", "/")))
                                       != row["sha256"] for row in entries):
                                    continue  # A listed input is still arriving.
                                stream.seek(0)
                            self._put(session, bucket, name, stream, before.st_size, digest)
                for key in list(self.hashes):
                    if key[:2] == (session, bucket) and key[2] not in names:
                        self.rpc(session, "put_remove", {"bucket": bucket, "name": key[2]})
                        del self.hashes[key]

    def watch(self):
        with self.lock:
            if self.thread:
                return

            def work():
                while not self.stopping.wait(1):
                    try:
                        for session in {key[0] for key in tuple(self.mappings)}:
                            self.sync(session)
                    except Exception as error:
                        # No retry after a transport outcome becomes uncertain.
                        self.failure = str(error)
                        return

            self.thread = threading.Thread(target=work, name="micro-vm-projection", daemon=True)
            self.thread.start()

    def stop_watching(self, session):
        with self.lock:
            for key in list(self.mappings):
                if key[0] == session:
                    del self.mappings[key]
            if not self.mappings:
                self.stopping.set()
