"""Read-only Guest window inspection; identifiers never select an input target."""
from __future__ import annotations

import base64
import binascii
import hashlib
import time
import threading
import uuid

from .errors import SandboxManagerError, RUNTIME_UNAVAILABLE

WINDOW_TTL_S = 30
MAX_PNG_BYTES = 8 * 1024 * 1024


def _error(message):
    return SandboxManagerError("WINDOW_UNAVAILABLE", message)


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


class WindowInspection:
    def __init__(self, manager, clock=time.monotonic):
        self.manager, self.clock = manager, clock
        self.targets = {}
        self.lock = threading.RLock()

    @staticmethod
    def binding(s):
        micro = s.micro_vm or {}
        return (s.session_id, s.generation, s.sandbox_id, micro.get("container_id"),
                micro.get("agent_pid"), micro.get("agent_creation_time"))

    def request(self, s, operation, payload=None):
        manager = self.manager
        if manager.management is None:
            raise SandboxManagerError(RUNTIME_UNAVAILABLE, "window inspection requires the installed micro_VM management service")
        record = manager._record(s)  # existing owner/session/container checks
        if record.get("state") != "Running":
            raise _error("the bound micro_VM is not running")
        result = manager.management.rpc(s.session_id, operation, payload)
        if (not isinstance(result, dict) or result.get("workspace_id") != s.sandbox_id or
                result.get("container_id") != s.micro_vm.get("container_id")):
            raise _error("window reply belongs to a different VM")
        reply = result.get("reply")
        if not isinstance(reply, dict):
            raise _error("invalid Guest window reply")
        if result.get("acknowledged") is not True or reply.get("ok") is not True:
            reason = reply.get("error", "Guest window query failed")
            raise _error(str(reason)[:256])
        return result

    def list(self, s):
        binding = self.binding(s)
        # A new list revokes all older identifiers for this session, even on failure.
        with self.lock:
            self.targets = {key: value for key, value in self.targets.items()
                            if value[0][0] != s.session_id and self.clock() < value[1]}
        result = self.request(s, "window_list")
        reply = result["reply"]
        rows = reply.get("windows")
        if (self.binding(s) != binding or not isinstance(rows, list) or len(rows) > 128 or
                type(reply.get("truncated")) is not bool):
            raise _error("invalid or changed window list")
        output, pending, seen = [], {}, set()
        for row in rows:
            if not isinstance(row, dict):
                raise _error("invalid window record")
            hwnd, pid = row.get("hwnd"), row.get("pid")
            if (not _integer(hwnd, 1, 2**53 - 1) or not _integer(pid, 1, 2**32 - 1) or
                    (hwnd, pid) in seen or
                    any(not isinstance(row.get(k), str) or len(row[k]) > limit
                        for k, limit in (("title", 1024), ("class", 256))) or
                    any(not _integer(row.get(k), -2**31, 2**31 - 1) for k in ("left", "top", "right", "bottom"))):
                raise _error("invalid window record")
            seen.add((hwnd, pid))
            token = "WIN-" + uuid.uuid4().hex
            pending[token] = (binding, self.clock() + WINDOW_TTL_S, hwnd, pid)
            output.append({"window_id": token, **{k: row[k] for k in
                           ("hwnd", "pid", "title", "class", "left", "top", "right", "bottom")}})
        with self.lock:
            self.targets.update(pending)
        return {"windows": output, "truncated": reply["truncated"], "valid_for_seconds": WINDOW_TTL_S,
                "scope": "guest_visible_top_level_windows", "read_only": True}

    def capture(self, s, window_id):
        with self.lock:
            target = self.targets.get(window_id)
        if target is None or target[0] != self.binding(s) or self.clock() >= target[1]:
            with self.lock:
                self.targets.pop(window_id, None)
            raise _error("unknown, expired or different-session window ID; list windows again")
        result = self.request(s, "window_capture", {"hwnd": target[2], "pid": target[3]})
        if target[0] != self.binding(s) or self.clock() >= target[1]:
            raise _error("session or window-list validity changed during capture")
        capture = result.get("capture", {})
        if not isinstance(capture, dict):
            raise _error("invalid capture metadata")
        encoded = capture.get("png_base64")
        if not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_PNG_BYTES + 2) // 3):
            raise _error("invalid or oversized capture")
        try:
            png = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            raise _error("invalid capture encoding") from None
        if (not png or len(png) > MAX_PNG_BYTES or type(capture.get("size")) is not int or
                capture["size"] != len(png) or capture.get("sha256") != hashlib.sha256(png).hexdigest()):
            raise _error("capture size/hash mismatch")
        return {"window_id": window_id, "hwnd": target[2], "pid": target[3], "png": png,
                "sha256": capture["sha256"], "read_only": True}
