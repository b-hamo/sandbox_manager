import base64
import hashlib
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from sandbox_manager.errors import SandboxManagerError
from sandbox_manager.window_inspection import WindowInspection


@pytest.fixture
def setup():
    s = SimpleNamespace(session_id="SES-a", generation=1, sandbox_id="vm-a",
                        micro_vm={"container_id": "container-a", "agent_pid": 1, "agent_creation_time": "1"})
    row = {"hwnd": 42, "pid": 9, "title": "PhotoCraft", "class": "Example",
           "left": 0, "top": 0, "right": 800, "bottom": 600}
    reply = {"workspace_id": "vm-a", "container_id": "container-a", "acknowledged": True,
             "reply": {"ok": True, "windows": [row], "truncated": False}}
    rpc = Mock(return_value=reply)
    manager = SimpleNamespace(management=SimpleNamespace(rpc=rpc), _record=Mock(return_value={"state": "Running"}))
    now = [0.0]
    return WindowInspection(manager, clock=lambda: now[0]), s, reply, rpc, now


def capture_reply(reply, data=b"PNG bytes validated later by Host"):
    return {**reply, "capture": {"png_base64": base64.b64encode(data).decode(), "size": len(data),
                                "sha256": hashlib.sha256(data).hexdigest()}}


def test_inspection_only_uses_bound_read_only_operations(setup):
    windows, session, reply, rpc, _ = setup
    listed = windows.list(session)
    token = listed["windows"][0]["window_id"]
    rpc.return_value = capture_reply(reply)
    shot = windows.capture(session, token)
    assert shot["png"] == b"PNG bytes validated later by Host"
    assert rpc.call_args_list[0].args == ("SES-a", "window_list", None)
    assert rpc.call_args_list[1].args == ("SES-a", "window_capture", {"hwnd": 42, "pid": 9})


@pytest.mark.parametrize("change", ["expired", "generation", "container", "session", "agent", "relist", "unknown"])
def test_stale_or_other_identity_never_reaches_capture(setup, change):
    windows, s, reply, rpc, now = setup
    token = windows.list(s)["windows"][0]["window_id"]
    if change == "expired": now[0] = 30
    if change == "generation": s.generation += 1
    if change == "container": s.micro_vm["container_id"] = "other"
    if change == "session": s.session_id = "SES-b"
    if change == "agent": s.micro_vm["agent_creation_time"] = "2"
    if change == "relist": windows.list(s)
    if change == "unknown": token = "WIN-" + "0" * 32
    rpc.reset_mock()
    with pytest.raises(SandboxManagerError): windows.capture(s, token)
    rpc.assert_not_called()


@pytest.mark.parametrize("field,value", [("pid", True), ("hwnd", 0), ("title", "x" * 1025), ("left", "0")])
def test_untrusted_window_list_is_validated_atomically(setup, field, value):
    windows, s, reply, _, _ = setup
    reply["reply"]["windows"][0][field] = value
    with pytest.raises(SandboxManagerError): windows.list(s)
    assert not windows.targets


@pytest.mark.parametrize("corrupt", ["hash", "size", "encoding", "vm", "error", "changed"])
def test_failed_capture_never_returns_image(setup, corrupt):
    windows, s, reply, rpc, _ = setup
    token = windows.list(s)["windows"][0]["window_id"]
    shot = capture_reply(reply)
    if corrupt == "hash": shot["capture"]["sha256"] = "0" * 64
    if corrupt == "size": shot["capture"]["size"] += 1
    if corrupt == "encoding": shot["capture"]["png_base64"] = "?"
    if corrupt == "vm": shot["container_id"] = "other"
    if corrupt == "error": shot["reply"] = {"ok": False, "error": "target_not_responding"}
    if corrupt == "changed":
        def change(*args):
            s.generation += 1
            return shot
        rpc.side_effect = change
    rpc.return_value = shot
    with pytest.raises(SandboxManagerError): windows.capture(s, token)
    assert rpc.call_count == 2
