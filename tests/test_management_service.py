"""Client byte-transfer/no-replay contracts; these do not start a real service."""
import hashlib
from io import BytesIO
import json
import subprocess
from unittest.mock import Mock

import pytest

from sandbox_manager.management_service import ManagementService
from sandbox_manager.errors import SandboxManagerError


@pytest.fixture
def client(tmp_path):
    package = tmp_path / "package"
    package.mkdir()
    (package / "MinoVmService.exe").write_bytes(b"not executed")
    vm = tmp_path / "vm"
    (package / "management.json").write_text(json.dumps({"schema_version": 1, "root": str(vm)}))
    return ManagementService(package, vm.resolve(), tmp_path / "state")


SESSION = "SES-" + "1" * 32


@pytest.mark.parametrize("reason", ["target_not_responding", "target_window_not_found"])
def test_window_failure_is_reported_without_replay(client, monkeypatch, reason):
    reply = {"ok": False, "result": {"acknowledged": False, "reply": {"ok": False, "error": reason}}}
    run = Mock(return_value=subprocess.CompletedProcess([], 3, json.dumps(reply).encode()))
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(SandboxManagerError) as error:
        client.rpc(SESSION, "window_capture", {"hwnd": 1, "pid": 2})
    assert error.value.code == "WINDOW_UNAVAILABLE" and reason in str(error.value)
    assert run.call_count == 1


def test_old_management_worker_reports_upgrade_without_fallback(client, monkeypatch):
    reply = {"ok": False, "error": {"code": "service_operation_denied"}}
    run = Mock(return_value=subprocess.CompletedProcess([], 3, json.dumps(reply).encode()))
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(SandboxManagerError, match="needs the window-inspection update"):
        client.rpc(SESSION, "window_list")
    assert run.call_count == 1


def test_old_worker_refused_before_creating_session(client, monkeypatch):
    monkeypatch.setattr('sandbox_manager.management_service.check_service', Mock(side_effect=ValueError('contract mismatch')))
    client.rpc = Mock()
    with pytest.raises(SandboxManagerError, match='contract mismatch'):
        client.start(SESSION)
    client.rpc.assert_not_called()
    assert not client.leases and not list(client.state.glob('*.json'))


def test_start_uses_persisted_request_and_capability(client, monkeypatch):
    monkeypatch.setattr('sandbox_manager.management_service.check_service', lambda exe: {})
    sent = []
    def run(args, **kwargs):
        sent.append(json.loads(kwargs["input"]))
        return subprocess.CompletedProcess(args, 0, json.dumps({"ok": True, "result": {"id": "bound"}}).encode())
    monkeypatch.setattr(subprocess, "run", run)
    client.start(SESSION)
    client.leases.clear()
    client.start(SESSION)
    assert sent[0] == sent[1]
    assert len(sent[0]["capability"]) == 64
    assert sent[0]["op"] == "start" and sent[0]["payload"] == {}


def test_timeout_never_reissues_request(client, monkeypatch):
    monkeypatch.setattr('sandbox_manager.management_service.check_service', lambda exe: {})
    run = Mock(side_effect=subprocess.TimeoutExpired("management-client", 45))
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(SandboxManagerError, match="not replayed"):
        client.start(SESSION)
    assert run.call_count == 1


def test_publication_sends_bytes_not_host_paths(client, tmp_path):
    source = tmp_path / "host-source"
    source.mkdir()
    content = b"ordinary caller bytes" * 60000
    (source / "same.txt").write_bytes(content)
    received = bytearray()
    calls = []
    def stream(request, source_stream, size):
        assert request['session'] == SESSION and request['op'] == 'put_stream'
        assert str(source) not in json.dumps(request)
        received.extend(source_stream.read())
        assert size == len(content)
        return dict(published=True, size=size, sha256=hashlib.sha256(received).hexdigest())
    def rpc(session, operation, payload=None, **unused):
        calls.append((operation, payload))
        return {'share_id': 'share'} if operation == 'share' else {'removed': True}
    client._stream = stream
    client.rpc = rpc
    assert client.publish(SESSION, source, "inbox") == {"share_id": "share"}
    assert received == content
    count = len(calls)
    client.sync(SESSION)
    assert len(calls) == count
    (source / "same.txt").unlink()
    client.sync(SESSION)
    assert calls[-1] == ("put_remove", {"bucket": "inbox", "name": "same.txt"})


def test_wrong_commit_hash_is_not_accepted(client):
    client._stream = Mock(return_value={'published': True, 'size': 3, 'sha256': '0' * 64})
    with pytest.raises(SandboxManagerError, match='hash/size mismatch'):
        client._put(SESSION, 'inbox', 'same.txt', BytesIO(b'abc'), 3, hashlib.sha256(b'abc').hexdigest())
    assert client.hashes == {}
    assert client._stream.call_count == 1


def test_manifest_waits_for_its_verified_input(client, tmp_path):
    package, inbox = tmp_path / "pkg", tmp_path / "inbox"
    package.mkdir()
    inbox.mkdir()
    digest = hashlib.sha256(b"abc").hexdigest()
    (package / "inputs.json").write_text(json.dumps([{"from": "inbox", "name": "data.bin", "sha256": digest}]))
    client.mappings[(SESSION, "package")] = package
    client.mappings[(SESSION, "inbox")] = inbox
    sent = []
    def put(session, bucket, name, stream, size, sha):
        sent.append((bucket, name))
        client.hashes[(session, bucket, name)] = sha
    client._put = put
    client.sync(SESSION)
    assert sent == []
    (inbox / "data.bin").write_bytes(b"abc")
    client.sync(SESSION)
    assert sent == [("inbox", "data.bin"), ("package", "inputs.json")]


def test_projection_error_stops_instead_of_replaying(client):
    client.failure = "uncertain chunk"
    client.rpc = Mock()
    with pytest.raises(SandboxManagerError, match="uncertain update"):
        client.sync(SESSION)
    client.rpc.assert_not_called()


def test_local_write_during_hash_is_deferred_before_any_publication(client, tmp_path, monkeypatch):
    inbox, package = tmp_path / "inbox", tmp_path / "package-live"
    inbox.mkdir()
    package.mkdir()
    source = inbox / "incoming.zip"
    source.write_bytes(b"partial")
    final = b"partial-final-bytes"
    digest = hashlib.sha256(final).hexdigest()
    (package / "inputs.json").write_text(json.dumps([
        {"from": "inbox", "name": source.name, "sha256": digest}]))
    client.mappings[(SESSION, "inbox")] = inbox
    client.mappings[(SESSION, "package")] = package
    original_digest = hashlib.file_digest
    changed = False

    def concurrent_writer(stream, algorithm):
        nonlocal changed
        result = original_digest(stream, algorithm)
        if not changed and stream.name == str(source):
            with source.open("ab") as writer:
                writer.write(b"-final-bytes")
            changed = True
        return result

    sent = []
    def publish(request, stream, size):
        content = stream.read()
        sent.append((request["payload"]["bucket"], request["payload"]["name"], content))
        return {"published": True, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}

    monkeypatch.setattr(hashlib, "file_digest", concurrent_writer)
    client._stream = publish
    client.sync(SESSION)
    assert changed and sent == [] and client.hashes == {} and client.failure is None
    client.sync(SESSION)
    assert [(bucket, name) for bucket, name, _ in sent] == [
        ("inbox", "incoming.zip"), ("package", "inputs.json")]
    assert sent[0][2] == final


def test_error_after_publication_starts_is_not_deferred(client, tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "file.bin").write_bytes(b"stable input")
    client.mappings[(SESSION, "inbox")] = inbox
    client._stream = Mock(side_effect=SandboxManagerError("RUNTIME_UNAVAILABLE", "transport outcome unknown"))
    with pytest.raises(SandboxManagerError, match="transport outcome unknown"):
        client.sync(SESSION)
    assert client._stream.call_count == 1 and client.hashes == {}


@pytest.mark.parametrize("size", [512 * 1024**2 + 1, 3 * 1024**3])
def test_large_projection_opens_a_stream(client, monkeypatch, size):
    from pathlib import Path
    from types import SimpleNamespace
    from sandbox_manager import management_service
    source, file = Mock(), Mock()
    source.rglob.return_value = [file]
    file.is_file.return_value = True
    file.name = "large.zip"
    file.relative_to.return_value = Path("large.zip")
    file.stat.return_value = SimpleNamespace(st_size=size)
    file.open.side_effect = OSError("stream opened")
    client.mappings[(SESSION, "inbox")] = source
    client.rpc = Mock()
    monkeypatch.setattr(management_service.config, "check_contents", lambda path: None)
    with pytest.raises(OSError, match="stream opened"):
        client.sync(SESSION)
    file.open.assert_called_once_with("rb")
    file.read_bytes.assert_not_called()
    client.rpc.assert_not_called()


def test_medium_status_uses_authorized_rpc_not_privileged_state_files(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from pathlib import Path
    from sandbox_manager.micro_vm import MicroVmManager
    manager = object.__new__(MicroVmManager)
    manager.vm_root = tmp_path / "protected"
    workspace = "12345678-1234-1234-1234-123456789abc"
    record = dict(id=workspace, label=SESSION, container_id="22345678-1234-1234-1234-123456789abc", owner_sid="owner", state="Running")
    manager.management = SimpleNamespace(rpc=Mock(return_value=record))
    session = SimpleNamespace(session_id=SESSION, sandbox_id=workspace,
        micro_vm=dict(root=str(manager.vm_root), workspace_id=workspace, **{k: record[k] for k in ('label', 'container_id', 'owner_sid')}))
    monkeypatch.setattr(Path, 'read_text', Mock(side_effect=PermissionError('protected state')))
    assert manager._record(session) == record
    manager.management.rpc.assert_called_once_with(SESSION, "status")
    manager.management.rpc.return_value = dict(record, id="other-workspace")
    with pytest.raises(SandboxManagerError, match="different session/VM"):
        manager._record(session)
    manager.management.rpc.return_value = dict(record, container_id="other-container")
    with pytest.raises(SandboxManagerError, match="ownership mismatch"):
        manager._record(session)


class CapturedInput(BytesIO):
    def close(self):
        self.captured = self.getvalue()
        super().close()


def test_stream_uses_one_process_and_raw_binary(client, monkeypatch):
    body = bytes(range(256)) * 5000
    pipe = CapturedInput()
    process = Mock(stdin=pipe, stdout=BytesIO(), stderr=BytesIO(), returncode=0)
    process.poll.return_value = 0
    process.communicate.return_value = (json.dumps(dict(ok=True, result=dict(published=True,
        size=len(body), sha256=hashlib.sha256(body).hexdigest()))).encode(), b'')
    popen = Mock(return_value=process)
    monkeypatch.setattr(subprocess, 'Popen', popen)
    client._put(SESSION, 'inbox', 'binary.dat', BytesIO(body), len(body), hashlib.sha256(body).hexdigest())
    header, received = pipe.captured.split(b'\n', 1)
    assert json.loads(header)['op'] == 'put_stream'
    assert received == body
    assert popen.call_count == 1 and popen.call_args.args[0][-1] == '--stream'
    process.kill.assert_not_called()


@pytest.mark.parametrize('body,size', [(b'ab', 3), (b'abcd', 3)])
def test_source_failure_kills_sender_before_eof_and_never_replays(client, monkeypatch, body, size):
    events = []
    class Input(BytesIO):
        def close(self):
            events.append('eof')
            super().close()
    process = Mock(stdin=Input(), stdout=BytesIO(), stderr=BytesIO())
    process.poll.return_value = None
    process.kill.side_effect = lambda: events.append('kill')
    popen = Mock(return_value=process)
    monkeypatch.setattr(subprocess, 'Popen', popen)
    with pytest.raises(SandboxManagerError, match='not replayed'):
        client._put(SESSION, 'inbox', 'binary.dat', BytesIO(body), size, '0' * 64)
    assert events == ['kill', 'eof']
    assert not client.hashes and popen.call_count == 1
    process.communicate.assert_not_called()
