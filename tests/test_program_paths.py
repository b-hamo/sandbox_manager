import os
from pathlib import Path
from unittest import mock

import pytest

from sandbox_manager.programs import find_program_path
from sandbox_manager import SandboxManagerError
from test_programs import ShareProgram, touch


@pytest.fixture
def application(tmp_path, monkeypatch):
    # Model an installation outside the user's profile.
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "profile"))
    root = tmp_path / "한글 2022"
    exe = touch(root / "Bin" / "Hwp.exe")
    return root, exe


def test_explicit_application_paths(application):
    root, exe = application
    found = find_program_path(str(exe), str(root))
    info = found.for_agent()
    assert info["read_only"] is True
    assert info["source"] == "explicit_path"
    assert info["exe"].endswith(r"\Bin\Hwp.exe")
    assert info["path"] == [info["guest_root"] + r"\Bin"]
    assert find_program_path(str(exe), str(root)).name == found.name
    assert find_program_path(str(exe)).name != found.name


def test_rejects_escape_and_non_executable(application):
    root, exe = application
    for path, install_root in [(str(exe), str(root / "other")), ("relative.exe", None)]:
        with pytest.raises(SandboxManagerError):
            find_program_path(path, install_root)
    exe.write_bytes(b"not a program")
    with pytest.raises(SandboxManagerError, match="MZ"):
        find_program_path(str(exe))


class PathMount(ShareProgram):
    def test_custom_path_is_idempotent_and_survives_named_calls(self):
        manager, session = self.started()
        with mock.patch("sandbox_manager.programs.check_program_root", side_effect=lambda f: f):
            first = manager.share_program(session, executable=str(self.prog / "python.exe"))
            assert manager.share_program(session, executable=str(self.prog / "python.exe")) == first
        assert len(self.wsb.shares) == 1
        named = manager.share_program(session, "python")
        assert first["guest_root"] in named["cmd_setup_all"]

    def test_uncertain_mount_is_not_replayed(self):
        manager, session = self.started()
        with mock.patch("sandbox_manager.programs.check_program_root", side_effect=lambda f: f):
            with mock.patch.object(self.wsb, "share", side_effect=TimeoutError) as share:
                with pytest.raises(TimeoutError):
                    manager.share_program(session, executable=str(self.prog / "python.exe"))
                with pytest.raises(SandboxManagerError, match="uncertain"):
                    manager.share_program(session, executable=str(self.prog / "python.exe"))
                assert share.call_count == 1
