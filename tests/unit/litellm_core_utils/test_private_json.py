import json
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest

from litellm.litellm_core_utils.private_json import (
    overwrite_private_json,
    tighten_private_file,
    write_private_bytes,
    write_private_json,
    write_private_text,
)


class TestOverwritePrivateJson:
    def test_replaces_the_contents_of_the_file_already_there(self, tmp_path):
        path = tmp_path / "token.json"
        write_private_json(str(path), {"key": "sk-" + "a" * 700})

        overwrite_private_json(str(path), {"user_id": "u-1"})

        assert json.loads(path.read_text()) == {"user_id": "u-1"}

    def test_refuses_to_create_the_file_it_was_asked_to_rewrite(self, tmp_path):
        """This is the one writer that does not go through a private temp file, so a path it creates
        would land with whatever the umask allows. Refusing keeps it unable to put a world-readable
        file where the caller believed a private one already was."""
        path = tmp_path / "token.json"

        with pytest.raises(FileNotFoundError):
            overwrite_private_json(str(path), {"user_id": "u-1"})

        assert not path.exists()

    @pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
    def test_keeps_the_owner_only_mode_the_file_was_created_with(self, tmp_path):
        path = tmp_path / "token.json"
        write_private_json(str(path), {"key": "sk-live"})

        overwrite_private_json(str(path), {"user_id": "u-1"})

        assert stat.S_IMODE(path.stat().st_mode) == 0o600


class TestWritePrivateBytes:
    def test_replaces_the_file_in_one_step_so_a_reader_holding_the_old_one_keeps_it_whole(self, tmp_path):
        path = tmp_path / "script.py"
        write_private_bytes(str(path), b"print('one')\n" * 200)
        before = path.stat().st_ino

        with path.open("rb") as reader:
            write_private_bytes(str(path), b"print('two')\n")
            assert reader.read() == b"print('one')\n" * 200

        assert path.read_bytes() == b"print('two')\n"
        assert path.stat().st_ino != before
        assert [child.name for child in tmp_path.iterdir()] == ["script.py"]

    @pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
    def test_lands_owner_only_and_a_refused_stage_leaves_the_previous_file_untouched(self, tmp_path):
        path = tmp_path / "script.py"
        write_private_bytes(str(path), b"first")
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

        tmp_path.chmod(0o500)
        try:
            with pytest.raises(PermissionError):
                write_private_bytes(str(path), b"second")
        finally:
            tmp_path.chmod(0o700)
        assert path.read_bytes() == b"first"


@pytest.fixture
def permissive_umask() -> Iterator[None]:
    previous: Final = os.umask(0)
    yield
    os.umask(previous)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
class TestWritePrivateText:
    def test_creates_the_file_owner_only_even_under_a_permissive_umask(
        self, tmp_path: Path, permissive_umask: None
    ) -> None:
        path: Final = tmp_path / "token"

        write_private_text(str(path), "test-token-new")

        assert path.read_text() == "test-token-new"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_tightens_a_file_that_already_exists_and_replaces_all_of_its_text(
        self, tmp_path: Path, permissive_umask: None
    ) -> None:
        path: Final = tmp_path / "token"
        path.write_text("test-token-old-and-much-longer-than-the-new-one")
        path.chmod(0o644)

        write_private_text(str(path), "test-token-new")

        assert path.read_text() == "test-token-new"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_writes_through_a_symlink_and_keeps_the_target_file(self, tmp_path: Path, permissive_umask: None) -> None:
        target: Final = tmp_path / "mounted-token"
        target.write_text("test-token-old")
        target.chmod(0o644)
        link: Final = tmp_path / "token"
        link.symlink_to(target)
        inode_before: Final = target.stat().st_ino

        write_private_text(str(link), "test-token-new")

        assert link.is_symlink()
        assert target.read_text() == "test-token-new"
        assert target.stat().st_ino == inode_before
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
class TestWhenTheOsRefusesToChangeAMode:
    @pytest.fixture
    def refused_chmod(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def refuse(target: object, mode: int) -> None:
            raise PermissionError("not the owner")

        monkeypatch.setattr(os, "chmod", refuse)
        monkeypatch.setattr(os, "fchmod", refuse)

    def test_tighten_leaves_the_file_and_does_not_raise(self, tmp_path: Path, refused_chmod: None) -> None:
        path: Final = tmp_path / "token"
        path.write_text("test-token-old")
        mode_before: Final = stat.S_IMODE(path.stat().st_mode)

        tighten_private_file(str(path))

        assert path.read_text() == "test-token-old"
        assert stat.S_IMODE(path.stat().st_mode) == mode_before

    def test_write_still_replaces_the_text_and_does_not_raise(self, tmp_path: Path, refused_chmod: None) -> None:
        path: Final = tmp_path / "token"
        path.write_text("test-token-old-and-longer")

        write_private_text(str(path), "test-token-new")

        assert path.read_text() == "test-token-new"


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
class TestTightenPrivateFile:
    @pytest.mark.parametrize(
        ("before", "after"),
        ((0o644, 0o600), (0o660, 0o600), (0o755, 0o700), (0o440, 0o400), (0o400, 0o400), (0o600, 0o600)),
    )
    def test_drops_group_and_world_access_and_keeps_the_owners_bits(
        self, tmp_path: Path, before: int, after: int
    ) -> None:
        path: Final = tmp_path / "token"
        path.write_text("test-token-saved")
        path.chmod(before)

        tighten_private_file(str(path))

        assert stat.S_IMODE(path.stat().st_mode) == after
        assert path.read_text() == "test-token-saved"


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
@pytest.mark.parametrize(
    ("setting", "before", "operation", "after"),
    [
        pytest.param("true", None, "write", 0o644, id="new file keeps the umask mode"),
        pytest.param("true", 0o640, "write", 0o640, id="rewrite keeps the mode"),
        pytest.param("TRUE", 0o644, "read", 0o644, id="read keeps the mode"),
        pytest.param("true", 0o440, "read", 0o440, id="read keeps a read-only mode"),
        pytest.param("false", 0o644, "read", 0o600, id="false keeps owner-only modes"),
        pytest.param("1", None, "write", 0o600, id="other values keep owner-only modes"),
    ],
)
def test_token_files_keep_mode_setting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setting: str,
    before: int | None,
    operation: str,
    after: int,
) -> None:
    monkeypatch.setenv("LITELLM_TOKEN_FILES_KEEP_MODE", setting)
    path: Final = tmp_path / "token"
    if before is not None:
        path.write_text("test-token-saved")
        path.chmod(before)
    previous_umask: Final = os.umask(0o022)
    try:
        if operation == "write":
            write_private_text(str(path), "test-token-new")
        else:
            tighten_private_file(str(path))
    finally:
        os.umask(previous_umask)

    assert stat.S_IMODE(path.stat().st_mode) == after
    assert path.read_text() == ("test-token-new" if operation == "write" else "test-token-saved")
