from __future__ import annotations

import io
import os
from pathlib import Path
import re
import sys
import pytest

from mail_agent.cli import main
from mail_agent.database import Database
from mail_agent.repository import Repository


def test_gate_11_cli_non_tty_without_out_file_exits_nonzero(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "cli_non_tty.sqlite"
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    monkeypatch.setattr(sys, "stdout", stdout_buf)
    monkeypatch.setattr(sys, "stderr", stderr_buf)

    # In non-TTY environment without --out flag, user create must refuse to emit tokens to stdout and exit non-zero
    with pytest.raises(SystemExit) as exc_info:
        main(["user", "create", "--login", "alice@example.test", "--database", str(db_path)])

    assert exc_info.value.code != 0
    assert exc_info.value.code == 1

    # Assert nothing token-like was written to stdout
    stdout_text = stdout_buf.getvalue()
    assert stdout_text == ""
    assert "token" not in stdout_text.lower()

    # Assert stderr contains clear explanation
    stderr_text = stderr_buf.getvalue()
    assert "Error: stdout is not a TTY." in stderr_text
    assert "--out" in stderr_text

    # Note on behavior: the database user row is created by repository.create_user before _emit_secrets checks TTY,
    # but the secret tokens are not printed or exposed anywhere.
    db = Database(db_path)
    repo = Repository(db)
    users = repo.list_users()
    assert len(users) == 1
    assert users[0].login == "alice@example.test"


def test_gate_11_cli_out_file_creates_0600_and_no_stdout_tokens(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "cli_out_file.sqlite"
    out_file = tmp_path / "created_tokens.txt"
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    monkeypatch.setattr(sys, "stdout", stdout_buf)
    monkeypatch.setattr(sys, "stderr", stderr_buf)

    # Invoking user create with --out writes secrets to specified path with 0600 permissions
    main(["user", "create", "--login", "bob@example.test", "--database", str(db_path), "--out", str(out_file)])

    assert out_file.exists()
    assert (out_file.stat().st_mode & 0o777) == 0o600

    out_content = out_file.read_text(encoding="utf-8")
    assert "Created Casella Mail Agent user: bob@example.test" in out_content
    assert "MCP Token" in out_content
    assert "Human Token" in out_content
    assert "1Password" in out_content

    # Extract tokens from the file content to verify they never leaked to stdout
    mcp_match = re.search(r"MCP Token \(Bearer authentication\):\s*\n\s*([A-Za-z0-9_-]+)", out_content)
    assert mcp_match is not None
    mcp_token = mcp_match.group(1)

    human_match = re.search(r"Human Token \(HTTP Basic password\):\s*\n\s*([A-Za-z0-9_-]+)", out_content)
    assert human_match is not None
    human_token = human_match.group(1)

    stdout_text = stdout_buf.getvalue()
    assert mcp_token not in stdout_text
    assert human_token not in stdout_text
    assert f"Credentials successfully written to {out_file} (mode 0600)." in stdout_text


def test_gate_11_cli_user_create_duplicate_rejected(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "cli_dup.sqlite"
    out_file_1 = tmp_path / "tokens_1.txt"
    out_file_2 = tmp_path / "tokens_2.txt"
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    monkeypatch.setattr(sys, "stdout", stdout_buf)
    monkeypatch.setattr(sys, "stderr", stderr_buf)

    main(["user", "create", "--login", "charlie@example.test", "--database", str(db_path), "--out", str(out_file_1)])

    with pytest.raises(SystemExit) as exc_info:
        main(["user", "create", "--login", "charlie@example.test", "--database", str(db_path), "--out", str(out_file_2)])

    assert exc_info.value.code == 1
    assert "already exists" in stderr_buf.getvalue()


def test_gate_11_cli_rotate_tokens_and_user_list(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "cli_rotate.sqlite"
    out_file = tmp_path / "initial_tokens.txt"
    rotate_out = tmp_path / "rotated_tokens.txt"

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout_buf)
    monkeypatch.setattr(sys, "stderr", stderr_buf)

    main(["user", "create", "--login", "david@example.test", "--database", str(db_path), "--out", str(out_file)])

    # Test user list
    stdout_buf.truncate(0)
    stdout_buf.seek(0)
    main(["user", "list", "--database", str(db_path)])
    list_output = stdout_buf.getvalue()
    assert "david@example.test" in list_output
    assert "Login" in list_output
    assert "digest" not in list_output.lower()

    # Test user rotate-tokens with non-TTY stdout and no --out
    with pytest.raises(SystemExit) as exc_info:
        main(["user", "rotate-tokens", "--login", "david@example.test", "--database", str(db_path)])
    assert exc_info.value.code == 1

    # Test user rotate-tokens with --out
    stdout_buf.truncate(0)
    stdout_buf.seek(0)
    main(["user", "rotate-tokens", "--login", "david@example.test", "--database", str(db_path), "--out", str(rotate_out)])
    assert rotate_out.exists()
    assert (rotate_out.stat().st_mode & 0o777) == 0o600
    rotated_content = rotate_out.read_text(encoding="utf-8")
    assert "Rotated tokens for Casella Mail Agent user: david@example.test" in rotated_content
    assert "New MCP Token" in rotated_content
    assert "New Human Token" in rotated_content


def test_open_defaults_to_the_service_database_and_never_creates_one(tmp_path, monkeypatch) -> None:
    """The CLI and service share a database regardless of the current directory."""
    from mail_agent.cli import DATA_DIR, default_database

    # Unset, the default is the path the service itself uses, not a name relative to the cwd.
    monkeypatch.delenv("MAIL_AGENT_DATABASE", raising=False)
    assert default_database() == DATA_DIR / "mail-agent.sqlite"
    assert default_database().is_absolute()

    # And it is overridable, which is how a test or a second install points elsewhere.
    monkeypatch.setenv("MAIL_AGENT_DATABASE", str(tmp_path / "elsewhere.sqlite"))
    assert default_database() == tmp_path / "elsewhere.sqlite"

    # An absent database is refused, not created: that creation is what produced the stray file.
    missing = tmp_path / "absent.sqlite"
    stderr_buf = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stderr_buf)
    with pytest.raises(SystemExit) as exc_info:
        main(["open", "--database", str(missing), "--print-url"])
    assert exc_info.value.code == 1
    assert "No Casella Mail Agent database" in stderr_buf.getvalue()
    assert not missing.exists()
    assert list(tmp_path.iterdir()) == []
