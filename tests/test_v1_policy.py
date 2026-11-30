from __future__ import annotations

from pathlib import Path

import pytest

from mail_agent.actions import Action, READ_ACTIONS, SEND_ACTIONS
from mail_agent.database import Database
from mail_agent.policy import DEFAULT_MODES, DeployFloors, PermissionMode, PermissionStore
from mail_agent.policy_scan import scan
from mail_agent.repository import Repository


def test_sending_is_disabled_without_a_deploy_setting() -> None:
    floors = DeployFloors.from_env({})
    assert all(not floors.permits(action) for action in SEND_ACTIONS)


def test_default_permission_modes_are_read_allow_change_ask_send_deny() -> None:
    assert set(DEFAULT_MODES) == set(Action)
    for action in Action:
        expected = (
            PermissionMode.ALLOW
            if action in READ_ACTIONS
            else PermissionMode.DENY
            if action in SEND_ACTIONS
            else PermissionMode.ASK
        )
        assert DEFAULT_MODES[action] == expected
    assert set(PermissionMode) == {
        PermissionMode.ALLOW,
        PermissionMode.ASK,
        PermissionMode.DENY,
    }


def test_v1_source_dependency_and_deployment_policy_are_clean() -> None:
    root = Path.cwd()
    assert scan(root) == []
    rules = (root / "deploy" / "egress.nft").read_text(encoding="utf-8")
    assert "tcp dport { 25, 465, 587 } reject" in rules
    mac_rules = (root / "deploy" / "egress.pf.conf").read_text(encoding="utf-8")
    assert "block drop out proto tcp from any to any port { 25, 465, 587 }" in mac_rules


def test_v1_policy_scan_rejects_forbidden_source(tmp_path) -> None:
    package = tmp_path / "mail_agent"
    package.mkdir()
    (package / "bad.py").write_text("import " + "smtp" + "lib\n", encoding="utf-8")
    (tmp_path / "uv.lock").write_text("version = 1\nrevision = 2\n", encoding="utf-8")
    assert scan(tmp_path) == ["mail_agent/bad.py contains a forbidden capability"]


def test_v1_policy_scan_rejects_raw_forbidden_port(tmp_path) -> None:
    package = tmp_path / "mail_agent"
    package.mkdir()
    (package / "bad.py").write_text(
        "import socket\nsocket.create_connection(('example.invalid', " + "587" + "))\n",
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text("version = 1\nrevision = 2\n", encoding="utf-8")
    assert scan(tmp_path) == ["mail_agent/bad.py contains a forbidden egress port"]


def _permission_store(tmp_path):
    database = Database(tmp_path / "policy.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef", user_id="user-1"
    )
    first = repository.create_account(
        user_id, "gmail", "one@example.test", "One", account_id="account-1"
    )
    second = repository.create_account(
        user_id, "gmail", "two@example.test", "Two", account_id="account-2"
    )
    return PermissionStore(database, DeployFloors.all_enabled()), user_id, first, second


def test_effective_resolves_account_then_user_default_then_built_in(tmp_path) -> None:
    """One resolution order, in all four states a row can be in."""
    permissions, user_id, first, second = _permission_store(tmp_path)

    # 1. Built in: no default row, no account row.
    assert permissions.effective(user_id, first, Action.ARCHIVE_MESSAGE) == PermissionMode.ASK
    assert permissions.override(user_id, first, Action.ARCHIVE_MESSAGE) is None
    assert permissions.default(user_id, Action.ARCHIVE_MESSAGE) == PermissionMode.ASK

    # 2. The user default wins over the built-in one, for every mailbox.
    permissions.set_default(user_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW)
    assert permissions.default(user_id, Action.ARCHIVE_MESSAGE) == PermissionMode.ALLOW
    for account_id in (first, second):
        assert permissions.effective(user_id, account_id, Action.ARCHIVE_MESSAGE) == PermissionMode.ALLOW
        assert permissions.override(user_id, account_id, Action.ARCHIVE_MESSAGE) is None

    # 3. The account's own exception wins over the user default, and only for that mailbox.
    permissions.set_mode(user_id, first, Action.ARCHIVE_MESSAGE, PermissionMode.DENY)
    assert permissions.effective(user_id, first, Action.ARCHIVE_MESSAGE) == PermissionMode.DENY
    assert permissions.override(user_id, first, Action.ARCHIVE_MESSAGE) == PermissionMode.DENY
    assert permissions.effective(user_id, second, Action.ARCHIVE_MESSAGE) == PermissionMode.ALLOW

    # 4. Clearing the exception falls back to the user default, not to the built-in one.
    permissions.clear_mode(user_id, first, Action.ARCHIVE_MESSAGE)
    assert permissions.override(user_id, first, Action.ARCHIVE_MESSAGE) is None
    assert permissions.effective(user_id, first, Action.ARCHIVE_MESSAGE) == PermissionMode.ALLOW

    # And with the user default gone too, the built-in one is what is left.
    with permissions.database.connect() as connection:
        connection.execute("DELETE FROM permission_defaults WHERE user_id = ?", (user_id,))
    assert permissions.effective(user_id, first, Action.ARCHIVE_MESSAGE) == PermissionMode.ASK


@pytest.mark.parametrize("existing_default", [None, PermissionMode.ASK, PermissionMode.DENY])
@pytest.mark.parametrize("matching_count", [1, 2])
def test_setting_default_removes_only_matching_exceptions(
    tmp_path, existing_default, matching_count
) -> None:
    permissions, user_id, first, second = _permission_store(tmp_path)
    repository = Repository(permissions.database)
    other_user = repository.create_user(
        "other@example.test", "other-mcp-token", "human-token-other-0123456789abcdef",
        user_id="other-user",
    )
    other_account = repository.create_account(
        other_user, "gmail", "other@gmail.test", "Other", account_id="other-account"
    )
    if existing_default is not None:
        assert permissions.set_default(user_id, Action.SET_FLAG, existing_default) == 0
    differing_mode = PermissionMode.ASK if existing_default == PermissionMode.DENY else PermissionMode.DENY
    permissions.set_mode(user_id, first, Action.SET_FLAG, differing_mode)
    matching_accounts = [second]
    if matching_count == 2:
        matching_accounts.append(repository.create_account(
            user_id, "gmail", "three@example.test", "Three", account_id="account-3"
        ))
    for account_id in matching_accounts:
        permissions.set_mode(user_id, account_id, Action.SET_FLAG, PermissionMode.ALLOW)
        permissions.set_mode(user_id, account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW)
    permissions.set_mode(other_user, other_account, Action.SET_FLAG, PermissionMode.ALLOW)

    assert permissions.set_default(user_id, Action.SET_FLAG, PermissionMode.ALLOW) == matching_count

    assert permissions.default(user_id, Action.SET_FLAG) == PermissionMode.ALLOW
    assert permissions.override(user_id, first, Action.SET_FLAG) == differing_mode
    assert permissions.effective(user_id, first, Action.SET_FLAG) == differing_mode
    for account_id in matching_accounts:
        assert permissions.override(user_id, account_id, Action.SET_FLAG) is None
        assert permissions.effective(user_id, account_id, Action.SET_FLAG) == PermissionMode.ALLOW
        assert permissions.override(user_id, account_id, Action.ARCHIVE_MESSAGE) == PermissionMode.ALLOW
    assert permissions.override(other_user, other_account, Action.SET_FLAG) == PermissionMode.ALLOW
    assert permissions.set_default(user_id, Action.SET_FLAG, PermissionMode.ALLOW) == 0
    assert permissions.override(user_id, first, Action.SET_FLAG) == differing_mode


@pytest.mark.parametrize("user_default", [None, PermissionMode.ALLOW, PermissionMode.DENY])
def test_setting_mailbox_mode_stores_only_differences(tmp_path, user_default) -> None:
    permissions, user_id, first, second = _permission_store(tmp_path)
    action = Action.TRASH_MESSAGE
    if user_default is not None:
        permissions.set_default(user_id, action, user_default)
    default = permissions.default(user_id, action)
    differing = PermissionMode.DENY if default != PermissionMode.DENY else PermissionMode.ALLOW

    permissions.set_mode(user_id, first, action, default)
    assert permissions.override(user_id, first, action) is None
    permissions.set_mode(user_id, first, action, differing)
    assert permissions.override(user_id, first, action) == differing
    assert permissions.effective(user_id, first, action) == differing
    permissions.set_mode(user_id, second, action, differing)
    permissions.set_mode(user_id, first, Action.SET_FLAG, PermissionMode.DENY)

    permissions.set_mode(user_id, first, action, default)
    assert permissions.override(user_id, first, action) is None
    assert permissions.effective(user_id, first, action) == default
    assert permissions.override(user_id, second, action) == differing
    assert permissions.override(user_id, first, Action.SET_FLAG) == PermissionMode.DENY


def test_defaults_and_exceptions_refuse_unowned_rows(tmp_path) -> None:
    permissions, user_id, first, _ = _permission_store(tmp_path)
    with pytest.raises(LookupError):
        permissions.set_default("user-nobody", Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW)
    with pytest.raises(LookupError):
        permissions.set_mode("user-nobody", first, Action.ARCHIVE_MESSAGE, PermissionMode.ASK)
    with pytest.raises(LookupError):
        permissions.clear_mode("user-nobody", first, Action.ARCHIVE_MESSAGE)
    with pytest.raises(LookupError):
        permissions.clear_mode(user_id, "account-nobody", Action.ARCHIVE_MESSAGE)


def test_a_deploy_floor_denies_before_any_stored_row_is_read(tmp_path) -> None:
    permissions, user_id, first, _ = _permission_store(tmp_path)
    permissions.set_default(user_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW)
    permissions.set_mode(user_id, first, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW)
    floored = PermissionStore(
        permissions.database,
        DeployFloors.from_env({"MAIL_AGENT_ARCHIVE_MESSAGE_ENABLED": "0"}),
    )
    assert floored.effective(user_id, first, Action.ARCHIVE_MESSAGE) == PermissionMode.DENY
    assert floored.default(user_id, Action.ARCHIVE_MESSAGE) == PermissionMode.DENY
