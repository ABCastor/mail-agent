"""A new approval request notifies once; a re-request on the same nonce does not; nothing the agent
does on its own notifies at all."""

from __future__ import annotations

import os

import pytest

from mail_agent import app as app_module
from mail_agent.actions import Action
from mail_agent.approvals import ApprovalStore
from mail_agent.database import Database
from mail_agent.core import PermissionDenied
from mail_agent.policy import PermissionMode
from mail_agent.repository import Repository
from test_v1_page_speed import _mailbox_app


def test_notifier_fires_once_per_new_request(tmp_path) -> None:
    database = Database(tmp_path / "n.sqlite"); database.migrate()
    repo = Repository(database)
    user = repo.create_user("u@example.test", "mcp-token-u-0123456789abcdef0123456789", "human-token-u-0123456789abcdef0123456789")
    account = repo.create_account(user, "gmail", "u@gmail.test", "U")
    calls: list[tuple[str, str]] = []
    store = ApprovalStore(database, notifier=lambda pending, user_id: calls.append((pending.action.value, user_id)))
    first = store.request(user, account, Action.SET_FLAG, "m1:digest", "nonce-0123456789abcdef", display_resource="m1")
    again = store.request(user, account, Action.SET_FLAG, "m1:digest", "nonce-0123456789abcdef", display_resource="m1")
    assert first.approval_id == again.approval_id
    assert calls == [("set_flag", user)]


def test_notifier_failure_never_breaks_the_request(tmp_path) -> None:
    database = Database(tmp_path / "n2.sqlite"); database.migrate()
    repo = Repository(database)
    user = repo.create_user("u@example.test", "mcp-token-u-0123456789abcdef0123456789", "human-token-u-0123456789abcdef0123456789")
    account = repo.create_account(user, "gmail", "u@gmail.test", "U")
    def boom(pending, user_id):
        raise RuntimeError("no notifier here")
    store = ApprovalStore(database, notifier=boom)
    pending = store.request(user, account, Action.ARCHIVE_MESSAGE, "m2:digest", "nonce-abcdef0123456789", display_resource="m2")
    assert pending.approval_id


# The desktop notification is for one thing only: an approval that waits for the user. Whatever
# the agent does on its own (a read, an allowed change, its undo) stays silent.


def _record_notifications(monkeypatch) -> list[list[str]]:
    launched: list[list[str]] = []

    class Recorder:
        def __init__(self, argv, **_):
            launched.append(list(argv))

    monkeypatch.setenv("MAIL_AGENT_NOTIFY", "1")
    monkeypatch.setattr(app_module.sys, "platform", "darwin")
    monkeypatch.setattr(app_module.shutil, "which", lambda _: "/bin/echo")
    monkeypatch.setattr(app_module.subprocess, "Popen", Recorder)
    return launched


@pytest.mark.anyio
async def test_autonomous_actions_post_no_notification_and_a_waiting_approval_posts_one(tmp_path, monkeypatch):
    launched = _record_notifications(monkeypatch)
    app, _, user, account = _mailbox_app(tmp_path)
    core = app.state.core
    app.state.permissions.set_mode(user, account, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW)
    app.state.permissions.set_mode(user, account, Action.UNDO_MUTATION, PermissionMode.ALLOW)

    await core.invoke(user, Action.LIST_ACCOUNTS.value, {})
    receipt = await core.invoke(user, Action.ARCHIVE_MESSAGE.value, {
        "account_id": account, "message_id": "message-1", "nonce": "quiet-nonce-archive-0001"})
    await core.invoke(user, Action.UNDO_MUTATION.value, {
        "receipt_id": receipt["receipt_id"], "nonce": "quiet-nonce-undo-00000001"})
    assert launched == []

    with pytest.raises(PermissionDenied):   # Ask me: this one waits for him, so he hears about it
        await core.invoke(user, Action.SET_FLAG.value, {
            "account_id": account, "message_id": "message-2", "flagged": True,
            "nonce": "quiet-nonce-flag-00000001"})
    assert len(launched) == 1
    assert "Waiting for you" in launched[0]


def test_the_suite_itself_cannot_reach_the_real_notifier() -> None:
    assert os.environ.get("MAIL_AGENT_NOTIFY") == "0"
