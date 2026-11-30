from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path
import re
import time
import pytest
from starlette.testclient import TestClient

from mail_agent.actions import Action
from mail_agent.app import create_app
from mail_agent.policy import DeployFloors, PermissionMode


def _human_basic_header(login: str, token: str) -> str:
    encoded = base64.b64encode(f"{login}:{token}".encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def _make_settings_app(
    tmp_path: Path,
    *,
    floors: DeployFloors | None = None,
    db_name: str = "settings_test.sqlite",
    master_key: bytes = b"k" * 32,
):
    app = create_app(
        tmp_path / db_name,
        master_key=master_key,
        floors=floors or DeployFloors.all_enabled(),
        allowed_hosts=["testserver"],
        google_client_id="mock-client-id",
        google_client_secret="mock-client-secret",
        oauth_redirect_uri="http://127.0.0.1:8766/oauth/gmail/callback",
    )
    user_alice = app.state.repository.create_user(
        "alice@example.test",
        "mcp-token-alice-0123456789abcdef",
        "human-token-alice-0123456789abcdef",
        user_id="user-alice",
    )
    user_bob = app.state.repository.create_user(
        "bob@example.test",
        "mcp-token-bob-0123456789abcdef",
        "human-token-bob-0123456789abcdef",
        user_id="user-bob",
    )
    acc_alice = app.state.repository.create_account(
        user_alice, "gmail", "alice@gmail.test", "Alice Mailbox", account_id="acc-alice"
    )
    app.state.credentials.put("refresh-alice", user_alice, acc_alice, "gmail")

    acc_bob = app.state.repository.create_account(
        user_bob, "gmail", "bob@gmail.test", "Bob Mailbox", account_id="acc-bob"
    )
    app.state.credentials.put("refresh-bob", user_bob, acc_bob, "gmail")

    return app, user_alice, user_bob, acc_alice, acc_bob


def _mint_csrf(master_key: bytes, user_id: str, action: str, expires_at: int) -> str:
    csrf_key = hmac.digest(master_key, b"mail-agent-approval-csrf-v1", "sha256")
    payload = f"{user_id}\0{action}\0{expires_at}".encode("utf-8")
    signature = hmac.new(csrf_key, payload, hashlib.sha256).hexdigest()
    return f"{expires_at}.{signature}"


def test_gate_05_cross_user_isolation_on_settings_and_actions(tmp_path) -> None:
    app, user_alice, user_bob, acc_alice, acc_bob = _make_settings_app(tmp_path)
    client = TestClient(app)

    alice_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
    }
    bob_headers = {
        "tailscale-user-login": "bob@example.test",
        "authorization": _human_basic_header("bob@example.test", "human-token-bob-0123456789abcdef"),
    }

    # 1. GET /settings isolation: Bob's settings page must NOT display Alice's account or address
    bob_settings = client.get("/settings", headers=bob_headers)
    assert bob_settings.status_code == 200
    assert "bob@gmail.test" in bob_settings.text
    assert "alice@gmail.test" not in bob_settings.text
    assert acc_alice not in bob_settings.text

    alice_settings = client.get("/settings", headers=alice_headers)
    assert alice_settings.status_code == 200
    assert "alice@gmail.test" in alice_settings.text
    assert "bob@gmail.test" not in alice_settings.text
    assert acc_bob not in alice_settings.text

    # 2. Bob attempts to disconnect Alice's account -> 404
    bob_csrf_for_alice_acc = _mint_csrf(b"k" * 32, user_bob, f"disconnect:{acc_alice}", int(time.time()) + 1800)
    res_disconnect = client.post(
        f"/settings/accounts/{acc_alice}/disconnect",
        headers=bob_headers,
        data={"csrf": bob_csrf_for_alice_acc},
    )
    assert res_disconnect.status_code == 404
    assert res_disconnect.text == "not found"
    # Alice's account remains enabled
    alice_acc_record = app.state.repository.get_account_record(user_alice, acc_alice)
    assert alice_acc_record.enabled is True

    # 3. Bob attempts to revoke Alice's account -> 404
    bob_revoke_csrf = _mint_csrf(b"k" * 32, user_bob, f"revoke:{acc_alice}", int(time.time()) + 1800)
    res_revoke = client.post(
        f"/settings/accounts/{acc_alice}/revoke",
        headers=bob_headers,
        data={"csrf": bob_revoke_csrf},
    )
    assert res_revoke.status_code == 404
    assert res_revoke.text == "not found"
    alice_acc_record = app.state.repository.get_account_record(user_alice, acc_alice)
    assert alice_acc_record.enabled is True

    # 4. Bob attempts to change permissions on Alice's account -> 404
    bob_perm_csrf = _mint_csrf(
        b"k" * 32, user_bob, f"permission:{acc_alice}:archive_message", int(time.time()) + 1800
    )
    res_perm = client.post(
        "/settings/permissions",
        headers=bob_headers,
        data={
            "account_id": acc_alice,
            "action": "archive_message",
            "mode": "deny",
            "csrf": bob_perm_csrf,
        },
    )
    assert res_perm.status_code == 404
    assert res_perm.text == "not found"
    assert (
        app.state.permissions.effective(user_alice, acc_alice, Action.ARCHIVE_MESSAGE)
        == PermissionMode.ASK
    )


def test_gate_07_send_action_allow_mode_rejected(tmp_path) -> None:
    app, user_alice, _, acc_alice, _ = _make_settings_app(tmp_path)
    client = TestClient(app)
    alice_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
    }

    # Test send_message
    csrf_send_message = _mint_csrf(
        b"k" * 32, user_alice, f"permission:{acc_alice}:send_message", int(time.time()) + 1800
    )
    res_msg = client.post(
        "/settings/permissions",
        headers=alice_headers,
        data={
            "account_id": acc_alice,
            "action": "send_message",
            "mode": "allow",
            "csrf": csrf_send_message,
        },
    )
    assert res_msg.status_code == 400
    assert "Send actions are capped at human approval and cannot be set to allow." in res_msg.text
    assert (
        app.state.permissions.effective(user_alice, acc_alice, Action.SEND_MESSAGE)
        == PermissionMode.DENY
    )

    # Test send_draft
    csrf_send_draft = _mint_csrf(
        b"k" * 32, user_alice, f"permission:{acc_alice}:send_draft", int(time.time()) + 1800
    )
    res_draft = client.post(
        "/settings/permissions",
        headers=alice_headers,
        data={
            "account_id": acc_alice,
            "action": "send_draft",
            "mode": "allow",
            "csrf": csrf_send_draft,
        },
    )
    assert res_draft.status_code == 400
    assert "Send actions are capped at human approval and cannot be set to allow." in res_draft.text
    assert (
        app.state.permissions.effective(user_alice, acc_alice, Action.SEND_DRAFT)
        == PermissionMode.DENY
    )

    # Assert no 'allow' rows exist in permission_profiles table for send actions
    with app.state.database.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM permission_profiles WHERE user_id = ? AND action IN ('send_message', 'send_draft') AND mode = 'allow'",
            (user_alice,),
        ).fetchall()
        assert len(rows) == 0


def test_gate_08_deploy_floor_overrides_form_and_profile(tmp_path) -> None:
    # Build the app with deploy floors setting SEND_ENABLED=0
    app, user_alice, _, acc_alice, _ = _make_settings_app(
        tmp_path,
        floors=DeployFloors.from_env({"SEND_ENABLED": "0"}),
        db_name="floor_test.sqlite",
    )
    client = TestClient(app)
    alice_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
    }

    # Verify settings HTML shows the disabled message for send actions
    settings_res = client.get("/settings", headers=alice_headers)
    assert settings_res.status_code == 200
    assert (
        "This instance was started with sending switched off and no setting here can turn it on."
        in settings_res.text
    )

    # Submit a forged form attempting to set send_message to 'ask'
    csrf_send_message = _mint_csrf(
        b"k" * 32, user_alice, f"permission:{acc_alice}:send_message", int(time.time()) + 1800
    )
    post_res = client.post(
        "/settings/permissions",
        headers=alice_headers,
        data={
            "account_id": acc_alice,
            "action": "send_message",
            "mode": "ask",
            "csrf": csrf_send_message,
        },
        follow_redirects=False,
    )
    assert post_res.status_code == 303

    # Assert effective mode is STILL 'deny' because deploy floor overrides the profile
    assert (
        app.state.permissions.effective(user_alice, acc_alice, Action.SEND_MESSAGE)
        == PermissionMode.DENY
    )
    assert (
        app.state.permissions.effective(user_alice, acc_alice, Action.SEND_DRAFT)
        == PermissionMode.DENY
    )


def test_gate_09_csrf_validation_and_rejections(tmp_path) -> None:
    master_key = b"k" * 32
    app, user_alice, user_bob, acc_alice, _ = _make_settings_app(
        tmp_path, master_key=master_key, db_name="csrf_test.sqlite"
    )
    client = TestClient(app)
    alice_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
    }

    now = int(time.time())
    expired_time = now - 3600
    valid_time = now + 1800

    # 1. No CSRF field / empty CSRF -> 403
    # /settings/permissions
    res1 = client.post(
        "/settings/permissions",
        headers=alice_headers,
        data={"account_id": acc_alice, "action": "archive_message", "mode": "allow"},
    )
    assert res1.status_code == 403

    # /settings/accounts/{account_id}/disconnect
    res2 = client.post(
        f"/settings/accounts/{acc_alice}/disconnect",
        headers=alice_headers,
        data={},
    )
    assert res2.status_code == 403

    # /settings/accounts/{account_id}/revoke
    res3 = client.post(
        f"/settings/accounts/{acc_alice}/revoke",
        headers=alice_headers,
        data={},
    )
    assert res3.status_code == 403

    # /oauth/gmail/start
    res4 = client.post(
        "/oauth/gmail/start",
        headers=alice_headers,
        data={},
    )
    assert res4.status_code == 403

    # 2. Expired CSRF token -> 403
    expired_perm_csrf = _mint_csrf(
        master_key, user_alice, f"permission:{acc_alice}:archive_message", expired_time
    )
    res_exp_perm = client.post(
        "/settings/permissions",
        headers=alice_headers,
        data={
            "account_id": acc_alice,
            "action": "archive_message",
            "mode": "allow",
            "csrf": expired_perm_csrf,
        },
    )
    assert res_exp_perm.status_code == 403

    expired_disc_csrf = _mint_csrf(master_key, user_alice, f"disconnect:{acc_alice}", expired_time)
    res_exp_disc = client.post(
        f"/settings/accounts/{acc_alice}/disconnect",
        headers=alice_headers,
        data={"csrf": expired_disc_csrf},
    )
    assert res_exp_disc.status_code == 403

    expired_revoke_csrf = _mint_csrf(master_key, user_alice, f"revoke:{acc_alice}", expired_time)
    res_exp_revoke = client.post(
        f"/settings/accounts/{acc_alice}/revoke",
        headers=alice_headers,
        data={"csrf": expired_revoke_csrf},
    )
    assert res_exp_revoke.status_code == 403

    expired_oauth_csrf = _mint_csrf(master_key, user_alice, "oauth_start", expired_time)
    res_exp_oauth = client.post(
        "/oauth/gmail/start",
        headers=alice_headers,
        data={"csrf": expired_oauth_csrf},
    )
    assert res_exp_oauth.status_code == 403

    # 3. Another user's CSRF token (minted for user_bob, sent by user_alice) -> 403
    bob_perm_csrf = _mint_csrf(
        master_key, user_bob, f"permission:{acc_alice}:archive_message", valid_time
    )
    res_bob_perm = client.post(
        "/settings/permissions",
        headers=alice_headers,
        data={
            "account_id": acc_alice,
            "action": "archive_message",
            "mode": "allow",
            "csrf": bob_perm_csrf,
        },
    )
    assert res_bob_perm.status_code == 403

    bob_disc_csrf = _mint_csrf(master_key, user_bob, f"disconnect:{acc_alice}", valid_time)
    res_bob_disc = client.post(
        f"/settings/accounts/{acc_alice}/disconnect",
        headers=alice_headers,
        data={"csrf": bob_disc_csrf},
    )
    assert res_bob_disc.status_code == 403

    bob_oauth_csrf = _mint_csrf(master_key, user_bob, "oauth_start", valid_time)
    res_bob_oauth = client.post(
        "/oauth/gmail/start",
        headers=alice_headers,
        data={"csrf": bob_oauth_csrf},
    )
    assert res_bob_oauth.status_code == 403

    # 4. Token minted for a different action string -> 403
    # Token minted for archive_message submitted for trash_message
    perm_wrong_action = _mint_csrf(
        master_key, user_alice, f"permission:{acc_alice}:archive_message", valid_time
    )
    res_wrong_perm = client.post(
        "/settings/permissions",
        headers=alice_headers,
        data={
            "account_id": acc_alice,
            "action": "trash_message",
            "mode": "allow",
            "csrf": perm_wrong_action,
        },
    )
    assert res_wrong_perm.status_code == 403

    # Token minted for oauth_start submitted for disconnect
    oauth_csrf_on_disc = _mint_csrf(master_key, user_alice, "oauth_start", valid_time)
    res_disc_wrong_action = client.post(
        f"/settings/accounts/{acc_alice}/disconnect",
        headers=alice_headers,
        data={"csrf": oauth_csrf_on_disc},
    )
    assert res_disc_wrong_action.status_code == 403

    # Token minted for disconnect submitted for revoke
    disc_csrf_on_revoke = _mint_csrf(
        master_key, user_alice, f"disconnect:{acc_alice}", valid_time
    )
    res_revoke_wrong_action = client.post(
        f"/settings/accounts/{acc_alice}/revoke",
        headers=alice_headers,
        data={"csrf": disc_csrf_on_revoke},
    )
    assert res_revoke_wrong_action.status_code == 403


def test_permission_change_returns_to_the_changed_row(tmp_path) -> None:
    """A click on a picker must not send the page back to the top: the redirect carries the row's anchor."""
    from starlette.testclient import TestClient
    app, user_alice, _, acc_alice, _ = _make_settings_app(tmp_path)
    with TestClient(app) as client:
        headers = {"tailscale-user-login": "alice@example.test", "Authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef")}
        page = client.get("/settings", headers=headers).text
        assert f'id="perm-{acc_alice}-archive_message"' in page
        match = re.search(r'name="csrf" value="([^"]+)"><input type="hidden" name="account_id" value="' + acc_alice + r'"><input type="hidden" name="action" value="archive_message"><input type="hidden" name="mode" value="allow">', page)
        assert match is not None, "archive_message allow form not found"
        res = client.post("/settings/permissions", headers=headers, data={"csrf": match.group(1), "account_id": acc_alice, "action": "archive_message", "mode": "allow"}, follow_redirects=False)
        assert res.status_code == 303 and res.headers["location"] == f"/settings#perm-{acc_alice}-archive_message"


def _settings_headers() -> dict[str, str]:
    return {
        "tailscale-user-login": "alice@example.test",
        "Authorization": _human_basic_header(
            "alice@example.test", "human-token-alice-0123456789abcdef"
        ),
    }


def _row(page: str, row_id: str) -> str:
    after_anchor = page.split(f'id="{row_id}"', 1)[1]
    return after_anchor.split('<div class="perm"', 1)[0]


def test_settings_offer_three_states_and_never_the_retired_host(tmp_path) -> None:
    app, _, _, acc_alice, _ = _make_settings_app(tmp_path)

    with TestClient(app) as client:
        page = client.get("/settings", headers=_settings_headers()).text

    assert 'value="host"' not in page
    assert "Ask me in the chat" not in page and "Ask me on this page" not in page

    for row_id in (
        "perm-default-archive_message",
        "perm-default-get_message",
        f"perm-{acc_alice}-archive_message",
    ):
        row = _row(page, row_id)
        assert row.index("Always allow") < row.index("Ask me") < row.index("Blocked")

    for row_id in ("perm-default-send_message", f"perm-{acc_alice}-send_message"):
        send_row = _row(page, row_id)
        assert 'name="mode" value="allow"' not in send_row
        assert 'name="mode" value="ask"' in send_row


def test_settings_render_one_default_block_and_only_differing_rows_per_mailbox(tmp_path) -> None:
    """The owner reads one default list, then only what each mailbox does differently."""
    app, user_alice, _, acc_alice, _ = _make_settings_app(tmp_path)
    app.state.permissions.set_mode(
        user_alice, acc_alice, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )

    with TestClient(app) as client:
        page = client.get("/settings", headers=_settings_headers()).text
        app.state.permissions.clear_mode(user_alice, acc_alice, Action.ARCHIVE_MESSAGE)
        cleared = client.get("/settings", headers=_settings_headers()).text

    assert "Every mailbox" in page
    assert 'action="/settings/permissions/default"' in page
    assert 'id="perm-default-archive_message"' in page

    mailbox = page.split('<h2 class="addr">alice@gmail.test</h2>', 1)[1]
    above_fold, fold = mailbox.split('<details class="perms"', 1)
    # The mailbox differs on archive_message only, so that is the only row in the open.
    assert f'id="perm-{acc_alice}-archive_message"' in above_fold
    assert "Default: Ask me" in above_fold
    assert "Follow default" in above_fold
    assert 'action="/settings/permissions/follow-default"' in above_fold
    assert f'id="perm-{acc_alice}-trash_message"' not in above_fold
    assert f'id="perm-{acc_alice}-trash_message"' in fold
    assert "Follow default" not in fold

    cleared_mailbox = cleared.split('<h2 class="addr">alice@gmail.test</h2>', 1)[1]
    assert "Follow default" not in cleared_mailbox
    assert "No exceptions" in cleared_mailbox


def test_a_provider_block_is_stated_in_the_open_and_a_deploy_floor_is_not(tmp_path) -> None:
    """What THIS mailbox cannot do is its own difference; an instance-wide floor is said once."""
    app, user_alice, _, _, _ = _make_settings_app(
        tmp_path, floors=DeployFloors.from_env({"MAIL_AGENT_SET_SPAM_ENABLED": "0"})
    )
    acc_ms = app.state.repository.create_account(
        user_alice, "microsoft", "alice@university.example", "Work", account_id="acc-ms"
    )

    with TestClient(app) as client:
        page = client.get("/settings", headers=_settings_headers()).text

    mailbox = page.split('<h2 class="addr">alice@university.example</h2>', 1)[1]
    above_fold, fold = mailbox.split('<details class="perms"', 1)
    assert f'id="perm-{acc_ms}-send_message"' in above_fold
    assert f'id="perm-{acc_ms}-create_label"' in above_fold
    assert "Blocked by Microsoft permissions" in above_fold
    assert f'id="perm-{acc_ms}-set_spam"' in fold
    assert "Off on this instance" in fold
    assert "Off on this instance" in _row(page, "perm-default-set_spam")
    assert 'name="mode"' not in _row(page, "perm-default-set_spam")


def test_default_route_writes_the_user_default_for_every_mailbox(tmp_path) -> None:
    app, user_alice, _, acc_alice, _ = _make_settings_app(tmp_path)
    acc_alice_2 = app.state.repository.create_account(
        user_alice, "gmail", "alice.two@gmail.test", "Second", account_id="acc-alice-2"
    )
    headers = _settings_headers()

    with TestClient(app) as client:
        page = client.get("/settings", headers=headers).text
        match = re.search(
            r'action="/settings/permissions/default"><input type="hidden" name="csrf" value="([^"]+)">'
            r'<input type="hidden" name="action" value="archive_message"><input type="hidden" name="mode" value="allow">',
            page,
        )
        assert match is not None, "default archive_message allow form not found"
        response = client.post(
            "/settings/permissions/default",
            headers=headers,
            data={"csrf": match.group(1), "action": "archive_message", "mode": "allow"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/settings#perm-default-archive_message"

        forged = client.post(
            "/settings/permissions/default",
            headers=headers,
            data={"csrf": "nope", "action": "trash_message", "mode": "allow"},
            follow_redirects=False,
        )
        assert forged.status_code == 403

    for account_id in (acc_alice, acc_alice_2):
        assert (
            app.state.permissions.effective(user_alice, account_id, Action.ARCHIVE_MESSAGE)
            == PermissionMode.ALLOW
        )
        assert app.state.permissions.override(user_alice, account_id, Action.ARCHIVE_MESSAGE) is None
    assert (
        app.state.permissions.effective(user_alice, acc_alice, Action.TRASH_MESSAGE)
        == PermissionMode.ASK
    )


@pytest.mark.parametrize("exception_count", [1, 2])
def test_default_route_shows_removed_mailbox_exceptions_notice(tmp_path, exception_count) -> None:
    app, user_alice, _, acc_alice, _ = _make_settings_app(tmp_path)
    accounts = [acc_alice]
    if exception_count == 2:
        accounts.append(app.state.repository.create_account(
            user_alice, "gmail", "alice.two@gmail.test", "Second", account_id="acc-alice-2"
        ))
    for account_id in accounts:
        app.state.permissions.set_mode(user_alice, account_id, Action.SET_FLAG, PermissionMode.ALLOW)

    differing_account = app.state.repository.create_account(
        user_alice, "gmail", "different@gmail.test", "Different", account_id="acc-different"
    )
    app.state.permissions.set_mode(
        user_alice, differing_account, Action.SET_FLAG, PermissionMode.DENY
    )

    with TestClient(app) as client:
        page = client.get("/settings", headers=_settings_headers()).text
        row = _row(page, "perm-default-set_flag")
        csrf = re.search(r'name="csrf" value="([^"]+)"', row)
        assert csrf is not None
        response = client.post(
            "/settings/permissions/default",
            headers=_settings_headers(),
            data={"csrf": csrf.group(1), "action": "set_flag", "mode": "allow"},
            follow_redirects=False,
        )

    assert response.status_code == 200
    noun = "exception" if exception_count == 1 else "exceptions"
    assert (
        f'<p class="note" role="alert">Also removed {exception_count} mailbox {noun} '
        'that now match this setting.</p>'
    ) in response.text
    assert "A mailbox exception that matches this setting is removed automatically." in response.text
    assert "An exception only stays while it differs from the general setting." in response.text
    assert app.state.permissions.override(user_alice, differing_account, Action.SET_FLAG) == PermissionMode.DENY
    for account_id in accounts:
        assert app.state.permissions.override(user_alice, account_id, Action.SET_FLAG) is None
        assert app.state.permissions.effective(user_alice, account_id, Action.SET_FLAG) == PermissionMode.ALLOW


def test_follow_default_route_deletes_only_that_mailboxes_exception(tmp_path) -> None:
    app, user_alice, _, acc_alice, _ = _make_settings_app(tmp_path)
    headers = _settings_headers()
    app.state.permissions.set_default(user_alice, Action.ARCHIVE_MESSAGE, PermissionMode.DENY)
    app.state.permissions.set_mode(
        user_alice, acc_alice, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )

    with TestClient(app) as client:
        page = client.get("/settings", headers=headers).text
        match = re.search(
            r'action="/settings/permissions/follow-default"><input type="hidden" name="csrf" value="([^"]+)">'
            r'<input type="hidden" name="account_id" value="' + acc_alice + r'">'
            r'<input type="hidden" name="action" value="archive_message">',
            page,
        )
        assert match is not None, "follow-default form not found"
        forged = client.post(
            "/settings/permissions/follow-default",
            headers=headers,
            data={"csrf": "nope", "account_id": acc_alice, "action": "archive_message"},
            follow_redirects=False,
        )
        assert forged.status_code == 403
        assert (
            app.state.permissions.override(user_alice, acc_alice, Action.ARCHIVE_MESSAGE)
            == PermissionMode.ALLOW
        )
        response = client.post(
            "/settings/permissions/follow-default",
            headers=headers,
            data={
                "csrf": match.group(1),
                "account_id": acc_alice,
                "action": "archive_message",
            },
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert (
            response.headers["location"] == f"/settings#perm-{acc_alice}-archive_message"
        )

    assert app.state.permissions.override(user_alice, acc_alice, Action.ARCHIVE_MESSAGE) is None
    assert (
        app.state.permissions.effective(user_alice, acc_alice, Action.ARCHIVE_MESSAGE)
        == PermissionMode.DENY
    )


def test_another_user_cannot_reach_the_default_or_follow_routes(tmp_path) -> None:
    app, user_alice, user_bob, acc_alice, _ = _make_settings_app(tmp_path)
    bob_headers = {
        "tailscale-user-login": "bob@example.test",
        "Authorization": _human_basic_header(
            "bob@example.test", "human-token-bob-0123456789abcdef"
        ),
    }
    app.state.permissions.set_mode(
        user_alice, acc_alice, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    with TestClient(app) as client:
        stolen = _mint_csrf(
            b"k" * 32,
            user_alice,
            f"permission-follow:{acc_alice}:archive_message",
            int(time.time()) + 1800,
        )
        response = client.post(
            "/settings/permissions/follow-default",
            headers=bob_headers,
            data={"csrf": stolen, "account_id": acc_alice, "action": "archive_message"},
        )
        assert response.status_code == 404
        assert response.text == "not found"
    assert (
        app.state.permissions.override(user_alice, acc_alice, Action.ARCHIVE_MESSAGE)
        == PermissionMode.ALLOW
    )


def test_static_serves_the_marks_the_pages_actually_reference() -> None:
    """The stylesheet names two beaver files; the static route serves an extension allowlist.
    Adding a file without adding its type gave a silent 404 and an empty footer once."""
    import re
    from pathlib import Path
    static = Path(__file__).resolve().parents[1] / "mail_agent" / "static"
    css = (static / "mail-agent.css").read_text()
    referenced = set(re.findall(r"url\(/static/([A-Za-z0-9._-]+)\)", css))
    for name in referenced:
        assert (static / name).is_file(), f"{name} is referenced by the stylesheet but not present"
        assert (static / name).suffix in {".woff2", ".css"}, f"{name} has no served media type"


def test_footer_castor_links_to_the_studio_site() -> None:
    """The footer links to the studio site."""
    from mail_agent.pages import FOOTER
    assert '<a class="lock" href="https://abcastor.com/"' in FOOTER

def test_revoke_takes_a_deliberate_second_click_and_every_read_has_a_row(tmp_path) -> None:
    """Revocation needs confirmation, and each governed read has a permission control."""
    import re as _re
    from mail_agent.pages import GROUPS, render_settings
    grouped = {name for _, names in GROUPS for name in names}
    assert {"list_drafts", "get_draft", "list_labels"} <= grouped
    src = open("mail_agent/pages.py", encoding="utf-8").read()
    revoke = src[src.index('revoke = (\n            \'<details class="confirm">'):]
    revoke = revoke[: revoke.index("        )")]
    assert "<summary>Revoke at Google" in revoke and "Yes, revoke at Google" in revoke
    assert revoke.index("<summary>") < revoke.index("<form") < revoke.index("</details>")
    assert _re.search(r"cannot be undone", revoke)
