"""Account order and labels are consistent across the API, settings and search."""

from __future__ import annotations

from importlib.resources import files

import pytest
from starlette.testclient import TestClient

from mail_agent.actions import Action
from mail_agent.cli import main
from mail_agent.database import Database
from mail_agent.grants import GrantStore
from mail_agent.repository import NotFoundError, Repository
from tests.test_v1_approvals import _approval_app, _human_headers
from tests.test_v1_chat_grants import CHAT
from tests.test_v1_enforcement import harness

HUMAN = ("user@example.test", "human-token-user-1-0123456789abcdef")


def _repository(tmp_path) -> tuple[Repository, str, str]:
    database = Database(tmp_path / "order.sqlite")
    database.migrate()
    repository = Repository(database)
    user = repository.create_user("user@example.test", "mcp-token", HUMAN[1], user_id="user-1")
    other = repository.create_user(
        "other@example.test", "mcp-token-2", "human-token-other-0123456789abcdef", user_id="user-2"
    )
    for name in ("a", "b", "c"):
        repository.create_account(user, "gmail", f"{name}@example.test", name.upper(), account_id=f"acct-{name}")
    repository.create_account(other, "gmail", "x@example.test", "X", account_id="acct-x")
    return repository, user, other


def _ids(repository: Repository, user_id: str) -> list[str]:
    return [account.id for account in repository.list_user_accounts(user_id)]


def test_migration_backfills_each_users_existing_order_as_positions(tmp_path) -> None:
    database = Database(tmp_path / "upgrade.sqlite")
    with database.connect() as connection:
        connection.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"
        )
        for migration in sorted(files("mail_agent.migrations").iterdir(), key=lambda item: item.name):
            if migration.suffix != ".sql" or int(migration.name[:4]) >= 8:
                continue
            connection.executescript(migration.read_text(encoding="utf-8"))
            connection.execute("INSERT INTO schema_migrations VALUES (?, 1)", (int(migration.name[:4]),))
        for user in ("user-1", "user-2"):
            connection.execute(
                "INSERT INTO users (id, tailscale_login, access_token_digest, human_token_digest, created_at) "
                "VALUES (?, ?, ?, ?, 1)",
                (user, f"{user}@example.test", f"digest-{user}", f"human-{user}"),
            )
        # Ids deliberately out of created_at order; one tie broken by id; one disconnected row.
        seeded = (
            ("z-late", "user-1", 30, 1),
            ("m-first", "user-1", 10, 1),
            ("b-tie", "user-1", 20, 0),
            ("a-tie", "user-1", 20, 1),
            ("q-only", "user-2", 5, 1),
            ("c-second", "user-2", 50, 1),
        )
        for account_id, user, created_at, enabled in seeded:
            connection.execute(
                "INSERT INTO accounts (id, user_id, provider, address, display_name, enabled, created_at) "
                "VALUES (?, ?, 'gmail', ?, 'Name', ?, ?)",
                (account_id, user, f"{account_id}@example.test", enabled, created_at),
            )
    database.migrate()
    database.migrate()  # Upgrading is idempotent.
    with database.connect() as connection:
        positions = {
            str(row["id"]): (int(row["position"]), str(row["label"]))
            for row in connection.execute("SELECT id, position, label FROM accounts")
        }
    assert positions == {
        "m-first": (1, ""), "a-tie": (2, ""), "b-tie": (3, ""), "z-late": (4, ""),
        "q-only": (1, ""), "c-second": (2, ""),
    }
    repository = Repository(database)
    assert _ids(repository, "user-1") == ["m-first", "a-tie", "b-tie", "z-late"]
    assert [a.id for a in repository.list_accounts("user-1")] == ["m-first", "a-tie", "z-late"]


def test_a_new_mailbox_joins_last_and_a_reconnect_keeps_its_place_and_label(tmp_path) -> None:
    repository, user, other = _repository(tmp_path)
    assert [a.position for a in repository.list_user_accounts(user)] == [1, 2, 3]
    assert [a.position for a in repository.list_user_accounts(other)] == [1]
    repository.set_account_order(user, ["acct-c", "acct-a"])
    repository.set_account_label(user, "acct-c", "main")
    repository.create_account(user, "microsoft", "d@example.test", "D", account_id="acct-d")
    assert _ids(repository, user) == ["acct-c", "acct-a", "acct-b", "acct-d"]
    repository.disconnect_account(user, "acct-c")
    again = repository.create_account(user, "gmail", "c@example.test", "C again")
    assert again == "acct-c"
    record = repository.get_account_record(user, "acct-c")
    assert (record.position, record.label, record.enabled) == (1, "main", True)
    assert _ids(repository, user) == ["acct-c", "acct-a", "acct-b", "acct-d"]


def test_set_account_order_puts_named_first_and_keeps_the_rest_in_order(tmp_path) -> None:
    repository, user, other = _repository(tmp_path)
    repository.disconnect_account(user, "acct-b")
    repository.set_account_order(user, ["acct-c"])
    assert _ids(repository, user) == ["acct-c", "acct-a", "acct-b"]
    assert [a.position for a in repository.list_user_accounts(user)] == [1, 2, 3]
    repository.set_account_order(user, ["acct-b", "acct-a", "acct-c"])
    assert _ids(repository, user) == ["acct-b", "acct-a", "acct-c"]
    assert [a.id for a in repository.list_accounts(user)] == ["acct-a", "acct-c"]  # connected only
    assert _ids(repository, other) == ["acct-x"]


@pytest.mark.parametrize(
    ("ids", "error"),
    [
        (["acct-a", "nope"], NotFoundError),
        (["acct-a", "acct-x"], NotFoundError),  # another user's mailbox looks missing
        (["acct-c", "acct-a", "acct-c"], ValueError),
    ],
)
def test_set_account_order_is_all_or_nothing(tmp_path, ids, error) -> None:
    repository, user, other = _repository(tmp_path)
    repository.set_account_order(user, ["acct-b"])
    with pytest.raises(error):
        repository.set_account_order(user, ids)
    assert _ids(repository, user) == ["acct-b", "acct-a", "acct-c"]
    assert [a.position for a in repository.list_user_accounts(user)] == [1, 2, 3]
    assert [a.position for a in repository.list_user_accounts(other)] == [1]


def test_labels_set_clear_trim_and_refuse_in_plain_words(tmp_path) -> None:
    repository, user, other = _repository(tmp_path)
    repository.set_account_label(user, "acct-a", "  main ")
    assert repository.get_account_record(user, "acct-a").label == "main"
    repository.set_account_label(user, "acct-b", "Second")
    with pytest.raises(ValueError, match=r'"Second" is already used by b@example\.test'):
        repository.set_account_label(user, "acct-c", "second")
    repository.set_account_label(user, "acct-b", "SECOND")  # its own label, recased
    repository.set_account_label(other, "acct-x", "second")  # labels are per user
    with pytest.raises(ValueError, match="at most 40 characters"):
        repository.set_account_label(user, "acct-c", "x" * 41)
    repository.set_account_label(user, "acct-c", "x" * 40)
    with pytest.raises(ValueError, match="control characters"):
        repository.set_account_label(user, "acct-c", "two\nlines")
    with pytest.raises(NotFoundError):
        repository.set_account_label(user, "acct-x", "mine")
    with pytest.raises(NotFoundError):
        repository.set_account_label(user, "nope", "mine")
    repository.set_account_label(user, "acct-a", "   ")
    labels = {a.id: a.label for a in repository.list_user_accounts(user)}
    assert labels == {"acct-a": "", "acct-b": "SECOND", "acct-c": "x" * 40}
    assert repository.get_account_record(other, "acct-x").label == "second"


@pytest.mark.anyio
async def test_list_accounts_and_tool_schemas_follow_the_owners_order_with_labels(tmp_path) -> None:
    value = harness(tmp_path)
    value.repository.create_account(value.user_id, "gmail", "second@example.test", "Second", account_id="account-2")
    value.repository.create_account(value.user_id, "gmail", "third@example.test", "Third", account_id="account-3")
    value.repository.set_account_order(value.user_id, ["account-2", "account-3"])
    value.repository.set_account_label(value.user_id, "account-2", "main")
    value.repository.set_account_label(value.user_id, value.account_id, "second")
    result = await value.core.invoke(value.user_id, Action.LIST_ACCOUNTS.value, {})
    assert [(a["account_id"], a["label"]) for a in result["accounts"]] == [
        ("account-2", "main"), ("account-3", ""), (value.account_id, "second"),
    ]
    assert set(result["accounts"][0]) == {"account_id", "provider", "address", "display_name", "label"}
    tools = {tool.name: tool for tool in value.core.tools_for(value.user_id)}
    assert tools["search_messages"].inputSchema["properties"]["account_id"]["enum"] == [
        "account-2", "account-3", value.account_id,
    ]
    description = tools["list_accounts"].description
    assert "order of importance" in description and "label" in description


def test_settings_lists_mailboxes_in_order_with_an_escaped_searchable_label(tmp_path) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    repository = app.state.repository
    repository.create_account(user_id, "gmail", "zz-first@example.test", "First", account_id="account-z")
    repository.set_account_order(user_id, ["account-z"])
    repository.set_account_label(user_id, account_id, "<b>second</b>")
    with TestClient(app) as client:
        page = client.get("/settings", headers=_human_headers(*HUMAN)).text
        found = client.get("/search", params={"q": "second"}, headers=_human_headers(*HUMAN)).text
    assert page.index("zz-first@example.test") < page.index("mailbox@example.test")
    assert ('<h2 class="addr">mailbox@example.test <span class="label">&lt;b&gt;second&lt;/b&gt;</span></h2>'
            in page)
    assert "<b>second</b>" not in page
    assert 'data-search="Disconnect Revoke Manage consent &lt;b&gt;second&lt;/b&gt;"' in page
    assert "mailbox@example.test</a>" in found


def test_grant_addresses_on_the_approvals_page_follow_the_owners_order(tmp_path) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    repository = app.state.repository
    repository.create_account(user_id, "gmail", "aa-later@example.test", "Later", account_id="account-0")
    GrantStore(app.state.database).create(
        user_id, [(account_id, Action.TRASH_THREAD), ("account-0", Action.TRASH_THREAD)],
        chat_key=CHAT, client="claude-code", job="Tidy two mailboxes", minutes=60,
    )
    assert app.state.grants.list_active(user_id)[0].account_ids == (account_id, "account-0")
    repository.set_account_order(user_id, ["account-0"])
    assert app.state.grants.list_active(user_id)[0].account_ids == ("account-0", account_id)
    with TestClient(app) as client:
        page = client.get("/approvals", headers=_human_headers(*HUMAN)).text
    assert page.index("aa-later@example.test") < page.index("mailbox@example.test")


def test_cli_lists_orders_and_labels_mailboxes(tmp_path, capsys) -> None:
    repository, user, _ = _repository(tmp_path)
    repository.disconnect_account(user, "acct-b")
    database = str(tmp_path / "order.sqlite")
    login = ["--database", database, "--login", "user@example.test"]

    main(["account", "list", *login])
    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[:2] for line in lines] == [
        ["1", "a@example.test"], ["2", "b@example.test"], ["3", "c@example.test"],
    ]
    assert lines[1].endswith("gmail  disconnected") and "acct-" not in "".join(lines)
    assert "x@example.test" not in "".join(lines)  # never another user's mailboxes

    main(["account", "order", "C@Example.test", "b@example.test", *login])
    out = capsys.readouterr().out
    assert [line.split()[1] for line in out.splitlines()] == ["c@example.test", "b@example.test", "a@example.test"]

    main(["account", "label", "c@example.test", "main", *login])
    assert capsys.readouterr().out.splitlines()[0].split() == ["1", "c@example.test", "main", "gmail"]
    main(["account", "label", "c@example.test", *login])
    assert capsys.readouterr().out.splitlines()[0].split() == ["1", "c@example.test", "gmail"]


def test_cli_refuses_unknown_addresses_and_clashing_labels_and_changes_nothing(tmp_path, capsys) -> None:
    repository, user, _ = _repository(tmp_path)
    repository.set_account_label(user, "acct-a", "main")
    login = ["--database", str(tmp_path / "order.sqlite"), "--login", "user@example.test"]
    for argv in (
        ["account", "order", "c@example.test", "x@example.test", *login],  # another user's mailbox
        ["account", "order", "missing@example.test", *login],
        ["account", "label", "missing@example.test", "main", *login],
        ["account", "label", "b@example.test", "MAIN", *login],
    ):
        with pytest.raises(SystemExit) as exit_info:
            main(argv)
        assert exit_info.value.code == 1
    err = capsys.readouterr().err
    assert "No mailbox x@example.test here" in err and "No mailbox missing@example.test here" in err
    assert 'Nothing changed: The label "main" is already used by a@example.test' in err
    assert _ids(repository, user) == ["acct-a", "acct-b", "acct-c"]
    assert repository.get_account_record(user, "acct-b").label == ""


def test_cli_needs_one_user_and_an_existing_database(tmp_path, capsys) -> None:
    _repository(tmp_path)
    with pytest.raises(SystemExit):
        main(["account", "list", "--database", str(tmp_path / "order.sqlite")])
    assert "Several users exist" in capsys.readouterr().err
    missing = tmp_path / "missing.sqlite"
    with pytest.raises(SystemExit):
        main(["account", "list", "--database", str(missing)])
    assert "No Casella Mail Agent database" in capsys.readouterr().err
    assert not missing.exists()
