from __future__ import annotations

import io
import hashlib
import logging
import sqlite3
from importlib.resources import files

import pytest
from cryptography.exceptions import InvalidTag

from mail_agent.credentials import CredentialCipher, CredentialStore, EncryptedCredential
from mail_agent.database import Database
from mail_agent.oauth import OAuthStateError, OAuthStateStore
from mail_agent.redaction import (
    SecretRedactionFilter,
    install_runtime_redaction,
    register_runtime_secret,
)
from mail_agent.repository import Repository


def seeded_database(tmp_path):
    database = Database(tmp_path / "v1.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "token", "human-token-user-1-0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    return database, user_id, account_id


def test_migrations_enable_wal_and_create_exact_core_tables(tmp_path) -> None:
    database = Database(tmp_path / "v1.sqlite")
    database.migrate()
    database.migrate()
    with database.connect() as connection:
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            if not row[0].startswith("sqlite_")
        }
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert connection.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0] == 8
    assert tables == {
        "schema_migrations",
        "users",
        "accounts",
        "credentials",
        "oauth_state",
        "permission_profiles",
        "permission_defaults",
        "approval_tokens",
        "mutation_events",
        "recipient_allowlist",
        "outbound_notifications",
        "chat_grants",
    }


def test_three_state_migration_preserves_rows_and_maps_host_to_ask(tmp_path) -> None:
    """Every stored row survives 0006; only the retired 'host' value changes, to 'ask'."""
    database = Database(tmp_path / "upgrade.sqlite")
    old_migrations = (
        "0001_initial.sql",
        "0002_send_controls_and_human_approvals.sql",
        "0003_human_tokens_and_approval_content.sql",
        "0004_host_permission_mode.sql",
        "0005_microsoft_provider.sql",
    )
    migration_root = files("mail_agent.migrations")
    with database.connect() as connection:
        connection.execute(
            "CREATE TABLE schema_migrations "
            "(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"
        )
        for migration_name in old_migrations:
            connection.executescript(
                (migration_root / migration_name).read_text(encoding="utf-8")
            )
            connection.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, 1)",
                (int(migration_name[:4]),),
            )

    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test",
        "token",
        "human-token-user-1-0123456789abcdef",
        user_id="user-1",
    )
    # Seed the historical schema directly: today's repository writes columns it predates.
    account_id = "account-1"
    with database.connect() as connection:
        connection.execute(
            "INSERT INTO accounts (id, user_id, provider, address, display_name, created_at) "
            "VALUES (?, ?, 'gmail', 'mailbox@example.test', 'Mailbox', 1)",
            (account_id, user_id),
        )
    stored = (
        ("archive_message", "host", 7),
        ("trash_message", "ask", 8),
        ("get_message", "allow", 9),
        ("send_message", "deny", 10),
    )
    with database.connect() as connection:
        for action, mode, updated_at in stored:
            connection.execute(
                "INSERT INTO permission_profiles (user_id, account_id, action, mode, updated_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (user_id, account_id, action, mode, updated_at),
            )

    database.migrate()
    database.migrate()  # Upgrading is idempotent.

    with database.connect() as connection:
        rows = {
            row["action"]: (row["mode"], row["updated_at"])
            for row in connection.execute(
                "SELECT action, mode, updated_at FROM permission_profiles "
                "WHERE user_id = ? AND account_id = ?",
                (user_id, account_id),
            )
        }
        assert rows == {
            "archive_message": ("ask", 7),
            "trash_message": ("ask", 8),
            "get_message": ("allow", 9),
            "send_message": ("deny", 10),
        }
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        # No stored permission can be 'host' any more, at either level.
        for statement, values in (
            (
                "INSERT INTO permission_profiles VALUES (?, ?, 'set_flag', 'host', 11)",
                (user_id, account_id),
            ),
            (
                "INSERT INTO permission_defaults VALUES (?, 'set_flag', 'host', 11)",
                (user_id,),
            ),
        ):
            with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
                connection.execute(statement, values)


def test_three_state_migration_refuses_a_lossy_rebuild(tmp_path) -> None:
    """The migration's own self-check is falsifiable: a copy that drops a row must abort."""
    database = Database(tmp_path / "lossy.sqlite")
    migration_root = files("mail_agent.migrations")
    with database.connect() as connection:
        connection.execute(
            "CREATE TABLE schema_migrations "
            "(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"
        )
        for migration in sorted(migration_root.iterdir(), key=lambda item: item.name):
            if migration.suffix != ".sql" or int(migration.name[:4]) >= 6:
                continue
            connection.executescript(migration.read_text(encoding="utf-8"))
            connection.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, 1)",
                (int(migration.name[:4]),),
            )
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "token", "human-token-user-1-0123456789abcdef", user_id="user-1"
    )
    # Seed the historical schema directly: today's repository writes columns it predates.
    account_id = "account-1"
    with database.connect() as connection:
        connection.execute(
            "INSERT INTO accounts (id, user_id, provider, address, display_name, created_at) "
            "VALUES (?, ?, 'gmail', 'mailbox@example.test', 'Mailbox', 1)",
            (account_id, user_id),
        )
    with database.connect() as connection:
        connection.execute(
            "INSERT INTO permission_profiles (user_id, account_id, action, mode, updated_at) "
            "VALUES (?, ?, 'archive_message', 'host', 7)",
            (user_id, account_id),
        )

    sql = (
        migration_root / "0006_three_permission_states_and_defaults.sql"
    ).read_text(encoding="utf-8")
    lossy = sql.replace(
        "FROM permission_profiles;\n\nDROP TABLE",
        "FROM permission_profiles WHERE mode <> 'host';\n\nDROP TABLE",
    )
    assert lossy != sql

    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        with database.connect() as connection:
            connection.executescript(lossy)

    with database.connect() as connection:
        assert connection.execute(
            "SELECT mode FROM permission_profiles WHERE action = 'archive_message'"
        ).fetchone()[0] == "host"


def test_database_context_closes_connections_and_human_token_is_digest_only(tmp_path) -> None:
    database = Database(tmp_path / "v1.sqlite")
    database.migrate()
    human_token = "human-secret-never-store-raw-0123456789"
    repository = Repository(database)
    repository.create_user(
        "user@example.test", "mcp-token", human_token, user_id="user-1"
    )
    with pytest.raises(ValueError, match="must be distinct"):
        repository.create_user(
            "bad@example.test", "same-token", "same-token", user_id="bad-user"
        )
    with database.connect() as connection:
        managed_connection = connection
        row = connection.execute(
            "SELECT access_token_digest, human_token_digest FROM users WHERE id = 'user-1'"
        ).fetchone()
    assert row["human_token_digest"] == hashlib.sha256(
        human_token.encode("utf-8")
    ).hexdigest()
    assert row["human_token_digest"] != row["access_token_digest"]
    assert human_token.encode() not in b"".join(
        path.read_bytes() for path in tmp_path.glob("v1.sqlite*")
    )
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        managed_connection.execute("SELECT 1")


def test_credentials_use_fresh_nonce_bound_aad_backup_and_rotation(tmp_path) -> None:
    database, user_id, account_id = seeded_database(tmp_path)
    sentinel = "provider-token-sentinel"
    store = CredentialStore(database, CredentialCipher(b"a" * 32))
    store.put(sentinel, user_id, account_id, "gmail")
    with database.connect() as connection:
        first = connection.execute("SELECT nonce, ciphertext FROM credentials").fetchone()
    store.put(sentinel, user_id, account_id, "gmail")
    with database.connect() as connection:
        second = connection.execute("SELECT nonce, ciphertext FROM credentials").fetchone()
    assert first[0] != second[0]
    assert sentinel.encode() not in b"".join(path.read_bytes() for path in tmp_path.glob("v1.sqlite*"))
    with pytest.raises(Exception):
        store.decrypt_for_adapter("foreign-user", account_id, "gmail")
    with pytest.raises(InvalidTag):
        CredentialCipher(b"a" * 32).decrypt(
            EncryptedCredential(second[0], second[1]), "foreign-user", account_id, "gmail"
        )

    backup = tmp_path / "backup.sqlite"
    database.backup(backup)
    with sqlite3.connect(backup) as connection:
        assert connection.execute("SELECT COUNT(*) FROM credentials").fetchone()[0] == 1

    old_ciphertext = second[1]
    store.rotate(b"b" * 32)
    assert store.decrypt_for_adapter(user_id, account_id, "gmail") == sentinel
    with database.connect() as connection:
        assert connection.execute("SELECT ciphertext FROM credentials").fetchone()[0] != old_ciphertext


def test_oauth_state_is_hashed_identity_bound_expiring_and_single_use(tmp_path) -> None:
    database, user_id, _ = seeded_database(tmp_path)
    other_user = Repository(database).create_user(
        "other@example.test", "other", "human-token-user-2-0123456789abcdef", user_id="user-2"
    )
    store = OAuthStateStore(database)
    state = store.issue(user_id, "gmail", ttl_seconds=10, now=100)
    assert state.encode() not in b"".join(path.read_bytes() for path in tmp_path.glob("v1.sqlite*"))
    with pytest.raises(OAuthStateError, match="another user"):
        store.consume(state, other_user, "gmail", now=101)
    with pytest.raises(OAuthStateError, match="another provider"):
        store.consume(state, user_id, "graph", now=101)
    store.consume(state, user_id, "gmail", now=101)
    with pytest.raises(OAuthStateError, match="already"):
        store.consume(state, user_id, "gmail", now=102)

    expired = store.issue(user_id, "gmail", ttl_seconds=1, now=100)
    with pytest.raises(OAuthStateError, match="expired"):
        store.consume(expired, user_id, "gmail", now=101)


def test_logging_filter_redacts_bearer_and_provider_sentinel() -> None:
    sentinel = "provider-token-sentinel"
    output = io.StringIO()
    handler = logging.StreamHandler(output)
    handler.addFilter(SecretRedactionFilter([sentinel]))
    logger = logging.getLogger("mail-agent-v1-redaction-test")
    logger.handlers[:] = [handler]
    logger.setLevel(logging.ERROR)
    logger.propagate = False
    register_runtime_secret(sentinel)
    install_runtime_redaction()
    try:
        raise RuntimeError(sentinel)
    except RuntimeError:
        logger.exception("failed with Bearer %s", sentinel)
    assert sentinel not in output.getvalue()
    assert "[REDACTED]" in output.getvalue()
