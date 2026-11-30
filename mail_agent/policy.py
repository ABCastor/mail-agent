"""Deploy floors and server-owned permission defaults with per-account exceptions."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Mapping

from mail_agent.actions import Action, READ_ACTIONS, SEND_ACTIONS
from mail_agent.database import Database


class PermissionMode(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


DEFAULT_MODES = MappingProxyType(
    {
        action: (
            PermissionMode.ALLOW
            if action in READ_ACTIONS
            else PermissionMode.DENY
            if action in SEND_ACTIONS
            else PermissionMode.ASK
        )
        for action in Action
    }
)


def _enabled(value: str | None, *, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class DeployFloors:
    enabled: Mapping[Action, bool]

    @classmethod
    def from_env(cls, environment: Mapping[str, str] | None = None) -> DeployFloors:
        source = os.environ if environment is None else environment
        values: dict[Action, bool] = {}
        for action in Action:
            action_key = f"MAIL_AGENT_{action.value.upper()}_ENABLED"
            if action in SEND_ACTIONS:
                values[action] = _enabled(source.get("SEND_ENABLED"), default=False) and _enabled(
                    source.get(action_key), default=True
                )
            else:
                values[action] = _enabled(source.get(action_key), default=True)
        return cls(MappingProxyType(values))

    @classmethod
    def all_enabled(cls) -> DeployFloors:
        return cls(MappingProxyType({action: True for action in Action}))

    def permits(self, action: Action) -> bool:
        return bool(self.enabled.get(action, False))


def _capped(action: Action, mode: PermissionMode) -> PermissionMode:
    # A legacy stored allow on a send action can only ever resolve to ask.
    if action in SEND_ACTIONS and mode == PermissionMode.ALLOW:
        return PermissionMode.ASK
    return mode


@dataclass(frozen=True)
class PermissionView:
    """One user's stored permissions, read in a single connection for a page render.

    It answers default, override and effective exactly as PermissionStore does, from two
    queries instead of two per action per mailbox (331 connections for five mailboxes)."""

    floors: DeployFloors
    stored_defaults: Mapping[str, str]
    stored_overrides: Mapping[tuple[str, str], str]

    def default(self, action: Action) -> PermissionMode:
        if not self.floors.permits(action):
            return PermissionMode.DENY
        stored = self.stored_defaults.get(action.value)
        return _capped(action, PermissionMode(stored) if stored else DEFAULT_MODES[action])

    def override(self, account_id: str, action: Action) -> PermissionMode | None:
        stored = self.stored_overrides.get((account_id, action.value))
        return PermissionMode(stored) if stored is not None else None

    def effective(self, account_id: str, action: Action) -> PermissionMode:
        if not self.floors.permits(action):
            return PermissionMode.DENY
        stored = self.stored_overrides.get((account_id, action.value)) or self.stored_defaults.get(action.value)
        return _capped(action, PermissionMode(stored) if stored else DEFAULT_MODES[action])


class PermissionStore:
    def __init__(self, database: Database, floors: DeployFloors) -> None:
        self.database = database
        self.floors = floors

    @staticmethod
    def _reject_send_allow(action: Action, mode: PermissionMode) -> None:
        if action in SEND_ACTIONS and mode == PermissionMode.ALLOW:
            raise ValueError("send permissions are capped at ask")

    _capped = staticmethod(_capped)

    def view(self, user_id: str) -> PermissionView:
        """Every stored default and mailbox exception of one user, in one connection.
        Exceptions count only on the user's own mailboxes, as override() and effective() join them."""
        with self.database.connect() as connection:
            defaults = {
                str(row["action"]): str(row["mode"])
                for row in connection.execute(
                    "SELECT action, mode FROM permission_defaults WHERE user_id = ?", (user_id,)
                )
            }
            overrides = {
                (str(row["account_id"]), str(row["action"])): str(row["mode"])
                for row in connection.execute(
                    "SELECT p.account_id, p.action, p.mode FROM permission_profiles p "
                    "JOIN accounts a ON a.id = p.account_id AND a.user_id = p.user_id "
                    "WHERE p.user_id = ?",
                    (user_id,),
                )
            }
        return PermissionView(self.floors, MappingProxyType(defaults), MappingProxyType(overrides))

    def set_default(self, user_id: str, action: Action, mode: PermissionMode) -> int:
        """Set the general mode and return the number of matching exceptions removed."""
        self._reject_send_allow(action, mode)
        with self.database.connect() as connection:
            owned = connection.execute(
                "SELECT 1 FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if owned is None:
                raise LookupError("user not found")
            connection.execute(
                "INSERT INTO permission_defaults (user_id, action, mode, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(user_id, action) DO UPDATE SET "
                "mode = excluded.mode, updated_at = excluded.updated_at",
                (user_id, action.value, mode.value, int(time.time())),
            )
            return connection.execute(
                "DELETE FROM permission_profiles WHERE user_id = ? AND action = ? AND mode = ?",
                (user_id, action.value, mode.value),
            ).rowcount

    def set_mode(self, user_id: str, account_id: str, action: Action, mode: PermissionMode) -> None:
        """Store a differing mode, or remove an exception that matches the default."""
        self._reject_send_allow(action, mode)
        with self.database.connect() as connection:
            owned = connection.execute(
                "SELECT 1 FROM accounts WHERE id = ? AND user_id = ?", (account_id, user_id)
            ).fetchone()
            if owned is None:
                raise LookupError("account not found")
            if mode == self.default(user_id, action):
                connection.execute(
                    "DELETE FROM permission_profiles "
                    "WHERE user_id = ? AND account_id = ? AND action = ?",
                    (user_id, account_id, action.value),
                )
                return
            connection.execute(
                "INSERT INTO permission_profiles (user_id, account_id, action, mode, updated_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, account_id, action) DO UPDATE SET "
                "mode = excluded.mode, updated_at = excluded.updated_at",
                (user_id, account_id, action.value, mode.value, int(time.time())),
            )

    def clear_mode(self, user_id: str, account_id: str, action: Action) -> None:
        """Drop one mailbox's exception so the action follows the default again."""
        with self.database.connect() as connection:
            owned = connection.execute(
                "SELECT 1 FROM accounts WHERE id = ? AND user_id = ?", (account_id, user_id)
            ).fetchone()
            if owned is None:
                raise LookupError("account not found")
            connection.execute(
                "DELETE FROM permission_profiles "
                "WHERE user_id = ? AND account_id = ? AND action = ?",
                (user_id, account_id, action.value),
            )

    def override(self, user_id: str, account_id: str, action: Action) -> PermissionMode | None:
        """One mailbox's own stored exception, or None when it follows the default."""
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT p.mode FROM accounts a JOIN permission_profiles p "
                "ON p.user_id = a.user_id AND p.account_id = a.id AND p.action = ? "
                "WHERE a.id = ? AND a.user_id = ?",
                (action.value, account_id, user_id),
            ).fetchone()
        return PermissionMode(row["mode"]) if row is not None else None

    def default(self, user_id: str, action: Action) -> PermissionMode:
        """What a mailbox with no exception does: the user's default, else the built-in one."""
        if not self.floors.permits(action):
            return PermissionMode.DENY
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT mode FROM permission_defaults WHERE user_id = ? AND action = ?",
                (user_id, action.value),
            ).fetchone()
        return self._capped(
            action, PermissionMode(row["mode"]) if row is not None else DEFAULT_MODES[action]
        )

    def effective(self, user_id: str, account_id: str, action: Action) -> PermissionMode:
        """The one resolution order: the mailbox's exception, else the user default, else built in."""
        if not self.floors.permits(action):
            return PermissionMode.DENY
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT p.mode AS account_mode, d.mode AS default_mode FROM accounts a "
                "LEFT JOIN permission_profiles p "
                "ON p.user_id = a.user_id AND p.account_id = a.id AND p.action = ? "
                "LEFT JOIN permission_defaults d ON d.user_id = a.user_id AND d.action = ? "
                "WHERE a.id = ? AND a.user_id = ? AND a.enabled = 1",
                (action.value, action.value, account_id, user_id),
            ).fetchone()
        if row is None:
            raise LookupError("account not found")
        stored = row["account_mode"] or row["default_mode"]
        return self._capped(action, PermissionMode(stored) if stored else DEFAULT_MODES[action])
