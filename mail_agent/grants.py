"""Allow for this chat: one yes from the owner for a job, instead of one prompt per item.

A grant names its mailboxes and its actions, belongs to one chat, and ends at a stated time or
when the owner ends it on the approvals page. It never covers a read (reads always run) or a
send (never, at any layer: this module, the tool schema and the table's CHECK). Only an app that
asks the owner itself can create one, and only through a tool that app must always put in front
of him (see core.MailAgentCore.allow_for_this_chat).
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass

from mail_agent.actions import ACCOUNT_ID, MUTATION_ACTIONS, Action
from mail_agent.database import Database

GRANT_TOOL = "allow_for_this_chat"
GRANTABLE_ACTIONS = frozenset(MUTATION_ACTIONS)
MIN_MINUTES, DEFAULT_MINUTES, MAX_MINUTES = 5, 120, 480
# The chat's identity, filled in by the user's app (the approval hook), never chosen by the agent.
CHAT_KEY = re.compile(r"cc-[0-9a-f]{40}")
JOB_LIMIT = 200
PRUNE_AFTER_SECONDS = 7 * 86_400

# Claude Code shows the permission prompt for a tool carrying this on every call, in every mode,
# bypass included; it offers no "don't ask again", allow rules and hooks cannot skip it, and a
# headless prompt tool's allow becomes a deny (code.claude.com/docs/en/mcp).
REQUIRES_PERSON = {"anthropic/requiresUserInteraction": True}

GRANT_DESCRIPTION = (
    "Ask the owner ONCE for a job that needs several changes of the same kind, instead of one "
    "prompt per item. After his yes, in this chat only, the named actions in the named mailboxes "
    "run without asking him again, until the time given (default 2 hours, at most 8). He sees one "
    "prompt showing the job in your words, so first tell him in the chat exactly what will happen "
    "(how many items, which mailbox, what change). Sends are never covered; anything he set to "
    "Blocked stays blocked; he can end it early on his approvals page."
)


def grant_schema(account_ids: Iterable[str] | None = None) -> dict:
    account = dict(ACCOUNT_ID)
    if account_ids is not None:
        account["enum"] = list(account_ids)
    return {
        "type": "object",
        "properties": {
            "account_ids": {
                "type": "array", "items": account, "minItems": 1, "maxItems": 10, "uniqueItems": True,
                "description": "The mailboxes the job touches.",
            },
            "actions": {
                "type": "array",
                "items": {"type": "string", "enum": sorted(action.value for action in GRANTABLE_ACTIONS)},
                "minItems": 1, "maxItems": 8, "uniqueItems": True,
                "description": "The kinds of change the job needs, by tool name.",
            },
            "job": {
                "type": "string", "minLength": 3, "maxLength": JOB_LIMIT,
                "description": "The whole job in plain words, e.g. 'Move 44 automatic emails from Chip Logbook to the Bin'.",
            },
            "minutes": {"type": "integer", "minimum": MIN_MINUTES, "maximum": MAX_MINUTES},
            "chat": {
                "type": "string", "maxLength": 64,
                "description": "Filled in by the owner's app. Leave it out.",
            },
        },
        "required": ["account_ids", "actions", "job"],
        "additionalProperties": False,
    }


def plain_job(value: str) -> str:
    """The agent's own words, flattened to one printable line. Displayed as the agent's claim."""
    text = " ".join(str(value).split())
    return "".join(character if character.isprintable() else "?" for character in text)[:JOB_LIMIT]


@dataclass(frozen=True)
class ActiveGrant:
    grant_id: str
    client: str
    job: str
    created_at: int
    expires_at: int
    account_ids: tuple[str, ...]
    actions: tuple[str, ...]


class GrantStore:
    def __init__(self, database: Database) -> None:
        self.database = database

    def create(
        self,
        user_id: str,
        pairs: Iterable[tuple[str, Action]],
        *,
        chat_key: str,
        client: str,
        job: str,
        minutes: int,
        now: int | None = None,
    ) -> tuple[str, int]:
        pairs = list(pairs)
        if not CHAT_KEY.fullmatch(chat_key):
            raise ValueError("chat key is not one the owner's app issues")
        if not pairs:
            raise ValueError("a grant needs at least one mailbox and action")
        if any(action not in GRANTABLE_ACTIONS for _, action in pairs):
            raise ValueError("only changes can be allowed for a chat; never a send")
        if not MIN_MINUTES <= minutes <= MAX_MINUTES:
            raise ValueError("grant length is out of range")
        current = int(time.time() if now is None else now)
        grant_id = uuid.uuid4().hex
        expires_at = current + minutes * 60
        with self.database.connect() as connection:
            connection.execute(
                "DELETE FROM chat_grants WHERE user_id = ? AND expires_at < ?",
                (user_id, current - PRUNE_AFTER_SECONDS),
            )
            connection.executemany(
                "INSERT INTO chat_grants (grant_id, user_id, account_id, action, chat_key, client, job, "
                "created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (grant_id, user_id, account_id, action.value, chat_key, client[:80], plain_job(job), current, expires_at)
                    for account_id, action in pairs
                ],
            )
        return grant_id, expires_at

    def list_active(self, user_id: str, *, now: int | None = None) -> list[ActiveGrant]:
        current = int(time.time() if now is None else now)
        with self.database.connect() as connection:
            rows = connection.execute(
                "SELECT g.grant_id, g.client, g.job, g.created_at, g.expires_at, g.account_id, g.action "
                "FROM chat_grants g JOIN accounts a ON a.id = g.account_id AND a.user_id = g.user_id "
                "WHERE g.user_id = ? AND g.ended_at IS NULL AND g.expires_at > ? AND a.enabled = 1 "
                "ORDER BY g.created_at, g.grant_id, a.position, a.created_at, a.id, g.action",
                (user_id, current),
            ).fetchall()
        grouped: dict[str, dict] = {}
        for row in rows:
            item = grouped.setdefault(str(row["grant_id"]), {
                "client": str(row["client"]), "job": str(row["job"]), "created_at": int(row["created_at"]),
                "expires_at": int(row["expires_at"]), "accounts": [], "actions": [],
            })
            if row["account_id"] not in item["accounts"]:
                item["accounts"].append(str(row["account_id"]))
            if row["action"] not in item["actions"]:
                item["actions"].append(str(row["action"]))
        return [
            ActiveGrant(grant_id, item["client"], item["job"], item["created_at"], item["expires_at"],
                        tuple(item["accounts"]), tuple(item["actions"]))
            for grant_id, item in grouped.items()
        ]

    def end(self, user_id: str, grant_id: str, *, now: int | None = None) -> bool:
        """End a grant early. Ending only ever narrows, so it needs no approval of its own."""
        current = int(time.time() if now is None else now)
        with self.database.connect() as connection:
            updated = connection.execute(
                "UPDATE chat_grants SET ended_at = ? WHERE user_id = ? AND grant_id = ? "
                "AND ended_at IS NULL AND expires_at > ?",
                (current, user_id, grant_id, current),
            )
        return updated.rowcount > 0
