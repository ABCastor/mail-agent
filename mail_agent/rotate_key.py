"""Offline credential-key rotation. Keys are read only from environment secrets."""

from __future__ import annotations

import argparse
from pathlib import Path

from mail_agent.credentials import (
    MASTER_KEY_ENV,
    NEW_MASTER_KEY_ENV,
    CredentialCipher,
    CredentialStore,
    key_from_env,
)
from mail_agent.database import Database


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(
        description=f"Rotate encrypted credentials using {MASTER_KEY_ENV} and {NEW_MASTER_KEY_ENV}"
    )
    value.add_argument("--database", type=Path, required=True)
    return value


def main() -> None:
    arguments = parser().parse_args()
    database = Database(arguments.database)
    database.migrate()
    store = CredentialStore(database, CredentialCipher(key_from_env(MASTER_KEY_ENV)))
    store.rotate(key_from_env(NEW_MASTER_KEY_ENV))
    print("credential key rotation completed")
