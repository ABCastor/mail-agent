"""Localhost-only V1 service entry point and human host management CLI."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import logging.config
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Sequence

import uvicorn

from mail_agent.actions import Action
from mail_agent.app import create_app
from mail_agent.database import Database
from mail_agent.oauth import OAuthStateStore
from mail_agent.repository import NotFoundError, Repository, UserSummary
from mail_agent.service_logging import logging_config


# Use the same database from every working directory.
DATA_DIR = Path.home() / "Library" / "Application Support" / "mail-agent"


def default_database() -> Path:
    override = os.environ.get("MAIL_AGENT_DATABASE")
    return Path(override).expanduser() if override else DATA_DIR / "mail-agent.sqlite"


def is_loopback(host: str) -> bool:
    if host.lower() in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="mail-agent",
        description="Casella Mail Agent: the self-hosted service and its host administration CLI",
    )
    subparsers = root.add_subparsers(dest="subcommand", required=True)

    # serve subcommand
    serve_parser = subparsers.add_parser("serve", help="Run the Casella Mail Agent service")
    serve_parser.add_argument(
        "--database",
        type=Path,
        default=default_database(),
        help="Path to SQLite database file",
    )
    serve_parser.add_argument(
        "--port",
        type=int,
        default=8766,
        help="Port to listen on (default 8766)",
    )
    serve_parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host address to bind to (default 127.0.0.1)",
    )

    # open: mint a single-use sign-in link and open the settings page in the browser
    open_parser = subparsers.add_parser(
        "open", help="Open the settings page in your browser, already signed in"
    )
    open_parser.add_argument("--login", type=str, default=None, help="Which user, if more than one")
    open_parser.add_argument("--port", type=int, default=8766, help="Service port (default 8766)")
    open_parser.add_argument(
        "--database", type=Path, default=default_database(), help="Path to SQLite database file"
    )
    open_parser.add_argument(
        "--print-url", action="store_true", help="Print the link instead of opening a browser"
    )
    open_parser.add_argument(
        "--page", choices=("settings", "approvals"), default="settings", help="Which page to land on"
    )
    open_parser.add_argument(
        "--row", choices=sorted(action.value for action in Action), default=None, metavar="ACTION",
        help="Land on this action's row of the general setting (settings page), e.g. trash_thread",
    )

    # user command group
    user_parser = subparsers.add_parser("user", help="User account administration")
    user_subparsers = user_parser.add_subparsers(dest="user_subcommand", required=True)

    # user create
    create_parser = user_subparsers.add_parser("create", help="Create a new user")
    create_parser.add_argument(
        "--login",
        type=str,
        required=True,
        help="Tailscale login / username",
    )
    create_parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="File path to write secrets to with 0600 permissions",
    )
    create_parser.add_argument(
        "--database",
        type=Path,
        default=default_database(),
        help="Path to SQLite database file",
    )

    # user list
    list_parser = user_subparsers.add_parser("list", help="List existing users")
    list_parser.add_argument(
        "--database",
        type=Path,
        default=default_database(),
        help="Path to SQLite database file",
    )

    # user rotate-tokens
    rotate_parser = user_subparsers.add_parser("rotate-tokens", help="Rotate tokens for a user")
    rotate_parser.add_argument(
        "--login",
        type=str,
        required=True,
        help="Tailscale login / username",
    )
    rotate_parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="File path to write new secrets to with 0600 permissions",
    )
    rotate_parser.add_argument(
        "--database",
        type=Path,
        default=default_database(),
        help="Path to SQLite database file",
    )

    # account: the user's preferred order and short label for each mailbox
    account_parser = subparsers.add_parser(
        "account", help="Order your mailboxes and give them short labels"
    )
    account_subparsers = account_parser.add_subparsers(dest="account_subcommand", required=True)
    account_list = account_subparsers.add_parser("list", help="List your mailboxes in order")
    account_order = account_subparsers.add_parser(
        "order", help="Put the named mailboxes first, in this order; the rest follow"
    )
    account_order.add_argument("addresses", nargs="+", metavar="ADDRESS")
    account_label = account_subparsers.add_parser(
        "label", help="Give a mailbox a short label, or clear it by leaving LABEL out"
    )
    account_label.add_argument("address", metavar="ADDRESS")
    account_label.add_argument("label", nargs="?", default="", metavar="LABEL")
    for sub in (account_list, account_order, account_label):
        sub.add_argument("--login", type=str, default=None, help="Which user, if more than one")
        sub.add_argument(
            "--database", type=Path, default=default_database(), help="Path to SQLite database file"
        )

    return root


def _emit_secrets(
    output_text: str,
    out_path: Path | None,
    action_label: str,
) -> int:
    if out_path is not None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(out_path, flags, 0o600)
        with open(fd, "w", encoding="utf-8") as file:
            file.write(output_text)
        print(f"Credentials successfully written to {out_path} (mode 0600).")
        return 0

    if not sys.stdout.isatty():
        sys.stderr.write(
            f"Error: stdout is not a TTY. Refusing to print secret credentials to a pipe/redirect.\n"
            f"Provide --out <path> to write credentials to a secure 0600 file.\n"
        )
        return 1

    sys.stdout.write(output_text + "\n")
    return 0


def run_serve(args: argparse.Namespace) -> int:
    local_login = os.environ.get("MAIL_AGENT_LOCAL_LOGIN")
    if local_login and not is_loopback(args.host):
        sys.stderr.write(
            f"Refusing to start: MAIL_AGENT_LOCAL_LOGIN is set but bind host '{args.host}' is not a loopback address.\n"
        )
        return 1

    logging.config.dictConfig(logging_config())
    try:
        app = create_app(args.database, port=args.port)
    except Exception:
        logging.getLogger(__name__).exception("Casella Mail Agent startup failed")
        return 1
    logging.getLogger(__name__).info("Casella Mail Agent on http://%s:%s", args.host, args.port)
    # Already configured, including SDK/root loggers. Uvicorn must not replace it.
    uvicorn.run(app, host=args.host, port=args.port, log_config=None)
    return 0


def _existing_user(args: argparse.Namespace) -> tuple[Database, Repository, UserSummary] | None:
    """The one user these host commands act for, in an existing database; None after saying why."""
    if not Path(args.database).exists():
        sys.stderr.write(
            f"No Casella Mail Agent database at {args.database}. "
            "Start the service (or pass --database) rather than creating an empty one here.\n"
        )
        return None
    database = Database(args.database)
    database.migrate()
    repository = Repository(database)
    users = repository.list_users()
    if args.login:
        users = [user for user in users if user.login == args.login]
    if not users:
        sys.stderr.write("No user found. Create one first: mail-agent user create --login <login>\n")
        return None
    if len(users) > 1:
        sys.stderr.write("Several users exist; say which with --login <login>.\n")
        return None
    return database, repository, users[0]


def run_open(args: argparse.Namespace) -> int:
    found = _existing_user(args)
    if found is None:
        return 1
    database, _, user = found
    with socket.socket() as probe:
        probe.settimeout(1.0)
        if probe.connect_ex(("127.0.0.1", args.port)) != 0:
            sys.stderr.write(
                f"Casella Mail Agent is not listening on 127.0.0.1:{args.port}. "
                "Start it (mail-agent serve, or the LaunchAgent) and try again.\n"
            )
            return 1
    token = OAuthStateStore(database).issue(user.id, "login", ttl_seconds=120)
    url = f"http://127.0.0.1:{args.port}/login?token={token}&next=/{args.page}"
    if args.row and args.page == "settings":
        url += f"&row={args.row}"
    if args.print_url:
        print(url)
        return 0
    if sys.platform == "darwin":
        subprocess.run(["open", url], check=False)
    else:
        print(url)
        return 0
    print(f"Opened the Casella Mail Agent {args.page} page in your browser, signed in as "
          f"{user.login}. The link is single-use and expires in two minutes.")
    return 0


def _print_accounts(repository: Repository, user_id: str) -> None:
    accounts = repository.list_user_accounts(user_id)
    if not accounts:
        print("No mailboxes connected yet.")
        return
    for index, account in enumerate(accounts, start=1):
        state = "  disconnected" if not account.enabled else ""
        print(f"{index:>2}  {account.address:<40} {account.label:<12} {account.provider}{state}".rstrip())


def _account_by_address(repository: Repository, user_id: str, address: str) -> str | None:
    """This user's mailbox with that address, compared case-insensitively; None after saying why."""
    matches = [
        account for account in repository.list_user_accounts(user_id)
        if account.address.casefold() == address.strip().casefold()
    ]
    if not matches:
        sys.stderr.write(f"No mailbox {address} here. See them with: mail-agent account list\n")
        return None
    if len(matches) > 1:
        sys.stderr.write(f"{address} is connected more than once (Gmail and Microsoft); "
                         "this command cannot tell them apart.\n")
        return None
    return matches[0].id


def run_account(args: argparse.Namespace) -> int:
    found = _existing_user(args)
    if found is None:
        return 1
    _, repository, user = found
    if args.account_subcommand == "order":
        account_ids = []
        for address in args.addresses:
            account_id = _account_by_address(repository, user.id, address)
            if account_id is None:
                return 1
            account_ids.append(account_id)
        try:
            repository.set_account_order(user.id, account_ids)
        except (ValueError, NotFoundError) as exc:
            sys.stderr.write(f"Nothing changed: {exc}\n")
            return 1
    elif args.account_subcommand == "label":
        account_id = _account_by_address(repository, user.id, args.address)
        if account_id is None:
            return 1
        try:
            repository.set_account_label(user.id, account_id, args.label)
        except (ValueError, NotFoundError) as exc:
            sys.stderr.write(f"Nothing changed: {exc}\n")
            return 1
    _print_accounts(repository, user.id)
    return 0


def run_user_create(args: argparse.Namespace) -> int:
    database = Database(args.database)
    database.migrate()
    repository = Repository(database)

    existing_users = repository.list_users()
    if any(user.login == args.login for user in existing_users):
        sys.stderr.write(f"Error: user with login '{args.login}' already exists.\n")
        return 1

    mcp_token = secrets.token_urlsafe(32)
    human_token = secrets.token_urlsafe(32)

    try:
        repository.create_user(args.login, mcp_token, human_token)
    except ValueError as exc:
        sys.stderr.write(f"Error creating user: {exc}\n")
        return 1

    output_text = (
        f"Created Casella Mail Agent user: {args.login}\n\n"
        f"MCP Token (Bearer authentication):\n"
        f"  {mcp_token}\n"
        f"  Usage: Paste into your MCP client (Claude Code, Codex, etc.) configuration.\n\n"
        f"Human Token (HTTP Basic password):\n"
        f"  {human_token}\n"
        f"  Usage: Use as your password when accessing /settings and /approvals in a browser.\n\n"
        f"Important:\n"
        f"  - Store both tokens securely in 1Password or your password manager.\n"
        f"  - These tokens are stored on the server only as SHA-256 digests and cannot be recovered later."
    )

    return _emit_secrets(output_text, args.out, "created")


def run_user_list(args: argparse.Namespace) -> int:
    database = Database(args.database)
    database.migrate()
    repository = Repository(database)

    users = repository.list_users()
    if not users:
        print("No users found.")
        return 0

    print(f"{'Login':<32} {'Created (UTC)':<24}")
    print("-" * 58)
    for user in users:
        created_str = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(user.created_at))
        print(f"{user.login:<32} {created_str:<24}")
    return 0


def run_user_rotate(args: argparse.Namespace) -> int:
    database = Database(args.database)
    database.migrate()
    repository = Repository(database)

    mcp_token = secrets.token_urlsafe(32)
    human_token = secrets.token_urlsafe(32)

    try:
        repository.rotate_user_tokens(args.login, mcp_token, human_token)
    except NotFoundError:
        sys.stderr.write(f"Error: user with login '{args.login}' not found.\n")
        return 1
    except ValueError as exc:
        sys.stderr.write(f"Error rotating tokens: {exc}\n")
        return 1

    output_text = (
        f"Rotated tokens for Casella Mail Agent user: {args.login}\n\n"
        f"New MCP Token (Bearer authentication):\n"
        f"  {mcp_token}\n"
        f"  Usage: Paste into your MCP client (Claude Code, Codex, etc.) configuration.\n\n"
        f"New Human Token (HTTP Basic password):\n"
        f"  {human_token}\n"
        f"  Usage: Use as your password when accessing /settings and /approvals in a browser.\n\n"
        f"Important:\n"
        f"  - Previous tokens have been invalidated immediately.\n"
        f"  - Store both tokens securely in 1Password or your password manager.\n"
        f"  - These tokens are stored on the server only as SHA-256 digests and cannot be recovered later."
    )

    return _emit_secrets(output_text, args.out, "rotated")


def main(argv: Sequence[str] | None = None) -> None:
    args = parser().parse_args(argv)
    if args.subcommand == "serve":
        code = run_serve(args)
    elif args.subcommand == "open":
        code = run_open(args)
    elif args.subcommand == "account":
        code = run_account(args)
    elif args.subcommand == "user":
        if args.user_subcommand == "create":
            code = run_user_create(args)
        elif args.user_subcommand == "list":
            code = run_user_list(args)
        elif args.user_subcommand == "rotate-tokens":
            code = run_user_rotate(args)
        else:
            parser().print_help()
            code = 1
    else:
        parser().print_help()
        code = 1

    if code != 0:
        sys.exit(code)


if __name__ == "__main__":
    main()
