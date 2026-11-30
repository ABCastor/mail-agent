# Casella Mail Agent

Casella Mail Agent is a self-hosted [Model Context Protocol](https://modelcontextprotocol.io/) server for Gmail and Microsoft 365. An MCP client can search a mailbox, read a thread and save a reply in Drafts. **Sending is off by default.**

[![Checks](https://github.com/ABCastor/mail-agent/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/ABCastor/mail-agent/actions/workflows/checks.yml?query=branch%3Amain)

<img src="docs/mail-agent.svg" width="92" alt="A paper plane rests against a wheel chock.">

## Try it without a mailbox

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), then run the CLI against an empty database. You don't need a provider account or a key for this example.

```sh
git clone https://github.com/ABCastor/mail-agent.git
cd mail-agent
uv sync --locked
uv run mail-agent user list --database "$(mktemp -d)/mail.sqlite"
```

The command prints `No users found.` To exercise the mail tools without connecting an inbox, run `uv run pytest tests/test_v1_mcp.py`. The tests use temporary databases and mock provider responses.

## Connect a mailbox on your Mac

Pick a login for the local user. The CLI and server must point to the same database. These commands create a user and write its two tokens to a new, owner-readable file outside the checkout:

```sh
umask 077
state="$HOME/Library/Application Support/mail-agent"
mkdir -p "$state"
export MAIL_AGENT_LOCAL_LOGIN="local-user"
uv run mail-agent user create --login "$MAIL_AGENT_LOCAL_LOGIN" --out "$state/access.txt"
```

Keep both tokens in your password manager. The bearer token is for the MCP client. The human token is for the settings and approvals pages. A client token cannot approve its own request.

Supply `MAIL_AGENT_MASTER_KEY` from your secret manager when starting the server. It must be 32 random bytes, base64-encoded. Keep a recoverable copy separate from the SQLite database: you need both to recover provider credentials. Supply the client credentials for at least one provider:

- **[Gmail](https://developers.google.com/workspace/gmail/api/quickstart/python):** enable the Gmail API for your OAuth project. Set `MAIL_AGENT_GOOGLE_CLIENT_ID` and `MAIL_AGENT_GOOGLE_CLIENT_SECRET`. In local mode the callback is `http://127.0.0.1:8766/oauth/gmail/callback`.
- **[Microsoft 365](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app):** set `MAIL_AGENT_MICROSOFT_CLIENT_ID` and register `http://localhost:8766/oauth/microsoft/callback` for your app. The delegated permissions are `Mail.ReadWrite` and `User.Read`, not `Mail.Send`. Organisational consent policies may require an administrator. Microsoft accounts support fewer mailbox operations than Gmail.

Start the service with `uv run mail-agent serve`. In another terminal in the checkout, run `uv run mail-agent open --page settings` and choose the provider. This opens a one-time sign-in link in your browser. Once you have connected a mailbox, point your MCP client at `http://127.0.0.1:8766/mcp` with the bearer token and call `list_accounts`. A successful call includes the mailbox address and its opaque account ID.

## Permissions and limits

In Settings, choose whether each action is allowed, asks first or is blocked. A mailbox can override the shared default. The server never exposes a permanent-delete tool. When sending is disabled, neither an MCP client nor a change in Settings can turn it on.

With `MAIL_AGENT_LOCAL_LOGIN` set, the service refuses to bind to a non-loopback address. Keep this mode on your own machine. The server trusts named approval-capable clients to prompt for certain changes; set `MAIL_AGENT_TRUSTED_HOSTS` to an empty string if you want the server to handle approvals itself.

For stalled sessions, storage errors and retry safety, see [Operations](docs/operations.md).

[Apache License 2.0](LICENSE). The bundled typefaces carry their own licenses in [the fonts directory](mail_agent/static/fonts).

<p><a href="https://abcastor.com"><img src="docs/castor-footer.svg" width="350" alt="Chip, the Castor beaver, Castor, we give a dam"></a></p>
<p><a href="https://emanuelegrusso.com"><img src="docs/signature.svg" width="175" alt="By Emanuele Russo"></a></p><!-- publish-ok: history (maker credit) -->
