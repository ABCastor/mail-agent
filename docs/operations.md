# Operations

The service writes timestamped logs to `~/Library/Logs/mail-agent.log`. It keeps three backups and rotates the file at 2 MiB. Use one service process per log file. Treat logs and the database as private.

A 499 means that the client disconnected before finishing its request. A 404 for a closed MCP session means the client needs to initialise a new session. Neither response proves that an earlier operation did not run. Before retrying a mailbox change, check its receipt and reuse the original idempotency nonce.

A 503 can mean SQLite cannot open or write the database. Check available disk space, directory permissions and the SQLite status in the error log. Do not move an open database or remove its WAL or SHM files. Keep the encryption key and database backed up separately.

After updating the checkout, install the locked dependencies and run `make ci`. Restart the service in a maintenance window. Existing sessions must reconnect. Use `list_accounts` from the actual client to verify the connection without changing mail.
