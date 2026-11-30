-- Rebuild the parent table with foreign keys disabled outside the transaction:
-- dropping the old table must not cascade into credentials, receipts or policies.
PRAGMA foreign_keys=OFF;
BEGIN IMMEDIATE;

CREATE TABLE accounts_with_microsoft (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('gmail', 'microsoft')),
    address TEXT NOT NULL,
    display_name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at INTEGER NOT NULL,
    UNIQUE (user_id, provider, address)
);

INSERT INTO accounts_with_microsoft
    (id, user_id, provider, address, display_name, enabled, created_at)
SELECT id, user_id, provider, address, display_name, enabled, created_at FROM accounts;

DROP TABLE accounts;
ALTER TABLE accounts_with_microsoft RENAME TO accounts;
CREATE UNIQUE INDEX accounts_id_user_id ON accounts(id, user_id);

-- Abort and roll back if any relationship was damaged by the rebuild.
CREATE TEMP TABLE microsoft_migration_integrity (ok INTEGER CHECK (ok = 1));
INSERT INTO microsoft_migration_integrity SELECT NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check);
DROP TABLE microsoft_migration_integrity;

COMMIT;
PRAGMA foreign_keys=ON;
