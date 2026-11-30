-- Three states, not four: "where the human is asked" is a fallback the server picks, never a
-- stored setting. Every stored 'host' becomes 'ask'; the trusted-client shortcut now hangs off
-- 'ask'. The rebuild self-checks its own row count and foreign keys, so a
-- lossy copy aborts the transaction instead of landing.
BEGIN IMMEDIATE;

CREATE TEMP TABLE permission_rebuild_before (rows INTEGER NOT NULL);
INSERT INTO permission_rebuild_before SELECT COUNT(*) FROM permission_profiles;

CREATE TABLE permission_profiles_three_states (
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    action TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('allow', 'ask', 'deny')),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, account_id, action),
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

INSERT INTO permission_profiles_three_states (user_id, account_id, action, mode, updated_at)
SELECT user_id, account_id, action,
       CASE mode WHEN 'host' THEN 'ask' ELSE mode END,
       updated_at
FROM permission_profiles;

DROP TABLE permission_profiles;
ALTER TABLE permission_profiles_three_states RENAME TO permission_profiles;

-- One default per action for every mailbox the user owns; a permission_profiles row is the
-- exception to it.
CREATE TABLE permission_defaults (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('allow', 'ask', 'deny')),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, action)
);

-- Abort and roll back if a row was dropped or a relationship damaged by the rebuild.
CREATE TEMP TABLE permission_rebuild_integrity (ok INTEGER CHECK (ok = 1));
INSERT INTO permission_rebuild_integrity
SELECT (SELECT COUNT(*) FROM permission_profiles) = (SELECT rows FROM permission_rebuild_before)
   AND NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check);
DROP TABLE permission_rebuild_integrity;
DROP TABLE permission_rebuild_before;

COMMIT;
