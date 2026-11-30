BEGIN IMMEDIATE;

CREATE TABLE permission_profiles_with_host (
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    action TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('host', 'allow', 'ask', 'deny')),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, account_id, action),
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

INSERT INTO permission_profiles_with_host (user_id, account_id, action, mode, updated_at)
SELECT user_id, account_id, action, mode, updated_at FROM permission_profiles;

DROP TABLE permission_profiles;
ALTER TABLE permission_profiles_with_host RENAME TO permission_profiles;

COMMIT;
