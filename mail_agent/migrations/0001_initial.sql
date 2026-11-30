CREATE TABLE users (
    id TEXT PRIMARY KEY,
    tailscale_login TEXT NOT NULL UNIQUE,
    access_token_digest TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE accounts (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('gmail')),
    address TEXT NOT NULL,
    display_name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at INTEGER NOT NULL,
    UNIQUE (user_id, provider, address)
);

CREATE TABLE credentials (
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, account_id, provider),
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

CREATE TABLE oauth_state (
    state_digest TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE TABLE permission_profiles (
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    action TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('allow', 'ask', 'deny')),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, account_id, action),
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

CREATE TABLE approval_tokens (
    token_digest TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    approved_at INTEGER,
    consumed_at INTEGER,
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

CREATE TABLE mutation_events (
    receipt_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    request_nonce TEXT NOT NULL,
    before_state TEXT NOT NULL,
    after_state TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'complete')),
    reversible INTEGER NOT NULL CHECK (reversible IN (0, 1)),
    compensates_receipt_id TEXT REFERENCES mutation_events(receipt_id),
    created_at INTEGER NOT NULL,
    UNIQUE (user_id, account_id, action, resource_id, request_nonce),
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX accounts_id_user_id ON accounts(id, user_id);
CREATE INDEX mutation_events_owner ON mutation_events(user_id, receipt_id);
CREATE UNIQUE INDEX one_compensation_per_receipt
    ON mutation_events(compensates_receipt_id)
    WHERE compensates_receipt_id IS NOT NULL;
