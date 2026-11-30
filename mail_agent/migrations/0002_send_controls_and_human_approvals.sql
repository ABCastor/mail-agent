ALTER TABLE approval_tokens ADD COLUMN approval_id TEXT;
ALTER TABLE approval_tokens ADD COLUMN display_resource TEXT NOT NULL DEFAULT '';
ALTER TABLE approval_tokens ADD COLUMN resolved_recipients_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE approval_tokens ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE approval_tokens ADD COLUMN rejected_at INTEGER;

CREATE UNIQUE INDEX approval_tokens_public_id
    ON approval_tokens(approval_id)
    WHERE approval_id IS NOT NULL;
CREATE UNIQUE INDEX approval_tokens_one_intent_per_nonce
    ON approval_tokens(user_id, account_id, action, nonce);

CREATE TABLE recipient_allowlist (
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    canonical_address TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, account_id, canonical_address),
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

CREATE TABLE outbound_notifications (
    notification_id TEXT PRIMARY KEY,
    receipt_id TEXT NOT NULL UNIQUE REFERENCES mutation_events(receipt_id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('send_message', 'send_draft')),
    resolved_recipients_json TEXT NOT NULL,
    autonomous INTEGER NOT NULL CHECK (autonomous IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'uncertain')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

CREATE INDEX outbound_notifications_owner
    ON outbound_notifications(user_id, created_at);

CREATE UNIQUE INDEX one_send_receipt_per_draft
    ON mutation_events(user_id, account_id, action, resource_id)
    WHERE action = 'send_draft';
