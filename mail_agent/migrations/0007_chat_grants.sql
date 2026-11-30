-- "Allow for this chat": the user's one yes for a job, scoped to one chat, named mailboxes and
-- named actions, and a stated end. One row per mailbox and action of a grant; grant_id groups
-- them so the approvals page lists and ends a grant as one thing. A send can never be stored
-- here, whatever writes the row: the CHECK is the structural floor under every other check.
CREATE TABLE chat_grants (
    grant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action NOT IN ('send_message', 'send_draft')),
    chat_key TEXT NOT NULL,
    client TEXT NOT NULL,
    job TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ended_at INTEGER,
    PRIMARY KEY (grant_id, account_id, action),
    FOREIGN KEY (account_id, user_id) REFERENCES accounts(id, user_id) ON DELETE CASCADE
);

CREATE INDEX chat_grants_lookup ON chat_grants(chat_key, account_id, action);
CREATE INDEX chat_grants_owner ON chat_grants(user_id, expires_at);
