-- Each user can order and label their mailboxes.
-- position starts as the 1-based rank by (created_at, id) within each user, so every
-- existing database keeps the order it already showed until the user changes it.
BEGIN IMMEDIATE;

ALTER TABLE accounts ADD COLUMN position INTEGER NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN label TEXT NOT NULL DEFAULT '';

UPDATE accounts SET position = (
    SELECT COUNT(*) FROM accounts AS earlier
    WHERE earlier.user_id = accounts.user_id
    AND (earlier.created_at < accounts.created_at
         OR (earlier.created_at = accounts.created_at AND earlier.id <= accounts.id))
);

COMMIT;
