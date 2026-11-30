ALTER TABLE users ADD COLUMN human_token_digest TEXT;

ALTER TABLE approval_tokens ADD COLUMN display_subject TEXT;
ALTER TABLE approval_tokens ADD COLUMN display_body TEXT;
ALTER TABLE approval_tokens ADD COLUMN display_digest TEXT;
ALTER TABLE approval_tokens ADD COLUMN recipient_not_seen_before INTEGER
    CHECK (recipient_not_seen_before IN (0, 1));
