ALTER TABLE native_approval_tickets
    ADD COLUMN approve_attempts integer NOT NULL DEFAULT 0;

ALTER TABLE native_approval_requests
    ADD COLUMN source bytea;
