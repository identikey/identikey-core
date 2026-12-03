-- The group witness (openspec capability group-witness; identikey-protocol
-- docs/standards/identikey-group-service-v1.md, section 6).
--
-- Version 10 is the inline migration of identikey_keys::MIGRATOR and 0011 is
-- the registrar's, so this is 0012. The witness shares no table with the
-- registrar: its register is its own (profile 6.2).
--
-- A row of group_witness_rows is the decision to settle, written before any
-- receipt signature exists (profile 6.4 rule 2). What these tables guarantee
-- without any code above them: one row for a sequence of a group, a chain
-- with no gap from sequence 0, and rows that are never changed or removed.

-- Every key this register has been run with, and whether it is in recovery
-- (profile 6.10). The row's lock is the key's turn: recovery starts and ends
-- by UPDATE, and a signer reads it FOR SHARE as its last check.
CREATE TABLE group_witness_keys (
    key         bytea PRIMARY KEY,           -- a Key (group standard 2.2), encoded
    recovering  boolean NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT now()
);

-- The groups the witness serves, each with the verifier's stored record
-- (group standard 14). No column holds a tip or a state: the tip is the row
-- at the highest sequence, and the state is replayed from the rows.
CREATE TABLE group_witness_groups (
    xid     bytea PRIMARY KEY CHECK (octet_length(xid) = 32),
    record  bytea NOT NULL,                  -- Stored, canonical bytes
    origin  text NOT NULL CHECK (origin IN ('founded', 'admitted')),
    since   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE group_witness_rows (
    xid         bytea NOT NULL REFERENCES group_witness_groups (xid),
    seq         bigint NOT NULL CHECK (seq >= 0),
    entry_hash  bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
    prev_seq    bigint,
    parent      bytea CHECK (parent IS NULL OR octet_length(parent) = 32),
    time        bytea NOT NULL CHECK (octet_length(time) = 8),   -- u64, big-endian
    signer      bytea NOT NULL,              -- the Key that settled it, encoded
    label       text NOT NULL CHECK (label IN ('witness', 'exit')),
    own         boolean NOT NULL,            -- signer is this witness's key
    receipt     bytea CHECK (receipt IS NULL OR octet_length(receipt) = 64),
    op          bytea NOT NULL,              -- the signed entry
    keys        bytea NOT NULL,              -- dCBOR array of Key, wire order
    written_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, seq),
    UNIQUE (xid, entry_hash),
    UNIQUE (xid, seq, entry_hash),
    -- prev_seq IS NOT NULL is spelled out: a null there would make the
    -- comparison null, which a CHECK passes, and would exempt the row from
    -- the foreign key below (MATCH SIMPLE).
    CONSTRAINT group_witness_rows_predecessor CHECK (
        (seq = 0 AND prev_seq IS NULL AND parent IS NULL)
        OR (seq > 0 AND prev_seq IS NOT NULL AND prev_seq = seq - 1
            AND parent IS NOT NULL)
    ),
    -- A row under the witness's own key stores no receipt: it is signed from
    -- the row whenever it is asked for (profile 6.2).
    CONSTRAINT group_witness_rows_own_no_receipt CHECK (own = (receipt IS NULL)),
    CONSTRAINT group_witness_rows_own_is_witness CHECK (NOT own OR label = 'witness'),
    CONSTRAINT group_witness_rows_chain FOREIGN KEY (xid, prev_seq, parent)
        REFERENCES group_witness_rows (xid, seq, entry_hash)
);

-- What started each recovery and what the operator stated when ending it.
-- Evidence for the operator; nothing reads it to decide an answer.
CREATE TABLE group_witness_recovery_events (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key          bytea NOT NULL REFERENCES group_witness_keys (key),
    kind         text NOT NULL CHECK (kind IN ('started', 'ended')),
    cause        text NOT NULL CHECK (cause IN ('unexplained-receipt', 'unknown-key', 'operator')),
    xid          bytea,
    seq          bytea,                      -- u64, big-endian
    entry_hash   bytea,
    receipt_time bytea,                      -- u64, big-endian
    label        text,
    receipt      bytea,
    note         text,
    seen         bigint NOT NULL DEFAULT 1,
    at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX group_witness_recovery_evidence
    ON group_witness_recovery_events (key, xid, seq, entry_hash, receipt_time, label)
    WHERE cause = 'unexplained-receipt';

CREATE FUNCTION group_witness_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'group witness: % on % is refused; a register row is never changed or removed',
        TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER group_witness_rows_no_change
    BEFORE UPDATE OR DELETE ON group_witness_rows
    FOR EACH ROW EXECUTE FUNCTION group_witness_immutable();
CREATE TRIGGER group_witness_rows_no_truncate
    BEFORE TRUNCATE ON group_witness_rows
    FOR EACH STATEMENT EXECUTE FUNCTION group_witness_immutable();
CREATE TRIGGER group_witness_groups_no_delete
    BEFORE DELETE ON group_witness_groups
    FOR EACH ROW EXECUTE FUNCTION group_witness_immutable();
CREATE TRIGGER group_witness_groups_no_truncate
    BEFORE TRUNCATE ON group_witness_groups
    FOR EACH STATEMENT EXECUTE FUNCTION group_witness_immutable();
