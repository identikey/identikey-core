-- The group registrar (openspec capability group-registrar; identikey-protocol
-- docs/standards/identikey-group-service-v1.md, section 5).
--
-- Version 10 is the inline migration of identikey_keys::MIGRATOR and has no
-- file, so this is 0011.
--
-- There is no groups table: the registrar holds something for an XID when
-- it has a row in either table. No column holds a proposal's status; it is
-- computed from the entries, the tip, and the clock (profile 5.6).

-- One row per settled entry or checked unreadable entry. in_chain marks
-- the served chain; a rival is a row with in_chain false.
CREATE TABLE group_registrar_entries (
    xid         bytea NOT NULL CHECK (octet_length(xid) = 32),
    entry_hash  bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
    seq         bigint NOT NULL CHECK (seq >= 0),
    parent      bytea CHECK (parent IS NULL OR octet_length(parent) = 32),
    in_chain    boolean NOT NULL,
    unreadable  boolean NOT NULL,
    settled     bytea NOT NULL,          -- the Settled, as dCBOR
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, entry_hash),
    CHECK (NOT (in_chain AND unreadable)),
    CHECK ((seq = 0) = (parent IS NULL))
);
CREATE UNIQUE INDEX group_registrar_chain_seq
    ON group_registrar_entries (xid, seq) WHERE in_chain;

CREATE TABLE group_registrar_proposals (
    xid         bytea NOT NULL CHECK (octet_length(xid) = 32),
    entry_hash  bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
    seq         bigint NOT NULL CHECK (seq >= 0),
    parent      bytea CHECK (parent IS NULL OR octet_length(parent) = 32),
    op          bytea NOT NULL,          -- the signed entry as it stands
    keys        bytea NOT NULL,          -- dCBOR array of Key, wire order
    approved    boolean NOT NULL,        -- check against the tip at store time
    exp         bigint,                  -- NULL for founding; saturated at i64::MAX
    stored_at   bigint NOT NULL,         -- registrar clock, Unix seconds, first stored
    PRIMARY KEY (xid, entry_hash),
    CHECK ((seq = 0) = (parent IS NULL)),
    CHECK ((seq = 0) = (exp IS NULL))
);
CREATE INDEX group_registrar_proposals_parent
    ON group_registrar_proposals (xid, parent);
CREATE INDEX group_registrar_proposals_founding
    ON group_registrar_proposals (stored_at) WHERE parent IS NULL;
