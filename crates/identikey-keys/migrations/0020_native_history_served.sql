-- Native history resolution, review B1 (quf.7).
-- Additive: one new table. Nothing existing is changed.
--
-- A host serves a XID because that XID's own signed document named the
-- host's base. The fact belongs to that base. 0019's marker table held a
-- XID and no base, so a host restarted under another base would have
-- served identities that never named it. This table binds each marker to
-- the base it was proved for, in the compared form of the wire standard
-- (section 3). Rows are permanent.
--
-- native_history_declared (0019) is no longer read or written. No host
-- was run with it outside tests. A row left in it serves nobody.

CREATE TABLE native_history_served (
    xid          bytea NOT NULL REFERENCES authority_enrollments (xid),
    base         text  NOT NULL,
    declared_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, base),
    CONSTRAINT native_history_served_lens CHECK (
        octet_length(xid) = 32
        AND octet_length(base) BETWEEN 1 AND 255
    )
);

CREATE INDEX native_history_served_base ON native_history_served (base);

CREATE TRIGGER native_history_served_no_update
    BEFORE UPDATE OR DELETE ON native_history_served
    FOR EACH ROW EXECUTE FUNCTION native_history_rows_immutable();
