-- Native history resolution (add-native-history-resolution, quf.7).
-- Additive: two new tables, no change to an existing one.
--
-- native_history_documents holds XID document bytes that a stored chain
-- record commits to.
--
-- native_history_served is the marker that a XID's own signed document
-- named this host. The fact belongs to the base that document named, in
-- the compared form of the wire standard (section 3): a host started
-- under another base serves none of the rows of the old one.
--
-- Rows in both are permanent.

CREATE TABLE native_history_documents (
    xid        bytea NOT NULL REFERENCES authority_enrollments (xid),
    digest     bytea NOT NULL,
    bytes      bytea NOT NULL,
    stored_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, digest),
    CONSTRAINT native_history_documents_lens CHECK (
        octet_length(xid) = 32
        AND octet_length(digest) = 32
        AND octet_length(bytes) BETWEEN 1 AND 8192
    )
);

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

CREATE FUNCTION native_history_rows_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'native history row is permanent' USING ERRCODE = 'IKA02';
END;
$$;

CREATE TRIGGER native_history_documents_no_update
    BEFORE UPDATE OR DELETE ON native_history_documents
    FOR EACH ROW EXECUTE FUNCTION native_history_rows_immutable();

CREATE TRIGGER native_history_served_no_update
    BEFORE UPDATE OR DELETE ON native_history_served
    FOR EACH ROW EXECUTE FUNCTION native_history_rows_immutable();
