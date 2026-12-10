-- Native history resolution (add-native-history-resolution, quf.7).
-- Additive: two new tables, no change to an existing one.
--
-- native_history_documents holds XID document bytes that a stored chain
-- record commits to. native_history_declared is the marker that a XID's
-- own signed document named this host. Rows in both are permanent.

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

CREATE TABLE native_history_declared (
    xid          bytea PRIMARY KEY REFERENCES authority_enrollments (xid),
    declared_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT native_history_declared_xid_len CHECK (octet_length(xid) = 32)
);

CREATE FUNCTION native_history_rows_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'native history row is permanent' USING ERRCODE = 'IKA02';
END;
$$;

CREATE TRIGGER native_history_documents_no_update
    BEFORE UPDATE OR DELETE ON native_history_documents
    FOR EACH ROW EXECUTE FUNCTION native_history_rows_immutable();

CREATE TRIGGER native_history_declared_no_update
    BEFORE UPDATE OR DELETE ON native_history_declared
    FOR EACH ROW EXECUTE FUNCTION native_history_rows_immutable();
