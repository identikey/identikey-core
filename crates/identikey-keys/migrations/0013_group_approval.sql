-- Managed group approval (openspec managed-custody, change
-- add-managed-group-approval): one row for each attempt to have the
-- account's managed operational key sign one group entry after a proof of
-- consent bound to that attempt.
--
-- A row is bound for life to its account, entry, key, proof kind, nonce,
-- and verifier commitment, and it ends once. The only update a row ever
-- takes is the one that ends it.

CREATE TABLE group_approval_attempts (
    request_id          uuid PRIMARY KEY,
    xid                 bytea NOT NULL REFERENCES accounts (xid),
    group_xid           bytea NOT NULL CHECK (octet_length(group_xid) = 32),
    entry_hash          bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
    sign_digest         bytea NOT NULL CHECK (octet_length(sign_digest) = 32),
    signing_key         bytea NOT NULL CHECK (octet_length(signing_key) = 32),
    kind                text  NOT NULL CHECK (kind IN ('group.found',
                            'group.roster', 'group.policy',
                            'group.delegate', 'group.revoke')),
    seq                 bigint NOT NULL CHECK (seq >= 0),
    -- The signed entry (op_signed) or the bare entry bytes of §4.1.
    op                  bytea NOT NULL CHECK (octet_length(op) BETWEEN 1 AND 65536),
    op_signed           boolean NOT NULL,
    -- A CBOR array of Key, one per signature of `op`; empty when unsigned.
    keys                bytea NOT NULL,
    bundle              bytea CHECK (bundle IS NULL OR octet_length(bundle) <= 262144),
    nonce               bytea NOT NULL CHECK (octet_length(nonce) = 32),
    iat                 bigint NOT NULL CHECK (iat >= 0),
    exp                 bigint NOT NULL,
    proof               text  NOT NULL CHECK (proof IN ('a3', 'dev')),
    verifier_commitment bytea NOT NULL CHECK (octet_length(verifier_commitment) = 32),
    consent_digest      bytea NOT NULL CHECK (octet_length(consent_digest) = 32),
    webauthn_state      jsonb,
    webauthn_options    jsonb,
    state               text CHECK (state IS NULL OR state IN ('signed', 'failed')),
    signature           bytea CHECK (signature IS NULL OR octet_length(signature) = 64),
    reason              text,
    ended_at            bigint,
    CONSTRAINT group_approval_exp_after_iat CHECK (exp > iat AND exp <= iat + 300),
    -- Written with IS NOT DISTINCT FROM and explicit IS NULL tests: a
    -- comparison with a null is null, and a CHECK passes a null.
    CONSTRAINT group_approval_signed_has_signature CHECK (
        (state IS NOT DISTINCT FROM 'signed') = (signature IS NOT NULL)),
    CONSTRAINT group_approval_failed_has_reason CHECK (
        (state IS NOT DISTINCT FROM 'failed') = (reason IS NOT NULL)),
    CONSTRAINT group_approval_ended_has_time CHECK (
        (state IS NULL) = (ended_at IS NULL)),
    CONSTRAINT group_approval_dev_has_no_webauthn CHECK (
        proof <> 'dev' OR (webauthn_state IS NULL AND webauthn_options IS NULL)),
    CONSTRAINT group_approval_open_a3_has_webauthn CHECK (
        proof <> 'a3' OR state IS NOT NULL
        OR (webauthn_state IS NOT NULL AND webauthn_options IS NOT NULL)),
    CONSTRAINT group_approval_ended_drops_bundle CHECK (
        state IS NULL OR (bundle IS NULL AND webauthn_state IS NULL))
);

CREATE INDEX group_approval_attempts_live ON group_approval_attempts (xid, exp)
    WHERE state IS NULL;

CREATE FUNCTION group_approval_one_ending() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'group approval: TRUNCATE is refused'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.state IS NOT NULL THEN
        RAISE EXCEPTION 'group approval: an attempt that has ended is never changed'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state IS NULL THEN
        RAISE EXCEPTION 'group approval: the only update of an attempt is the one that ends it'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.request_id IS DISTINCT FROM OLD.request_id
        OR NEW.xid IS DISTINCT FROM OLD.xid
        OR NEW.group_xid IS DISTINCT FROM OLD.group_xid
        OR NEW.entry_hash IS DISTINCT FROM OLD.entry_hash
        OR NEW.sign_digest IS DISTINCT FROM OLD.sign_digest
        OR NEW.signing_key IS DISTINCT FROM OLD.signing_key
        OR NEW.kind IS DISTINCT FROM OLD.kind
        OR NEW.seq IS DISTINCT FROM OLD.seq
        OR NEW.op IS DISTINCT FROM OLD.op
        OR NEW.op_signed IS DISTINCT FROM OLD.op_signed
        OR NEW.keys IS DISTINCT FROM OLD.keys
        OR NEW.nonce IS DISTINCT FROM OLD.nonce
        OR NEW.iat IS DISTINCT FROM OLD.iat
        OR NEW.exp IS DISTINCT FROM OLD.exp
        OR NEW.proof IS DISTINCT FROM OLD.proof
        OR NEW.verifier_commitment IS DISTINCT FROM OLD.verifier_commitment
        OR NEW.consent_digest IS DISTINCT FROM OLD.consent_digest
        OR NEW.webauthn_options IS DISTINCT FROM OLD.webauthn_options
    THEN
        RAISE EXCEPTION 'group approval: an attempt is bound for life to what it was begun with'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER group_approval_attempts_one_ending
    BEFORE UPDATE ON group_approval_attempts
    FOR EACH ROW EXECUTE FUNCTION group_approval_one_ending();
CREATE TRIGGER group_approval_attempts_no_truncate
    BEFORE TRUNCATE ON group_approval_attempts
    FOR EACH STATEMENT EXECUTE FUNCTION group_approval_one_ending();
