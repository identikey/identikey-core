-- Native authority store (add-native-authority-store).
-- Version 10 is the inline password migration. This file is 0014 and
-- does not touch credentials.

CREATE TABLE authority_enrollments (
    xid         bytea PRIMARY KEY,
    mode        text NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT authority_enrollments_xid_len CHECK (octet_length(xid) = 32),
    CONSTRAINT authority_enrollments_mode CHECK (mode IN ('hosted', 'native-v2'))
);

CREATE TABLE native_authority_heads (
    xid                   bytea PRIMARY KEY REFERENCES authority_enrollments (xid),
    status                text NOT NULL,
    head_seq              bigint NOT NULL,
    head_digest           bytea,
    handoff_digest        bytea,
    fork_seq              bigint,
    evidence_count        integer NOT NULL,
    pin_seq               bigint,
    pin_digest            bytea,
    authority_if_sound    bytea,
    authority_if_unsound  bytea,
    updated_at            timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT native_authority_heads_xid_len CHECK (octet_length(xid) = 32),
    CONSTRAINT native_authority_heads_status CHECK (
        status IN ('active', 'superseded', 'conflict')
    ),
    CONSTRAINT native_authority_heads_seq CHECK (head_seq >= 0),
    CONSTRAINT native_authority_heads_digest_len CHECK (
        head_digest IS NULL OR octet_length(head_digest) = 32
    ),
    CONSTRAINT native_authority_heads_digest_iff CHECK (
        (head_seq = 0) = (head_digest IS NULL)
    ),
    CONSTRAINT native_authority_heads_handoff_len CHECK (
        handoff_digest IS NULL OR octet_length(handoff_digest) = 32
    ),
    CONSTRAINT native_authority_heads_fork CHECK (
        (status = 'conflict') = (fork_seq IS NOT NULL)
    ),
    CONSTRAINT native_authority_heads_evidence CHECK (evidence_count >= 0),
    CONSTRAINT native_authority_heads_pin CHECK (
        (pin_seq IS NULL) = (pin_digest IS NULL)
        AND (pin_seq IS NULL OR pin_seq >= 1)
        AND (pin_digest IS NULL OR octet_length(pin_digest) = 32)
        AND (pin_seq IS NULL OR head_seq = 0 OR head_seq >= pin_seq)
    ),
    CONSTRAINT native_authority_heads_authority CHECK (
        (status = 'active' OR (authority_if_sound IS NULL AND authority_if_unsound IS NULL))
        AND (authority_if_unsound IS NULL OR authority_if_sound IS NOT NULL)
        AND (authority_if_sound IS NULL OR octet_length(authority_if_sound) = 32)
        AND (authority_if_unsound IS NULL OR octet_length(authority_if_unsound) = 32)
        AND (authority_if_sound IS NULL OR authority_if_sound = head_digest)
        AND (authority_if_unsound IS NULL OR authority_if_unsound = head_digest)
    ),
    CONSTRAINT native_authority_heads_superseded CHECK (
        status <> 'superseded' OR handoff_digest IS NOT NULL
    )
);

CREATE TABLE native_authority_records (
    xid        bytea NOT NULL REFERENCES authority_enrollments (xid),
    digest     bytea NOT NULL,
    kind       text NOT NULL,
    seq        bigint NOT NULL,
    unsigned   bytea NOT NULL,
    sigs       bytea NOT NULL,
    ordinal    bigint GENERATED ALWAYS AS IDENTITY,
    stored_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, digest),
    CONSTRAINT native_authority_records_lens CHECK (
        octet_length(xid) = 32
        AND octet_length(digest) = 32
        AND octet_length(unsigned) BETWEEN 1 AND 65536
        AND octet_length(sigs) >= 1
    ),
    CONSTRAINT native_authority_records_kind CHECK (kind IN ('chain', 'handoff', 'evidence')),
    CONSTRAINT native_authority_records_seq CHECK (seq >= 1)
);

CREATE UNIQUE INDEX native_authority_records_one_chain
    ON native_authority_records (xid, seq) WHERE kind = 'chain';

CREATE UNIQUE INDEX native_authority_records_one_handoff
    ON native_authority_records (xid) WHERE kind = 'handoff';

ALTER TABLE native_authority_heads
    ADD CONSTRAINT native_authority_heads_record_fk
    FOREIGN KEY (xid, head_digest)
    REFERENCES native_authority_records (xid, digest);

CREATE TABLE native_authority_attempts (
    xid             bytea NOT NULL REFERENCES authority_enrollments (xid),
    idem_key        bytea NOT NULL,
    request_digest  bytea NOT NULL,
    outcome         text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, idem_key),
    CONSTRAINT native_authority_attempts_lens CHECK (
        octet_length(xid) = 32
        AND octet_length(idem_key) BETWEEN 16 AND 64
        AND octet_length(request_digest) = 32
    )
);

CREATE FUNCTION authority_enrollments_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'authority enrollment is permanent' USING ERRCODE = 'IKA02';
END;
$$;

CREATE TRIGGER authority_enrollments_no_update
    BEFORE UPDATE OR DELETE ON authority_enrollments
    FOR EACH ROW EXECUTE FUNCTION authority_enrollments_immutable();

CREATE FUNCTION native_authority_records_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'native authority record is permanent' USING ERRCODE = 'IKA02';
END;
$$;

CREATE TRIGGER native_authority_records_no_update
    BEFORE UPDATE OR DELETE ON native_authority_records
    FOR EACH ROW EXECUTE FUNCTION native_authority_records_immutable();

CREATE FUNCTION native_authority_heads_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'native authority head cannot be deleted' USING ERRCODE = 'IKA02';
    END IF;
    IF NEW.head_seq < OLD.head_seq THEN
        RAISE EXCEPTION 'native authority head cannot move back' USING ERRCODE = 'IKA02';
    END IF;
    IF OLD.pin_seq IS NOT NULL AND (
        NEW.pin_seq IS DISTINCT FROM OLD.pin_seq
        OR NEW.pin_digest IS DISTINCT FROM OLD.pin_digest
    ) THEN
        RAISE EXCEPTION 'native authority pin is immutable' USING ERRCODE = 'IKA02';
    END IF;
    IF OLD.status IN ('conflict', 'superseded') AND NEW.status IS DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION 'native authority status is frozen' USING ERRCODE = 'IKA02';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER native_authority_heads_guard
    BEFORE UPDATE OR DELETE ON native_authority_heads
    FOR EACH ROW EXECUTE FUNCTION native_authority_heads_guard();

CREATE FUNCTION authority_enroll_hosted() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    bound text;
BEGIN
    INSERT INTO authority_enrollments (xid, mode)
    VALUES (NEW.xid, 'hosted')
    ON CONFLICT (xid) DO NOTHING;
    SELECT mode INTO bound FROM authority_enrollments WHERE xid = NEW.xid;
    IF bound IS DISTINCT FROM 'hosted' THEN
        RAISE EXCEPTION 'authority-mode-collision' USING ERRCODE = 'IKA01';
    END IF;
    RETURN NEW;
END;
$$;

LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE;

CREATE TRIGGER accounts_authority_enroll
    BEFORE INSERT OR UPDATE OF xid ON accounts
    FOR EACH ROW EXECUTE FUNCTION authority_enroll_hosted();

INSERT INTO authority_enrollments (xid, mode)
SELECT xid, 'hosted' FROM accounts
ON CONFLICT (xid) DO NOTHING;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM accounts AS a
        JOIN authority_enrollments AS e ON e.xid = a.xid
        WHERE e.mode <> 'hosted'
    ) THEN
        RAISE EXCEPTION 'authority mode collision during backfill' USING ERRCODE = 'IKA01';
    END IF;
END;
$$;
