-- Additive correction to 0014. A valid rival after a handoff moves the
-- head from superseded to conflict and is stored as evidence. The head
-- still cannot return to active, and conflict cannot leave conflict.
-- 0014 is already applied; this replaces the function in place.

CREATE OR REPLACE FUNCTION native_authority_heads_guard() RETURNS trigger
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
    IF OLD.status = 'conflict' AND NEW.status IS DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION 'native authority status is frozen' USING ERRCODE = 'IKA02';
    END IF;
    IF OLD.status = 'superseded'
        AND NEW.status IS DISTINCT FROM 'superseded'
        AND NEW.status IS DISTINCT FROM 'conflict' THEN
        RAISE EXCEPTION 'native authority status is frozen' USING ERRCODE = 'IKA02';
    END IF;
    RETURN NEW;
END;
$$;
