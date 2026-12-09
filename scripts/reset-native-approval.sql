-- Drop native browser-approval rows only.
-- Authority history, accounts, and custody stay.
-- Refresh sessions that point at a provenance row lose that pointer.

BEGIN;
UPDATE oidc_refresh_sessions SET provenance_id = NULL WHERE provenance_id IS NOT NULL;
DELETE FROM native_approval_issued;
DELETE FROM native_approval_provenance;
DELETE FROM native_approval_requests;
DELETE FROM native_approval_tickets;
DELETE FROM native_approval_rate;
COMMIT;
