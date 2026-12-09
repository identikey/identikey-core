-- One open request per ticket. A second attach cannot land beside the first.
CREATE UNIQUE INDEX native_approval_requests_one_tkt
    ON native_approval_requests (tkt)
    WHERE tkt IS NOT NULL;

CREATE INDEX native_approval_provenance_req ON native_approval_provenance (req);
CREATE INDEX native_approval_issued_provenance ON native_approval_issued (provenance_id);
CREATE INDEX oidc_refresh_sessions_provenance ON oidc_refresh_sessions (provenance_id);
