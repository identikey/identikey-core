-- Native browser approval (identikey-browser-approval-v1).
-- Secrets are stored only as SHA-256. The request row keeps the
-- validated authorization parameters. Provenance is internal and is
-- referenced from refresh sessions minted for that approval.

CREATE TABLE native_approval_tickets (
    tkt bytea PRIMARY KEY CHECK (octet_length(tkt) = 16),
    xid bytea NOT NULL CHECK (octet_length(xid) = 32),
    app_secret_hash bytea NOT NULL CHECK (octet_length(app_secret_hash) = 32),
    attach_secret_hash bytea NOT NULL CHECK (octet_length(attach_secret_hash) = 32),
    state text NOT NULL CHECK (state IN ('minted', 'claimed', 'attached', 'used', 'cancelled', 'expired')),
    exp bigint NOT NULL,
    mismatch_count integer NOT NULL DEFAULT 0,
    claimed_bind bytea CHECK (claimed_bind IS NULL OR octet_length(claimed_bind) = 32),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE native_approval_requests (
    req bytea PRIMARY KEY CHECK (octet_length(req) = 16),
    purpose text NOT NULL CHECK (purpose IN ('first-party-session', 'oidc-authorization')),
    srv bytea NOT NULL CHECK (octet_length(srv) = 32),
    bind bytea NOT NULL CHECK (octet_length(bind) = 32),
    state text NOT NULL CHECK (state IN (
        'created', 'attached', 'approved', 'completed', 'denied', 'cancelled', 'expired', 'failed'
    )),
    iat bigint,
    exp bigint,
    tkt bytea REFERENCES native_approval_tickets (tkt),
    xid bytea CHECK (xid IS NULL OR octet_length(xid) = 32),
    client_id text,
    redirect_uri text,
    code_challenge text,
    scope text,
    nonce text,
    rp_state bytea CHECK (rp_state IS NULL OR octet_length(rp_state) = 32),
    oauth_state text,
    transcript bytea,
    sig_alg text,
    sig bytea,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE native_approval_provenance (
    id uuid PRIMARY KEY,
    xid bytea NOT NULL CHECK (octet_length(xid) = 32),
    key_alg text NOT NULL,
    key_bytes bytea NOT NULL,
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    state_at_approval bytea NOT NULL CHECK (octet_length(state_at_approval) = 32),
    state_at_completion bytea NOT NULL CHECK (octet_length(state_at_completion) = 32),
    purpose text NOT NULL,
    mode text NOT NULL,
    req bytea NOT NULL CHECK (octet_length(req) = 16),
    client_id text,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE native_approval_issued (
    code_hash bytea PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    provenance_id uuid NOT NULL REFERENCES native_approval_provenance (id)
);

ALTER TABLE oidc_refresh_sessions
    ADD COLUMN provenance_id uuid REFERENCES native_approval_provenance (id);

CREATE TABLE native_approval_rate (
    source_hash bytea NOT NULL CHECK (octet_length(source_hash) = 32),
    at bigint NOT NULL
);

CREATE INDEX native_approval_rate_source ON native_approval_rate (source_hash, at);
