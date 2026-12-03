-- Post-quantum compliance: each cached certificate's standing against a quantum computer,
-- the policy it is judged by, the endpoint tests' history, and a daily count for the trend.
--
-- A certificate's classification is not derivable in SQL - it depends on the policy chosen
-- and on the date - so nothing is backfilled here. The application classifies whatever has no
-- classification, or one made under another policy, at start-up and on every refresh, in
-- pages, and a sweep classifies what it touches.

-- The algorithm identifiers themselves. The names already cached are what the provider
-- called the algorithm, which for anything it does not know (ML-DSA on Java 21, without a
-- provider for it) is the OID anyway; stored apart so nothing has to guess. Null for what was
-- cached before this, until a sweep sees the certificate again.
ALTER TABLE cached_certificate ADD COLUMN key_algorithm_oid VARCHAR(64);
ALTER TABLE cached_certificate ADD COLUMN signature_algorithm_oid VARCHAR(64);

-- The verdict, and what it was reached under.
ALTER TABLE cached_certificate ADD COLUMN pqc_readiness VARCHAR(16);
ALTER TABLE cached_certificate ADD COLUMN pqc_key VARCHAR(100);
ALTER TABLE cached_certificate ADD COLUMN pqc_signature VARCHAR(100);
ALTER TABLE cached_certificate ADD COLUMN pqc_reason VARCHAR(500);
ALTER TABLE cached_certificate ADD COLUMN pqc_migrate_by DATE;
ALTER TABLE cached_certificate ADD COLUMN pqc_milestone VARCHAR(64);
ALTER TABLE cached_certificate ADD COLUMN pqc_policy VARCHAR(80);
ALTER TABLE cached_certificate ADD COLUMN pqc_classified_at TIMESTAMP WITH TIME ZONE;

ALTER TABLE cached_certificate ADD CONSTRAINT ck_cached_certificate_pqc_readiness
    -- A CASE rather than an IN list: H2 2.4 ties a CHECK on a list of constants to the
    -- connection that created it (see V20).
    -- (Not yet classified is NULL, which passes as UNKNOWN would.)
    CHECK (CASE COALESCE(pqc_readiness, 'UNKNOWN')
               WHEN 'NON_COMPLIANT' THEN TRUE WHEN 'VULNERABLE' THEN TRUE WHEN 'UNKNOWN' THEN TRUE
               WHEN 'HYBRID' THEN TRUE WHEN 'QUANTUM_SAFE' THEN TRUE ELSE FALSE END);

CREATE INDEX idx_cached_certificate_pqc_readiness ON cached_certificate (pqc_readiness);
CREATE INDEX idx_cached_certificate_pqc_policy ON cached_certificate (pqc_policy, id);
CREATE INDEX idx_cached_certificate_pqc_migrate_by ON cached_certificate (pqc_migrate_by);

-- Which framework the deployment is judged by, and any dates an administrator moved. One row,
-- like notification_setting: no row means the configured default stands.
CREATE TABLE pqc_policy_setting (
    id          BIGINT       NOT NULL,
    framework   VARCHAR(64)  NOT NULL,
    -- milestone=date pairs, comma separated: "deprecated=2029-12-31,disallowed=2034-12-31"
    overrides   VARCHAR(1000),
    updated_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_by  VARCHAR(320),
    CONSTRAINT pk_pqc_policy_setting PRIMARY KEY (id)
);

-- What a post-quantum TLS test of a server's endpoint found, kept as history.
CREATE SEQUENCE pqc_endpoint_test_seq START WITH 1 INCREMENT BY 50;

CREATE TABLE pqc_endpoint_test (
    id                   BIGINT        NOT NULL,
    server_id            BIGINT        NOT NULL,
    host                 VARCHAR(255)  NOT NULL,
    port                 INTEGER       NOT NULL,
    tested_at            TIMESTAMP WITH TIME ZONE NOT NULL,
    tested_by            VARCHAR(320),
    framework            VARCHAR(64)   NOT NULL,
    outcome              VARCHAR(16)   NOT NULL,
    summary              VARCHAR(500),
    error                VARCHAR(500),
    tls13                BOOLEAN,
    classical_accepted   BOOLEAN,
    tls12_accepted       BOOLEAN,
    preferred_group      INTEGER,
    groups_supported     VARCHAR(200),
    groups_refused       VARCHAR(200),
    certificate_key      VARCHAR(100),
    certificate_signature VARCHAR(100),
    certificate_readiness VARCHAR(16),
    chain                VARCHAR(2000),
    checks               VARCHAR(4000),
    CONSTRAINT pk_pqc_endpoint_test PRIMARY KEY (id),
    CONSTRAINT fk_pqc_endpoint_test_server FOREIGN KEY (server_id) REFERENCES directory_server (id) ON DELETE CASCADE,
    CONSTRAINT ck_pqc_endpoint_test_outcome CHECK (
        CASE outcome WHEN 'PASS' THEN TRUE WHEN 'PARTIAL' THEN TRUE WHEN 'FAIL' THEN TRUE WHEN 'ERROR' THEN TRUE ELSE FALSE END)
);

CREATE INDEX idx_pqc_endpoint_test_server ON pqc_endpoint_test (server_id, tested_at);
CREATE INDEX idx_pqc_endpoint_test_tested_at ON pqc_endpoint_test (tested_at);

-- How many certificates stood in each class, once a day, for the trend. Counts, not rows:
-- a year of it is a few thousand rows whatever the size of the directory.
CREATE TABLE pqc_snapshot (
    snapshot_day  DATE         NOT NULL,
    framework     VARCHAR(64)  NOT NULL,
    readiness     VARCHAR(16)  NOT NULL,
    total         BIGINT       NOT NULL,
    CONSTRAINT pk_pqc_snapshot PRIMARY KEY (snapshot_day, framework, readiness)
);
