-- Email templates edited in the browser, kept as history.
--
-- Append-only: every save, revert and reset is a new row, numbered per template, and what a
-- template currently says is its newest row. A RESET row holds no text and means "no edit of
-- ours": the template comes from the override directory, or the jar, as though it had never
-- been edited. Nothing here is ever updated or deleted, so "who changed this, and to what" is
-- always answerable and any earlier version can be put back.
CREATE SEQUENCE email_template_version_seq START WITH 1 INCREMENT BY 50;

CREATE TABLE email_template_version (
    id             BIGINT         NOT NULL,
    -- expiring-user, expiring-server, fragments
    template       VARCHAR(64)    NOT NULL,
    version        INTEGER        NOT NULL,
    action         VARCHAR(16)    NOT NULL,
    -- 64 KiB each at most, which the application enforces before it gets here; the column
    -- is wider so a multi-byte character never decides whether a template fits.
    html_body      VARCHAR(100000),
    text_body      VARCHAR(100000),
    -- On a REVERTED row, the version whose text this is.
    reverted_from  INTEGER,
    note           VARCHAR(500),
    created_by     VARCHAR(320),
    created_at     TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT pk_email_template_version PRIMARY KEY (id),
    CONSTRAINT uq_email_template_version UNIQUE (template, version),
    CONSTRAINT ck_email_template_version_action CHECK (
        -- A CASE rather than an IN list: H2 2.4 ties a CHECK on a list of constants to the
        -- connection that created it (see V20).
        CASE action WHEN 'EDITED' THEN TRUE WHEN 'REVERTED' THEN TRUE WHEN 'RESET' THEN TRUE ELSE FALSE END)
);
