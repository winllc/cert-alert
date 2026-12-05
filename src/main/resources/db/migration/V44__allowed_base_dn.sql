-- The directory subtrees notifications are sent about.
--
-- A certificate's points of contact are told about it only when the entry it belongs to - the
-- person or the server - is one of these DNs or is under one. With no rows nobody is told
-- anything: the list is opted into, a subtree at a time, rather than everything the directory
-- publishes being written to from the first sweep.
--
-- The DN is kept as it was typed, for showing, and in one canonical spelling (lower case, no
-- spaces around the separators, one way of escaping), which is what makes two spellings of the
-- same base the same row. Matching an entry against these is done by the application,
-- component by component, not by comparing this text.
CREATE SEQUENCE allowed_base_dn_seq START WITH 1 INCREMENT BY 50;

CREATE TABLE allowed_base_dn (
    id             BIGINT         NOT NULL,
    dn             VARCHAR(512)   NOT NULL,
    -- Escaping again can make a value longer than it was typed; the column leaves room.
    normalised_dn  VARCHAR(1024)  NOT NULL,
    added_by       VARCHAR(320),
    added_at       TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT pk_allowed_base_dn PRIMARY KEY (id),
    CONSTRAINT uq_allowed_base_dn_normalised UNIQUE (normalised_dn)
);
