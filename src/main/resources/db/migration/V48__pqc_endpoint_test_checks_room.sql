-- An endpoint test's checks are kept as one JSON list, and 4,000 characters did not always hold
-- it: one check quoting a long issuer DN made it longer, it was cut to fit, and a list cut
-- mid-JSON read back as no checks at all. The application now bounds what each check says, and
-- the column has room for the list whole.
--
-- VARCHAR rather than TEXT, as audit_event.line is (V18): the same type on H2 and PostgreSQL.
-- H2 reads TEXT as a CLOB, which the entity's mapping, validated at startup, is not. On
-- PostgreSQL, lengthening a VARCHAR rewrites nothing.
ALTER TABLE pqc_endpoint_test ALTER COLUMN checks SET DATA TYPE VARCHAR(100000);
