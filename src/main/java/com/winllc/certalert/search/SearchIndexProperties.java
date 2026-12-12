package com.winllc.certalert.search;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Trigram indexes for the people and servers tables' free-text search, on PostgreSQL.
 *
 * <p>Off by default, because they are not free. Measured on 201,268 people (see
 * docs/audit/PERFORMANCE_REPORT.md, DB-6): a search for a rare term went from 490 ms to
 * 0.3 ms, and its count from 181 ms to 0.2 ms; but the eight indexes took 50 MB beside a
 * 58 MB table, and an update of every row - which is what a sweep does, marking each entry
 * seen - took 14-16 s instead of 7 s and wrote about 1.2 GB of WAL instead of about 0.3 GB.
 * Worth it where the directory is large and the tables are searched; not otherwise.
 */
@ConfigurationProperties(prefix = "cert-alert.search")
public class SearchIndexProperties {

    /**
     * Whether the trigram indexes are kept. On, they are built at startup if missing (in the
     * background, CONCURRENTLY, by one replica); off, they are dropped if present.
     */
    private boolean trigramIndexes = false;

    public boolean isTrigramIndexes() {
        return trigramIndexes;
    }

    public void setTrigramIndexes(boolean trigramIndexes) {
        this.trigramIndexes = trigramIndexes;
    }
}
