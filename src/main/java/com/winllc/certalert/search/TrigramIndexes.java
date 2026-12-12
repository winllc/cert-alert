package com.winllc.certalert.search;

import com.winllc.certalert.LogSafe;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Keeps the trigram indexes for the search tables as {@code cert-alert.search.trigram-indexes}
 * says (DB-6): built where it is on, dropped where it is off. PostgreSQL only.
 *
 * <p>The global search of the people and servers tables is a {@code lower(column) like
 * '%term%'} over every searchable column, OR'd together, which no B-tree can answer: on a
 * large table every keystroke read all of it. A GIN trigram index on each of those columns
 * lets PostgreSQL answer the OR from the indexes - but only if every column in it has one.
 *
 * <p>Not a migration, because whether to keep them is a setting that can change either way
 * after the schema is in place. Done after startup on a thread of its own, so a build on a
 * large table never holds the application from serving; {@code CONCURRENTLY}, so it never
 * blocks the sweeps' writes; and under an advisory lock, so of several replicas starting at
 * once one does it and the others leave it. A failure is logged and tried again at the next
 * start.
 */
@Component
public class TrigramIndexes {

    private static final Logger log = LoggerFactory.getLogger(TrigramIndexes.class);

    /** The advisory lock key: any constant no other code here uses. */
    private static final long LOCK = 0x43_41_54_52_47_4DL;

    /** Every column each table's global search ORs together (DataTablesRequests, the tables' JS). */
    static final List<Index> INDEXES = List.of(
            users("display_name"), users("uid"), users("email"), users("title"), users("employee_type"),
            users("duty_organization"), users("country_of_affiliation"), users("dn"),
            servers("common_name"), servers("server_url"), servers("ic_server_address"),
            servers("life_cycle_status"), servers("ato_status"), servers("duty_organization"), servers("dn"));

    record Index(String name, String table, String column) {}

    private final DataSource dataSource;
    private final SearchIndexProperties properties;

    public TrigramIndexes(DataSource dataSource, SearchIndexProperties properties) {
        this.dataSource = dataSource;
        this.properties = properties;
    }

    @EventListener(ApplicationReadyEvent.class)
    void onStartup() {
        Thread.ofVirtual().name("trigram-indexes").start(this::reconcile);
    }

    /**
     * Builds or drops them, as configured.
     *
     * @return what was done, for a test or a log: the indexes built or dropped
     */
    public List<String> reconcile() {
        List<String> done = new ArrayList<>();
        try (Connection connection = dataSource.getConnection()) {
            if (!connection.getMetaData().getDatabaseProductName().toLowerCase(Locale.ROOT).contains("postgres")) {
                return done;
            }
            connection.setAutoCommit(true);
            if (!locked(connection, "SELECT pg_try_advisory_lock(?)")) {
                log.info("Another replica is seeing to the search indexes");
                return done;
            }
            try {
                if (properties.isTrigramIndexes()) {
                    build(connection, done);
                } else {
                    drop(connection, done);
                }
            } finally {
                locked(connection, "SELECT pg_advisory_unlock(?)");
            }
        } catch (SQLException | RuntimeException e) {
            log.warn("The search indexes could not be {}; tried again at the next start: {}",
                    properties.isTrigramIndexes() ? "built" : "dropped", LogSafe.oneLine(e.getMessage()));
        }
        if (!done.isEmpty()) {
            log.info("Search indexes {}: {}", properties.isTrigramIndexes() ? "built" : "dropped", done);
        }
        return done;
    }

    private void build(Connection connection, List<String> done) throws SQLException {
        String operators = operatorClass(connection);
        if (operators == null) {
            log.warn("cert-alert.search.trigram-indexes is on, but the pg_trgm extension is not installed and could "
                    + "not be: have a database administrator run CREATE EXTENSION pg_trgm in this database");
            return;
        }
        for (Index index : INDEXES) {
            Boolean valid = validity(connection, index.name());
            if (Boolean.TRUE.equals(valid)) {
                continue;
            }
            if (Boolean.FALSE.equals(valid)) {
                // Left unusable by a build that did not finish.
                execute(connection, "DROP INDEX CONCURRENTLY IF EXISTS " + index.name());
            }
            long started = System.nanoTime();
            execute(connection, "CREATE INDEX CONCURRENTLY IF NOT EXISTS " + index.name() + " ON " + index.table()
                    + " USING gin (lower(" + index.column() + ") " + operators + ")");
            done.add(index.name());
            log.info("Built {} in {} ms", index.name(), (System.nanoTime() - started) / 1_000_000);
        }
    }

    private void drop(Connection connection, List<String> done) throws SQLException {
        for (Index index : INDEXES) {
            if (validity(connection, index.name()) != null) {
                execute(connection, "DROP INDEX CONCURRENTLY IF EXISTS " + index.name());
                done.add(index.name());
            }
        }
    }

    /**
     * The trigram operator class, named by the schema pg_trgm is installed in - which need not
     * be on this connection's search path - installing it first where it is missing and this
     * user may. Null where it is not to be had.
     */
    private static String operatorClass(Connection connection) {
        try {
            String schema = extensionSchema(connection);
            if (schema == null) {
                execute(connection, "CREATE EXTENSION IF NOT EXISTS pg_trgm");
                schema = extensionSchema(connection);
            }
            return schema == null ? null : quote(schema) + ".gin_trgm_ops";
        } catch (SQLException e) {
            log.debug("pg_trgm could not be installed: {}", e.getMessage());
            return null;
        }
    }

    private static String extensionSchema(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet result = statement.executeQuery(
                        "SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace "
                                + "WHERE e.extname = 'pg_trgm'")) {
            return result.next() ? result.getString(1) : null;
        }
    }

    /** True where the index is there and usable, false where it is there and not, null where it is not there. */
    private static Boolean validity(Connection connection, String name) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                        + "WHERE c.relname = ? AND c.relnamespace = current_schema()::regnamespace")) {
            query.setString(1, name);
            try (ResultSet result = query.executeQuery()) {
                return result.next() ? result.getBoolean(1) : null;
            }
        }
    }

    private static boolean locked(Connection connection, String sql) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setLong(1, LOCK);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() && result.getBoolean(1);
            }
        }
    }

    private static void execute(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private static String quote(String identifier) {
        return "\"" + identifier.replace("\"", "\"\"") + "\"";
    }

    private static Index users(String column) {
        return new Index("idx_directory_user_trgm_" + column, "directory_user", column);
    }

    private static Index servers(String column) {
        return new Index("idx_directory_server_trgm_" + column, "directory_server", column);
    }
}
