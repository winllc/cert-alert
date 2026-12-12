package db.migration;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;

/**
 * Indexes for the walks that read the certificates a page at a time.
 *
 * <ul>
 *   <li>{@code idx_cached_certificate_open_id}: the hourly refresh walks, by id, the
 *       certificates that are not expired and whose expiry has come into the warning window
 *       (SYNC-13). Expired certificates pile up - an entry goes on publishing the one it
 *       renewed away from - and the walk went through all of them, every hour, to throw them
 *       away. This index holds only the certificates that are not expired, in id order, so
 *       the walk never reads an expired one. Partial, so PostgreSQL only: H2 cannot build a
 *       partial index, and its tables are small.
 *   <li>{@code idx_cached_certificate_not_after_id}: an export or scheduled report reads the
 *       inventory in chunks of 500 in its default order, expiry then id, each chunk following on
 *       from the last row of the one before (DB-7). On (not_after, id), each chunk is one range
 *       of the index read in order and stopped at 500 rows, rather than a scan of everything
 *       after the last row, sorted, 400 times over for a 200,000-row export. Built on H2 too.
 * </ul>
 *
 * <p>Built {@code CONCURRENTLY} outside a transaction for the reason V42 gives: a plain build
 * blocks every write to the table while it runs, and this is the largest table. A build
 * interrupted part-way leaves an invalid index behind, which the next attempt drops and builds
 * again.
 */
public class V49__Index_certificate_walks extends BaseJavaMigration {

    /** Name, columns and, for a partial index, its condition; whether H2 builds it too. */
    private record Index(String name, String columns, String where, boolean onH2) {}

    private static final Index[] INDEXES = {
        new Index("idx_cached_certificate_open_id", "id", "status <> 'EXPIRED'", false),
        new Index("idx_cached_certificate_not_after_id", "not_after, id", null, true),
    };

    @Override
    public boolean canExecuteInTransaction() {
        return false;
    }

    @Override
    public void migrate(Context context) throws Exception {
        Connection connection = context.getConnection();
        boolean postgres = connection.getMetaData().getDatabaseProductName().toLowerCase().contains("postgres");
        for (Index index : INDEXES) {
            String where = index.where() == null ? "" : " WHERE " + index.where();
            if (postgres) {
                if (invalid(connection, index.name())) {
                    execute(connection, "DROP INDEX CONCURRENTLY IF EXISTS " + index.name());
                }
                execute(connection, "CREATE INDEX CONCURRENTLY IF NOT EXISTS " + index.name()
                        + " ON cached_certificate (" + index.columns() + ")" + where);
            } else if (index.onH2()) {
                execute(connection, "CREATE INDEX IF NOT EXISTS " + index.name()
                        + " ON cached_certificate (" + index.columns() + ")" + where);
            }
        }
    }

    /** Whether an index of this name is left over, unusable, from a build that did not finish. */
    private static boolean invalid(Connection connection, String name) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT NOT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                        + "WHERE c.relname = ? AND c.relnamespace = current_schema()::regnamespace")) {
            query.setString(1, name);
            try (ResultSet result = query.executeQuery()) {
                return result.next() && result.getBoolean(1);
            }
        }
    }

    private static void execute(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }
}
