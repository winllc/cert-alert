package db.migration;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;

/**
 * Indexes for lookups that read whole tables.
 *
 * <ul>
 *   <li>{@code directory_user_identifier} and {@code directory_server_poc} were indexed on the
 *       value only (V1), never on the entry they belong to, unlike every other child of an entry.
 *       Every read of a person's identifiers or a server's points of contact by owner - each
 *       sweep, the access check behind every contact edit, a person's page - and the cascade
 *       that deletes them with a pruned entry, one entry at a time, scanned the whole table:
 *       about five to ten rows per person.
 *   <li>{@code notification}: the check that an address-only recipient (a distribution list, an
 *       unresolved serverPOC) has already been told, made for every alert, and the round-up's
 *       reads and deletes by kind had no index to use.
 * </ul>
 *
 * <p>Java rather than SQL so that on PostgreSQL each index is built {@code CONCURRENTLY}:
 * these tables are among the largest, and a plain {@code CREATE INDEX} blocks every write to
 * its table (a sweep, an alert) for as long as the build takes, which during a rolling upgrade
 * is the old replicas still serving. {@code CONCURRENTLY} cannot run inside a transaction, so
 * this migration runs outside one; each statement stands on its own and can be run again. A
 * build interrupted part-way leaves an invalid index behind, which the next attempt drops and
 * builds again. On other databases (H2) the indexes are built the ordinary way.
 */
public class V42__Index_owner_columns_and_notification_lookups extends BaseJavaMigration {

    private static final String[][] INDEXES = {
        {"idx_user_identifier_user", "directory_user_identifier", "user_id, identifier"},
        {"idx_server_poc_server", "directory_server_poc", "server_id, poc_value"},
        {"idx_notification_address", "notification", "recipient_address, kind, created_at"},
        {"idx_notification_kind", "notification", "kind, created_at"},
    };

    @Override
    public boolean canExecuteInTransaction() {
        return false;
    }

    @Override
    public void migrate(Context context) throws Exception {
        Connection connection = context.getConnection();
        boolean postgres = connection.getMetaData().getDatabaseProductName().toLowerCase().contains("postgres");
        for (String[] index : INDEXES) {
            if (postgres) {
                concurrently(connection, index[0], index[1], index[2]);
            } else {
                execute(connection, "CREATE INDEX IF NOT EXISTS " + index[0] + " ON " + index[1] + " (" + index[2] + ")");
            }
        }
    }

    private static void concurrently(Connection connection, String name, String table, String columns)
            throws SQLException {
        if (invalid(connection, name)) {
            execute(connection, "DROP INDEX CONCURRENTLY IF EXISTS " + name);
        }
        execute(connection, "CREATE INDEX CONCURRENTLY IF NOT EXISTS " + name + " ON " + table + " (" + columns + ")");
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
