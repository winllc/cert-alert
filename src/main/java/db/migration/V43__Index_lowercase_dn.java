package db.migration;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;

/**
 * An index on {@code lower(dn)} for people and servers.
 *
 * <p>A DN's attribute names and values are compared without regard to case, but the cache
 * keeps the DN as the directory spelled it, and {@code uk_*_dn} is an exact-match index. A
 * lookup that has to find an entry whatever the casing - a sign-in whose certificate names
 * the person differently, a change the changelog reports under the directory's own spelling -
 * asks for {@code lower(dn) = ?}, which the unique index cannot answer: every such lookup read
 * the whole table.
 *
 * <p>PostgreSQL only, and built {@code CONCURRENTLY} outside a transaction for the reason V42
 * gives: a plain build blocks every write to the table while it runs. H2, which the tests and
 * the demo use, cannot index an expression; its tables are small, and the lookup still works
 * without one.
 */
public class V43__Index_lowercase_dn extends BaseJavaMigration {

    private static final String[][] INDEXES = {
        {"idx_directory_user_lower_dn", "directory_user"},
        {"idx_directory_server_lower_dn", "directory_server"},
    };

    @Override
    public boolean canExecuteInTransaction() {
        return false;
    }

    @Override
    public void migrate(Context context) throws Exception {
        Connection connection = context.getConnection();
        if (!connection.getMetaData().getDatabaseProductName().toLowerCase().contains("postgres")) {
            return;
        }
        for (String[] index : INDEXES) {
            if (invalid(connection, index[0])) {
                execute(connection, "DROP INDEX CONCURRENTLY IF EXISTS " + index[0]);
            }
            execute(connection,
                    "CREATE INDEX CONCURRENTLY IF NOT EXISTS " + index[0] + " ON " + index[1] + " (lower(dn))");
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
