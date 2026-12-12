package db.migration;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;

/**
 * Indexes on the lowercased algorithm columns the certificate filters compare (DB-6).
 *
 * <p>A filter on key algorithm, hash algorithm or post-quantum key is case-insensitive -
 * {@code lower(key_algorithm) in (...)} - because people type {@code rsa} and the platform
 * spells it {@code RSA}, {@code EdDSA}, {@code ML-DSA-65}. The plain indexes on those columns
 * cannot answer that, so a filter for a rare algorithm read the whole table. These can.
 * Low-cardinality columns: with PostgreSQL's B-tree deduplication they are small, and a
 * certificate's row is no longer rewritten by every sweep (DB-2), so they cost little to keep.
 *
 * <p>PostgreSQL only, built {@code CONCURRENTLY} outside a transaction as V42 and V43 are.
 */
public class V46__Index_lowercase_algorithms extends BaseJavaMigration {

    private static final String[][] INDEXES = {
        {"idx_cached_certificate_lower_key_algorithm", "lower(key_algorithm)"},
        {"idx_cached_certificate_lower_hash_algorithm", "lower(hash_algorithm)"},
        {"idx_cached_certificate_lower_pqc_key", "lower(pqc_key)"},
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
            execute(connection, "CREATE INDEX CONCURRENTLY IF NOT EXISTS " + index[0]
                    + " ON cached_certificate (" + index[1] + ")");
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
