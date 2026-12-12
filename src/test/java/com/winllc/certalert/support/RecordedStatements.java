package com.winllc.certalert.support;

import java.util.ArrayList;
import java.util.List;
import org.hibernate.resource.jdbc.spi.StatementInspector;

/**
 * Records the SQL Hibernate prepares, for tests about the shape and number of queries
 * something asks. Registered with {@link #PROPERTY} in a test's {@code @SpringBootTest}
 * properties; every test that names the same properties shares the one context.
 */
public class RecordedStatements implements StatementInspector {

    public static final String PROPERTY =
            "spring.jpa.properties.hibernate.session_factory.statement_inspector=" + "com.winllc.certalert.support.RecordedStatements";

    private static final List<String> statements = new ArrayList<>();

    @Override
    public String inspect(String sql) {
        synchronized (statements) {
            statements.add(sql);
        }
        return sql;
    }

    public static void clear() {
        synchronized (statements) {
            statements.clear();
        }
    }

    /** What has been prepared since the last {@link #clear()}, as prepared: to run it again. */
    public static List<String> preparedSince() {
        synchronized (statements) {
            return List.copyOf(statements);
        }
    }

    /** What has been prepared since the last {@link #clear()}, lower-cased. */
    public static List<String> since() {
        synchronized (statements) {
            return statements.stream().map(s -> s.toLowerCase(java.util.Locale.ROOT)).toList();
        }
    }
}
