package com.winllc.certalert.web;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.data.jpa.datatables.mapping.Column;
import org.springframework.data.jpa.datatables.mapping.DataTablesInput;
import org.springframework.data.jpa.datatables.mapping.DataTablesOutput;
import org.springframework.data.jpa.datatables.mapping.Order;
import org.springframework.data.jpa.datatables.mapping.Search;

/**
 * What every search table's endpoint does around the DataTables library's {@code findAll}.
 *
 * <p>Before it, the page length is held to what a page is: the library reads -1 as "every
 * row", which would load, map and serialise a whole table in one request. After it, a query
 * the library could not answer is thrown rather than returned: the library catches every
 * exception and puts its text - entity names, SQL, the driver's message - in the response's
 * {@code error}, with a 200. Thrown, it reaches {@link GlobalExceptionHandler}, which logs it
 * and answers a plain 500.
 *
 * <p>The columns are held to the table's own, too. The library searches and orders by
 * whatever entity path a column's {@code data} names, so a request naming a column the
 * table does not show - an audit record's source address or its whole JSON line, a joined
 * collection - could filter on it, and read it back a character at a time from the count of
 * matches. A column the table does not have is neither searched nor ordered by.
 *
 * <p>And the request's size is held to what a table sends. The library adds a predicate for
 * every searchable column it is given, to the page query and to the count, so twenty
 * thousand copies of one column made one request cost the database about 27 seconds; an
 * order naming a column past the end, or a direction other than asc or desc, failed inside
 * the library as a 500. Those are refused as bad requests (WEB-2).
 */
public final class DataTablesRequests {

    /** More columns than any table here has; the widest sends about fifteen. */
    static final int MAX_COLUMNS = 64;

    /** Sort columns: the UI sends one, and shift-click adds a few. */
    static final int MAX_ORDERS = 8;

    /** A search term, global or per column: longer than any DN or address searched for. */
    static final int MAX_SEARCH = 256;

    /** The users table's columns (users-table.js). */
    public static final Map<String, String> USERS = same("id", "displayName", "uid", "email", "title", "employeeType",
            "dutyOrganization", "countryOfAffiliation", "certificateCount", "certificateStatus", "earliestExpiry",
            "latestExpiry", "lastSyncedAt", "dn");

    /** The servers table's columns (servers-table.js). */
    public static final Map<String, String> SERVERS = same("id", "commonName", "serverUrl", "icServerAddress",
            "serverPocDisplay", "lifeCycleStatus", "atoStatus", "dutyOrganization", "certificateCount",
            "certificateStatus", "earliestExpiry", "latestExpiry", "lastSyncedAt", "dn");

    /**
     * The entry history and change tables' columns (audit-table.js, admin.js). The action's
     * column shows its label, and is ordered by the action itself, which is what is stored.
     */
    public static final Map<String, String> AUDIT = with(same("occurredAt", "subjectName", "summary", "actor",
            "channel", "target", "certificateFingerprint"), "label", "action");

    private DataTablesRequests() {}

    private static Map<String, String> same(String... names) {
        Map<String, String> columns = new java.util.LinkedHashMap<>();
        for (String name : names) {
            columns.put(name, name);
        }
        return Map.copyOf(columns);
    }

    private static Map<String, String> with(Map<String, String> columns, String shown, String path) {
        Map<String, String> more = new java.util.LinkedHashMap<>(columns);
        more.put(shown, path);
        return Map.copyOf(more);
    }

    /**
     * @param maxLength the most rows one page may ask for ({@code cert-alert.api.max-page-size})
     * @param columns the table's columns: what a column's {@code data} may be, and the entity
     *     path it is searched and ordered by
     * @throws IllegalArgumentException for a length below 1, SearchPanes (which no table here
     *     uses), more columns or sort columns than a table has, a sort naming no column or no
     *     direction, a search term longer than {@link #MAX_SEARCH}, or a negative start
     */
    public static DataTablesInput bounded(DataTablesInput input, int maxLength, Map<String, String> columns) {
        Integer length = input.getLength();
        if (length == null || length < 1) {
            throw new IllegalArgumentException("A table page has to ask for at least one row");
        }
        if (length > maxLength) {
            input.setLength(maxLength);
        }
        Integer start = input.getStart();
        if (start != null && start < 0) {
            throw new IllegalArgumentException("A table page cannot start before the first row");
        }
        Map<String, ?> panes = input.getSearchPanes();
        if (panes != null && !panes.isEmpty()) {
            throw new IllegalArgumentException("SearchPanes are not supported");
        }
        checkSearch(input.getSearch());
        List<Column> requested = input.getColumns() == null ? List.of() : input.getColumns();
        if (requested.size() > MAX_COLUMNS) {
            throw new IllegalArgumentException("A table has at most " + MAX_COLUMNS + " columns");
        }
        // Each entity path once: a second column naming the same one adds nothing a person can
        // see, only another predicate to every query.
        Set<String> seen = new HashSet<>();
        for (Column column : requested) {
            checkSearch(column.getSearch());
            String path = column.getData() == null ? null : columns.get(column.getData());
            if (path == null || !seen.add(path)) {
                column.setSearchable(false);
                column.setOrderable(false);
                column.setSearchValue("");
            } else {
                column.setData(path);
            }
        }
        List<Order> order = input.getOrder() == null ? List.of() : input.getOrder();
        if (order.size() > MAX_ORDERS) {
            throw new IllegalArgumentException("A table is sorted by at most " + MAX_ORDERS + " columns");
        }
        for (Order by : order) {
            Integer index = by.getColumn();
            if (index == null || index < 0 || index >= requested.size()) {
                throw new IllegalArgumentException("A sort has to name one of the table's columns");
            }
            String direction = by.getDir() == null ? "" : by.getDir().toLowerCase(Locale.ROOT);
            if (!direction.equals("asc") && !direction.equals("desc")) {
                throw new IllegalArgumentException("A sort is asc or desc");
            }
            by.setDir(direction);
        }
        return input;
    }

    private static void checkSearch(Search search) {
        if (search != null && search.getValue() != null && search.getValue().length() > MAX_SEARCH) {
            throw new IllegalArgumentException("A search is at most " + MAX_SEARCH + " characters");
        }
    }

    /** The output, unless the library caught a failure and put it in {@code error}. */
    public static <T> DataTablesOutput<T> checked(DataTablesOutput<T> output) {
        if (output.getError() != null) {
            throw new IllegalStateException("The table could not be read: " + output.getError());
        }
        return output;
    }
}
