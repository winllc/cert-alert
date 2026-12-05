package com.winllc.certalert.web;

import java.util.Map;
import org.springframework.data.jpa.datatables.mapping.Column;
import org.springframework.data.jpa.datatables.mapping.DataTablesInput;
import org.springframework.data.jpa.datatables.mapping.DataTablesOutput;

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
 */
public final class DataTablesRequests {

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
     * @throws IllegalArgumentException for a length below 1, or SearchPanes, which no table here uses
     */
    public static DataTablesInput bounded(DataTablesInput input, int maxLength, Map<String, String> columns) {
        Integer length = input.getLength();
        if (length == null || length < 1) {
            throw new IllegalArgumentException("A table page has to ask for at least one row");
        }
        if (length > maxLength) {
            input.setLength(maxLength);
        }
        Map<String, ?> panes = input.getSearchPanes();
        if (panes != null && !panes.isEmpty()) {
            throw new IllegalArgumentException("SearchPanes are not supported");
        }
        if (input.getColumns() != null) {
            for (Column column : input.getColumns()) {
                String path = column.getData() == null ? null : columns.get(column.getData());
                if (path == null) {
                    column.setSearchable(false);
                    column.setOrderable(false);
                    column.setSearchValue("");
                } else {
                    column.setData(path);
                }
            }
        }
        return input;
    }

    /** The output, unless the library caught a failure and put it in {@code error}. */
    public static <T> DataTablesOutput<T> checked(DataTablesOutput<T> output) {
        if (output.getError() != null) {
            throw new IllegalStateException("The table could not be read: " + output.getError());
        }
        return output;
    }
}
