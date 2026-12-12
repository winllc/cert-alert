package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.jpa.datatables.mapping.Column;
import org.springframework.data.jpa.datatables.mapping.DataTablesInput;
import org.springframework.data.jpa.datatables.mapping.DataTablesOutput;
import org.springframework.data.jpa.datatables.mapping.Order;
import org.springframework.data.jpa.datatables.mapping.Search;

class DataTablesRequestsTest {

    private static Column column(String data, boolean searchable, boolean orderable, String search) {
        return new Column(data, data, searchable, orderable, new Search(search, false));
    }

    @Test
    void onlyTheTablesOwnColumnsAreSearchedOrOrderedBy() {
        DataTablesInput input = new DataTablesInput();
        input.setLength(10);
        input.setColumns(List.of(
                column("summary", true, true, "kept"),
                column("line", true, true, "10.2."),
                column("certificates.subjectDn", true, true, "CN=x"),
                column("label", false, true, "")));

        DataTablesRequests.bounded(input, 100, DataTablesRequests.AUDIT);

        Column summary = input.getColumns().get(0);
        assertThat(summary.getSearchable()).isTrue();
        assertThat(summary.getSearch().getValue()).isEqualTo("kept");
        for (Column refused : input.getColumns().subList(1, 3)) {
            assertThat(refused.getSearchable()).as(refused.getData()).isFalse();
            assertThat(refused.getOrderable()).as(refused.getData()).isFalse();
            assertThat(refused.getSearch().getValue()).as(refused.getData()).isEmpty();
        }
        // Shown as the label, ordered by what is stored.
        assertThat(input.getColumns().get(3).getData()).isEqualTo("action");
        assertThat(input.getColumns().get(3).getOrderable()).isTrue();
    }

    /** What the library caught is thrown, so the handler answers a plain 500 without its text. */
    @Test
    void aQueryTheLibraryCouldNotRunIsThrownNotReturned() {
        DataTablesOutput<Object> output = new DataTablesOutput<>();
        output.setError("org.hibernate.SomethingException: select ... from audit_event");

        assertThatThrownBy(() -> DataTablesRequests.checked(output)).isInstanceOf(IllegalStateException.class);
    }

    private static DataTablesInput input(List<Column> columns) {
        DataTablesInput input = new DataTablesInput();
        input.setLength(10);
        input.setStart(0);
        input.setColumns(new ArrayList<>(columns));
        input.setOrder(new ArrayList<>());
        return input;
    }

    /** WEB-2: twenty thousand copies of one column each added a predicate to page and count. */
    @Test
    void aColumnNamedTwiceIsSearchedOnce() {
        DataTablesInput input = input(List.of(
                column("dn", true, true, "a"), column("dn", true, true, "a"), column("uid", true, true, "")));

        DataTablesRequests.bounded(input, 100, DataTablesRequests.USERS);

        assertThat(input.getColumns().get(0).getSearchable()).isTrue();
        assertThat(input.getColumns().get(1).getSearchable()).isFalse();
        assertThat(input.getColumns().get(1).getSearch().getValue()).isEmpty();
        assertThat(input.getColumns().get(2).getSearchable()).isTrue();
    }

    @Test
    void moreColumnsThanATableHasAreRefused() {
        List<Column> many = new ArrayList<>();
        for (int i = 0; i <= DataTablesRequests.MAX_COLUMNS; i++) {
            many.add(column("dn", true, true, "a"));
        }

        assertThatThrownBy(() -> DataTablesRequests.bounded(input(many), 100, DataTablesRequests.USERS))
                .isInstanceOf(IllegalArgumentException.class);
    }

    /** An order past the last column, or in no direction, failed inside the library as a 500. */
    @Test
    void aSortHasToNameAColumnAndADirection() {
        for (Order bad : List.of(new Order(999, "asc"), new Order(-1, "asc"), new Order(0, "x"), new Order(null, "asc"))) {
            DataTablesInput input = input(List.of(column("uid", true, true, "")));
            input.getOrder().add(bad);

            assertThatThrownBy(() -> DataTablesRequests.bounded(input, 100, DataTablesRequests.USERS))
                    .as("%s", bad)
                    .isInstanceOf(IllegalArgumentException.class);
        }
        DataTablesInput good = input(List.of(column("uid", true, true, "")));
        good.getOrder().add(new Order(0, "DESC"));
        DataTablesRequests.bounded(good, 100, DataTablesRequests.USERS);
        assertThat(good.getOrder().getFirst().getDir()).isEqualTo("desc");
    }

    @Test
    void tooManySortsAreRefused() {
        DataTablesInput input = input(List.of(column("uid", true, true, "")));
        for (int i = 0; i <= DataTablesRequests.MAX_ORDERS; i++) {
            input.getOrder().add(new Order(0, "asc"));
        }

        assertThatThrownBy(() -> DataTablesRequests.bounded(input, 100, DataTablesRequests.USERS))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aSearchLongerThanAnythingSearchedForIsRefused() {
        String tooLong = "a".repeat(DataTablesRequests.MAX_SEARCH + 1);
        DataTablesInput global = input(List.of(column("uid", true, true, "")));
        global.setSearch(new Search(tooLong, false));
        DataTablesInput perColumn = input(List.of(column("uid", true, true, tooLong)));

        assertThatThrownBy(() -> DataTablesRequests.bounded(global, 100, DataTablesRequests.USERS))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DataTablesRequests.bounded(perColumn, 100, DataTablesRequests.USERS))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aPageCannotStartBeforeTheFirstRow() {
        DataTablesInput input = input(List.of(column("uid", true, true, "")));
        input.setStart(-1);

        assertThatThrownBy(() -> DataTablesRequests.bounded(input, 100, DataTablesRequests.USERS))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
