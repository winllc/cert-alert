package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.jpa.datatables.mapping.Column;
import org.springframework.data.jpa.datatables.mapping.DataTablesInput;
import org.springframework.data.jpa.datatables.mapping.DataTablesOutput;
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
}
