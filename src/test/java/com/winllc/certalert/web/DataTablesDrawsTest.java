package com.winllc.certalert.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.winllc.certalert.api.ApiProperties;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.datatables.mapping.DataTablesInput;
import org.springframework.data.jpa.datatables.mapping.DataTablesOutput;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

/** A table's total is counted once a minute, not once a draw (GEN-7). */
class DataTablesDrawsTest {

    private final ApiProperties properties = new ApiProperties();
    private final DataTablesDraws draws = new DataTablesDraws(properties);

    @SuppressWarnings("unchecked")
    private final JpaSpecificationExecutor<String> repository = mock(JpaSpecificationExecutor.class);

    private final AtomicInteger counted = new AtomicInteger();
    private final AtomicLong rows = new AtomicLong(40);
    private final LongSupplier count = () -> {
        counted.incrementAndGet();
        return rows.get();
    };

    @BeforeEach
    @SuppressWarnings("unchecked")
    void twoRowsMatch() {
        when(repository.findAll(any(Specification.class), any(Pageable.class)))
                .thenAnswer(call -> new PageImpl<>(List.of("a", "b"), PageRequest.of(0, 10), 2));
    }

    @Test
    void theTotalIsCountedOnceWhileItIsKept() {
        DataTablesOutput<String> first = draws.draw("users", repository, count, input(3), null, String::toUpperCase);
        DataTablesOutput<String> second = draws.draw("users", repository, count, input(4), null, String::toUpperCase);

        assertThat(first.getDraw()).isEqualTo(3);
        assertThat(first.getData()).containsExactly("A", "B");
        assertThat(first.getRecordsFiltered()).isEqualTo(2);
        assertThat(first.getRecordsTotal()).isEqualTo(40);
        assertThat(second.getDraw()).isEqualTo(4);
        assertThat(second.getRecordsTotal()).isEqualTo(40);
        assertThat(counted).hasValue(1);

        // Another table keeps its own.
        draws.draw("servers", repository, count, input(1), null, s -> s);
        assertThat(counted).hasValue(2);
    }

    @Test
    void keptForNothingCountsEveryDraw() {
        properties.setTableTotalKeptFor(Duration.ZERO);

        draws.draw("users", repository, count, input(1), null, s -> s);
        draws.draw("users", repository, count, input(2), null, s -> s);

        assertThat(counted).hasValue(2);
    }

    /** A total kept from before a sync never reads as fewer rows than the draw matched. */
    @Test
    void theTotalIsNeverLessThanWhatTheDrawMatched() {
        rows.set(1);

        DataTablesOutput<String> output = draws.draw("users", repository, count, input(1), null, s -> s);

        assertThat(output.getRecordsTotal()).isEqualTo(2);
    }

    @Test
    void anEmptyPageAsksNothing() {
        DataTablesInput input = input(1);
        input.setLength(0);

        DataTablesOutput<String> output = draws.draw("users", repository, count, input, null, s -> s);

        assertThat(output.getData()).isEmpty();
        assertThat(counted).hasValue(0);
        verifyNoInteractions(repository);
    }

    @Test
    @SuppressWarnings("unchecked")
    void aFailureIsReportedAsTheLibrarysWas() {
        when(repository.findAll(any(Specification.class), any(Pageable.class)))
                .thenThrow(new IllegalArgumentException("no such column"));

        assertThatThrownBy(() -> draws.draw("users", repository, count, input(1), null, s -> s))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("The table could not be read")
                .hasMessageContaining("no such column");
    }

    private static DataTablesInput input(int draw) {
        DataTablesInput input = new DataTablesInput();
        input.setDraw(draw);
        input.setStart(0);
        input.setLength(10);
        return input;
    }
}
