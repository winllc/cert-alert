package com.winllc.certalert.web;

import com.winllc.certalert.api.ApiProperties;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.LongSupplier;
import org.springframework.data.domain.Page;
import org.springframework.data.jpa.datatables.SpecificationBuilder;
import org.springframework.data.jpa.datatables.mapping.DataTablesInput;
import org.springframework.data.jpa.datatables.mapping.DataTablesOutput;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Component;

/**
 * One draw of a search table, as the library's {@code DataTablesRepository.findAll} makes it,
 * except for the table's total.
 *
 * <p>DataTables wants two numbers: how many rows match ({@code recordsFiltered}) and how many
 * the table holds ({@code recordsTotal}). The library counted the second on every draw - a
 * {@code count(*)} over the whole table for every page, sort and keystroke of a search, by
 * every signed-in user, to print "filtered from N total entries" (GEN-7). The total is the
 * same for everybody and moves only when a sync does, so it is kept for
 * {@code cert-alert.api.table-total-kept-for} per table and counted again after that.
 *
 * <p>The figure kept can lag a sync by that long; it is never shown as less than what the
 * draw itself matched, so it does not read as fewer rows than are on the screen. Per replica,
 * like the rest of what is held in memory here.
 */
@Component
public class DataTablesDraws {

    private record Kept(long total, long at) {}

    private final ConcurrentHashMap<String, Kept> totals = new ConcurrentHashMap<>();
    private final ApiProperties properties;

    public DataTablesDraws(ApiProperties properties) {
        this.properties = properties;
    }

    /**
     * The page, its matching count and the table's total.
     *
     * @param table the name the total is kept under: one per repository
     * @param count the table's unfiltered count, asked only when the kept one has run out
     * @param filter the application's own filters, on top of the table's search
     * @throws IllegalStateException where the table could not be read, as
     *     {@link DataTablesRequests#checked} reports a failure the library caught
     */
    public <T, R> DataTablesOutput<R> draw(
            String table,
            JpaSpecificationExecutor<T> repository,
            LongSupplier count,
            DataTablesInput input,
            Specification<T> filter,
            Function<T, R> converter) {
        DataTablesOutput<R> output = new DataTablesOutput<>();
        output.setDraw(input.getDraw() == null ? 0 : input.getDraw());
        if (input.getLength() != null && input.getLength() == 0) {
            return output;
        }
        try {
            SpecificationBuilder<T> builder = new SpecificationBuilder<>(input);
            Specification<T> search = builder.build();
            Specification<T> spec = search == null ? filter : filter == null ? search : search.and(filter);
            Page<R> page = repository.findAll(spec, builder.createPageable()).map(converter);
            output.setData(page.getContent());
            output.setRecordsFiltered(page.getTotalElements());
            output.setRecordsTotal(Math.max(total(table, count), page.getTotalElements()));
            return output;
        } catch (RuntimeException e) {
            throw new IllegalStateException("The table could not be read: " + e, e);
        }
    }

    private long total(String table, LongSupplier count) {
        Duration keptFor = properties.getTableTotalKeptFor();
        long now = System.nanoTime();
        Kept kept = totals.get(table);
        if (kept != null && keptFor != null && now - kept.at() < keptFor.toNanos()) {
            return kept.total();
        }
        long total = count.getAsLong();
        if (keptFor != null && !keptFor.isZero() && !keptFor.isNegative()) {
            totals.put(table, new Kept(total, now));
        }
        return total;
    }
}
