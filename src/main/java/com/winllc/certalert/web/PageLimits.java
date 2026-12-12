package com.winllc.certalert.web;

import org.springframework.data.domain.PageRequest;

/**
 * The pages a person reads a history in: their own notifications, and one entry's audit
 * records. The database finds page {@code n} by counting its way past every row before it,
 * so a request for page two million costs a scan of the whole history, and one past two
 * billion rows does not fit the offset at all and fails as an internal error. Nobody reads
 * that far by turning pages - the export is for that - so such a page is refused as a bad
 * request.
 */
public final class PageLimits {

    /** The furthest row a page may start at: a thousand pages of ten, or a hundred of a hundred. */
    static final int DEEPEST_ROW = 10_000;

    private PageLimits() {}

    /**
     * A request for one page: a negative page is the first, a size is held between one and
     * {@code maxSize}, and a page that would start beyond {@link #DEEPEST_ROW} is refused.
     *
     * @throws IllegalArgumentException for a page further in than that
     */
    static PageRequest of(int page, int size, int maxSize) {
        int bounded = Math.min(Math.max(size, 1), maxSize);
        int first = Math.max(page, 0);
        if ((long) first * bounded >= DEEPEST_ROW) {
            throw new IllegalArgumentException("Pages go back " + DEEPEST_ROW
                    + " records; use the export to read further");
        }
        return PageRequest.of(first, bounded);
    }

    /**
     * A page of an API that is meant to be read to the end - the inventory, the audit search -
     * so it is not held to {@link #DEEPEST_ROW}: a negative page is the first, and a page whose
     * first row would not fit an offset is refused as a bad request rather than failing in
     * the data layer as a 500 (WEB-10).
     *
     * @throws IllegalArgumentException for a page past {@code Integer.MAX_VALUE} rows
     */
    public static int readable(int page, int size) {
        int first = Math.max(page, 0);
        if ((long) first * Math.max(size, 1) > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("That page starts further in than any listing goes");
        }
        return first;
    }
}
