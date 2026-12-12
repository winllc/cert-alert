package com.winllc.certalert.inventory;

import java.time.LocalDate;

/**
 * The widest windows a filter is read as.
 *
 * <p>A filter on expiry names a number of days or a date, and either can be any integer or
 * any ISO date - {@code expiringWithinDays=2147483647}, {@code expiresTo=+99999-01-01} - which
 * becomes a timestamp the database will not take, and the request, or every run of a saved
 * view holding it, failed as a 500. Nothing expires before the year 1 or after 9999, so
 * holding a window to those years changes no answer, only whether one can be given.
 */
public final class FilterBounds {

    /** A hundred years: further ahead than any certificate is valid for. */
    public static final int MAX_DAYS = 36_500;

    private static final LocalDate EARLIEST = LocalDate.of(1, 1, 1);

    /** The last day a window may name, leaving room for the day after it to be its end. */
    private static final LocalDate LATEST = LocalDate.of(9999, 12, 30);

    private FilterBounds() {}

    /** A number of days ahead, held to {@link #MAX_DAYS}. */
    public static int days(int days) {
        return Math.min(days, MAX_DAYS);
    }

    /** A day, held between the years 1 and 9999; null stays null. */
    public static LocalDate date(LocalDate date) {
        if (date == null) {
            return null;
        }
        if (date.isBefore(EARLIEST)) {
            return EARLIEST;
        }
        return date.isAfter(LATEST) ? LATEST : date;
    }
}
