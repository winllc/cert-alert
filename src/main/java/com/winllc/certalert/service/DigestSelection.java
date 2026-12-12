package com.winllc.certalert.service;

import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryEntry;
import com.winllc.certalert.domain.DirectoryUser;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Which of an entry's certificates the round-up writes about: one set of rules, shared by
 * the round-up itself and by the preview of one entry's round-up, so the two cannot
 * disagree.
 *
 * <p>The round-up reads the whole cache a page at a time, with the dates and the renewal rule
 * in its queries, and asks {@link #stillDependedOn} of each entry it reads; the preview has
 * one entry in hand and asks all of it here, through {@link #dueFor}. Either way a
 * certificate is reported when it expires by the horizon, has not expired before the
 * look-back (and not at all, where expired certificates are left out), and is one its entry
 * {@linkplain #stillDependedOn still depends on}.
 */
final class DigestSelection {

    private DigestSelection() {}

    /**
     * What the round-up would report about this entry, soonest to expire first: the
     * certificates it holds, narrowed as the round-up narrows them.
     *
     * @param horizon how far ahead the round-up looks - now plus the lead days
     */
    static List<CachedCertificate> dueFor(
            DirectoryEntry entry, Instant now, Instant horizon, NotificationProperties.Digest settings) {
        Instant floor = settings.isIncludeExpired() ? lookBackFloor(now, settings.getExpiredLookBack()) : now;
        Set<Long> dependedOn = stillDependedOn(entry);
        return entry.getCertificates().stream()
                .filter(certificate -> certificate.getNotAfter() != null)
                .filter(certificate -> certificate.getNotAfter().isAfter(floor)
                        && !certificate.getNotAfter().isAfter(horizon))
                .filter(certificate -> dependedOn.contains(certificate.getId()))
                .sorted(Comparator.comparing(CachedCertificate::getNotAfter)
                        .thenComparing(CachedCertificate::getId, Comparator.nullsLast(Comparator.naturalOrder())))
                .toList();
    }

    /**
     * The certificates an entry is still relying on, by id.
     *
     * <p>Two things have to be true of a certificate before anybody is written to about it,
     * and they answer different questions.
     *
     * <p>{@link DirectoryEntry#standingCertificates()} says what the entry's own state is
     * based on. It is what the tables show, so a server reading VALID because it publishes
     * a good certificate does not also generate mail about the one beside it; the page and
     * the message agree, which they would not if this asked a question of its own.
     *
     * <p>{@link Renewals} says whether a certificate has been <em>replaced</em> - the same
     * subject, published again and still live. That is what stops the round-up going on
     * about a certificate somebody has already dealt with, which is how a round-up teaches
     * people to ignore it. Note that it is not "the newest one wins": an entry holding two
     * certificates for different names holds both because it needs both.
     *
     * <p>A person is asked the second question alone. They hold a pair, and the roll-up
     * passing over an expired half because the other half is current does not mean anybody
     * renewed it: half a pair lapsed and not replaced is the case most worth telling.
     */
    static Set<Long> stillDependedOn(DirectoryEntry entry) {
        List<CachedCertificate> held = entry.getCertificates();
        Set<Long> ids = new HashSet<>();
        for (CachedCertificate certificate : entry instanceof DirectoryUser ? held : entry.standingCertificates()) {
            if (certificate.getId() == null) {
                continue;
            }
            if (!Renewals.replaced(certificate, held)) {
                ids.add(certificate.getId());
            }
        }
        return ids;
    }

    /** Where the look-back for expired certificates starts; the epoch for none, or one too long to subtract. */
    static Instant lookBackFloor(Instant now, Duration lookBack) {
        if (lookBack == null || lookBack.isNegative() || lookBack.isZero()) {
            return Instant.EPOCH;
        }
        try {
            Instant floor = now.minus(lookBack);
            return floor.isBefore(Instant.EPOCH) ? Instant.EPOCH : floor;
        } catch (java.time.DateTimeException | ArithmeticException e) {
            return Instant.EPOCH;
        }
    }
}
