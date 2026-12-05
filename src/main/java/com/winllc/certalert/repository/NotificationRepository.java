package com.winllc.certalert.repository;

import com.winllc.certalert.domain.Notification;
import jakarta.persistence.QueryHint;
import java.time.Instant;
import org.hibernate.jpa.HibernateHints;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;

public interface NotificationRepository extends JpaRepository<Notification, Long> {

    Page<Notification> findByRecipientUserIdOrderByCreatedAtDescIdDesc(Long recipientUserId, Pageable pageable);

    long countByRecipientUserIdAndReadAtIsNull(Long recipientUserId);

    long countByReadAtIsNull();

    long countByEmailedAtIsNotNull();

    Optional<Notification> findByIdAndRecipientUserId(Long id, Long recipientUserId);

    @Modifying
    @Query("update Notification n set n.readAt = :when where n.recipientUserId = :userId and n.readAt is null")
    int markAllRead(@Param("userId") Long userId, @Param("when") Instant when);

    /** Records that the email for this notification went out, which the outbox learns after the fact. */
    @Modifying
    @Query("update Notification n set n.emailedAt = :when where n.id = :id")
    int markEmailed(@Param("id") Long id, @Param("when") Instant when);

    /**
     * Whether this person has already been told about this certificate in this state, so a
     * sweep that runs every night does not tell them the same thing every night.
     */
    boolean existsByRecipientUserIdAndCertificateFingerprintAndSeverityAndKindAndCreatedAtAfter(
            Long recipientUserId,
            String certificateFingerprint,
            com.winllc.certalert.domain.Severity severity,
            com.winllc.certalert.domain.NotificationKind kind,
            Instant after);

    /** The same for a recipient who is only an address. */
    boolean existsByRecipientAddressAndCertificateFingerprintAndSeverityAndKindAndCreatedAtAfter(
            String recipientAddress,
            String certificateFingerprint,
            com.winllc.certalert.domain.Severity severity,
            com.winllc.certalert.domain.NotificationKind kind,
            Instant after);

    /**
     * The same question asked of a whole credential rather than one certificate.
     *
     * <p>A person's signing and key encipherment certificates cross into a bad state within
     * moments of each other, because they were issued within moments of each other. Asked
     * one certificate at a time, that is two notifications saying the same thing; asked of
     * both fingerprints at once, it is one.
     */
    boolean existsByRecipientUserIdAndCertificateFingerprintInAndSeverityAndKindAndCreatedAtAfter(
            Long recipientUserId,
            java.util.Collection<String> certificateFingerprints,
            com.winllc.certalert.domain.Severity severity,
            com.winllc.certalert.domain.NotificationKind kind,
            Instant after);

    /** The same for a recipient who is only an address. */
    boolean existsByRecipientAddressAndCertificateFingerprintInAndSeverityAndKindAndCreatedAtAfter(
            String recipientAddress,
            java.util.Collection<String> certificateFingerprints,
            com.winllc.certalert.domain.Severity severity,
            com.winllc.certalert.domain.NotificationKind kind,
            Instant after);

    /**
     * The round-up a person already has, if any.
     *
     * <p>One per recipient rather than one per run: it reports what is expiring now, so a
     * second copy of it is not more news, it is the same news twice.
     *
     * <p>Asked once per person in a round-up, inside the transaction that has just read
     * every certificate it reports, so it does not flush first: an automatic flush
     * dirty-checks everything the transaction holds, and on a directory of any size doing
     * that once per person made the round-up quadratic. Nothing the round-up has changed
     * by then is anything this asks about - each person's round-up is looked up before
     * theirs is written.
     */
    @QueryHints(@QueryHint(name = HibernateHints.HINT_FLUSH_MODE, value = "COMMIT"))
    Optional<Notification> findFirstByRecipientUserIdAndKindOrderByCreatedAtDesc(
            Long recipientUserId, com.winllc.certalert.domain.NotificationKind kind);

    /** The same for a recipient who is only an address, and without a flush for the same reason. */
    @QueryHints(@QueryHint(name = HibernateHints.HINT_FLUSH_MODE, value = "COMMIT"))
    Optional<Notification> findFirstByRecipientAddressAndRecipientUserIdIsNullAndKindOrderByCreatedAtDesc(
            String recipientAddress, com.winllc.certalert.domain.NotificationKind kind);

    /**
     * Every round-up there is, newest first. A run reads them once, rather than asking after
     * each person's in turn - which on a directory of any size was a query per person.
     */
    List<Notification> findByKindOrderByCreatedAtDescIdDesc(com.winllc.certalert.domain.NotificationKind kind);

    /** Removes these, a chunk at a time: the round-ups a run found had stopped being true. */
    @Modifying
    @Query("delete from Notification n where n.id in :ids")
    int deleteByIdIn(@Param("ids") Collection<Long> ids);

    /**
     * Removes the round-ups this run did not write, which are the ones that no longer say
     * anything true: everything they named has been renewed, or the entry has gone.
     */
    @Modifying
    @Query("delete from Notification n where n.kind = :kind and n.id not in :keep")
    int deleteOfKindExcept(
            @Param("kind") com.winllc.certalert.domain.NotificationKind kind, @Param("keep") Collection<Long> keep);

    /** The same where this run wrote none at all, since {@code not in ()} is not valid. */
    @Modifying
    @Query("delete from Notification n where n.kind = :kind")
    int deleteOfKind(@Param("kind") com.winllc.certalert.domain.NotificationKind kind);

    @Modifying
    @Query("delete from Notification n where n.createdAt < :cutoff and n.readAt is not null")
    int deleteReadBefore(@Param("cutoff") Instant cutoff);

    /**
     * Notifications to an address nobody in the directory has (a distribution list, a serverPOC
     * that names nobody), other than of this kind. Nobody can read those, so retention by
     * reading never removed them.
     */
    @Modifying
    @Query("delete from Notification n where n.createdAt < :cutoff and n.recipientUserId is null "
            + "and n.kind <> :keep")
    int deleteAddressOnlyBefore(
            @Param("cutoff") Instant cutoff, @Param("keep") com.winllc.certalert.domain.NotificationKind keep);
}
