package com.winllc.certalert.service;

import com.winllc.certalert.alert.CertificateAlert;
import com.winllc.certalert.config.CredentialProperties;
import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryEntry;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.Notification;
import com.winllc.certalert.domain.NotificationKind;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.observability.EnsMetrics;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.repository.NotificationRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.FlushModeType;
import jakarta.persistence.PersistenceContext;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Tells people about their certificates.
 *
 * <p>Two ways, deliberately different. A certificate crossing into a bad state is told
 * about the moment a sweep notices, one notification per contact, and it waits on the page
 * for them. Everything that is expiring goes out once a day as a round-up, by email, to the
 * address the certificate's contact actually reads - which is a different question from
 * the alert channels, where a fixed list of operators hears about everything.
 *
 * <p>Only about entries under an allowed base DN: {@link NotificationRecipients} answers
 * "nobody" for anything else, and for everything while the list is empty. A round-up with
 * nothing on the list does no work at all and says why, in its result and in the log.
 *
 * <p>Nobody is told the same thing twice inside {@code repeat-after}. A nightly sweep and a
 * certificate that stays expiring for a month would otherwise mean thirty notifications.
 *
 * <p>The round-up is worked out and its messages queued in one transaction, and sent once
 * that has committed (see {@link MailOutbox}): a mail server that is slow or down neither
 * holds the transaction open nor loses the messages. A rehearsal works it out the same way,
 * in a read-only transaction, and builds its messages after that has ended.
 */
@Service
public class NotificationService {

    private static final Logger log = LoggerFactory.getLogger(NotificationService.class);

    /** How many built messages a dry run hands back, so a large estate cannot return a book. */
    static final int DRY_RUN_PREVIEW_LIMIT = 25;

    /** Round-ups removed per statement; well inside any database's limit on parameters. */
    private static final int DELETE_CHUNK = 1_000;

    private final NotificationRepository notifications;
    private final CachedCertificateRepository certificates;
    private final NotificationRecipients recipients;
    private final NotificationMailer mailer;
    private final NotificationSettingsService settings;
    private final NotificationProperties properties;
    private final CredentialProperties credentialProperties;
    private final MailOutbox outbox;
    private final TransactionTemplate transactions;
    private final TransactionTemplate readOnly;
    private final ObjectProvider<EnsMetrics> metrics;
    private final Clock clock;

    @PersistenceContext
    private EntityManager entityManager;

    public NotificationService(
            NotificationRepository notifications,
            CachedCertificateRepository certificates,
            NotificationRecipients recipients,
            NotificationMailer mailer,
            NotificationSettingsService settings,
            NotificationProperties properties,
            CredentialProperties credentialProperties,
            MailOutbox outbox,
            PlatformTransactionManager transactionManager,
            ObjectProvider<EnsMetrics> metrics,
            Clock clock) {
        this.notifications = notifications;
        this.certificates = certificates;
        this.recipients = recipients;
        this.mailer = mailer;
        this.settings = settings;
        this.properties = properties;
        this.credentialProperties = credentialProperties;
        this.outbox = outbox;
        this.transactions = new TransactionTemplate(transactionManager);
        this.readOnly = new TransactionTemplate(transactionManager);
        this.readOnly.setReadOnly(true);
        this.metrics = metrics;
        this.clock = clock;
    }

    // -------------------------------------------------------------------------------------
    // What somebody sees when they sign in
    // -------------------------------------------------------------------------------------

    @Transactional(readOnly = true)
    public Page<Notification> forRecipient(Long userId, Pageable pageable) {
        return notifications.findByRecipientUserIdOrderByCreatedAtDescIdDesc(userId, pageable);
    }

    @Transactional(readOnly = true)
    public long unreadCount(Long userId) {
        return notifications.countByRecipientUserIdAndReadAtIsNull(userId);
    }

    @Transactional
    public void markRead(Long userId, Long notificationId) {
        notifications
                .findByIdAndRecipientUserId(notificationId, userId)
                .orElseThrow(() -> new ResourceNotFoundException("No notification with id " + notificationId))
                .markRead(Instant.now(clock));
    }

    @Transactional
    public int markAllRead(Long userId) {
        return notifications.markAllRead(userId, Instant.now(clock));
    }

    // -------------------------------------------------------------------------------------
    // Raised as things happen
    // -------------------------------------------------------------------------------------

    /**
     * One notification per contact for a certificate that has just changed state. Called
     * from the alert dispatcher, so it runs inside whichever transaction noticed.
     */
    @Transactional
    public int notifyAbout(CertificateAlert alert) {
        if (!properties.isEnabled()) {
            return 0;
        }
        Instant now = Instant.now(clock);
        Instant since = now.minus(properties.getRepeatAfter());
        AuditEvent.SubjectRef subject =
                new AuditEvent.SubjectRef(alert.ownerType(), alert.ownerId(), alert.ownerDn(), alert.ownerName());

        // A person's pair crosses into a bad state together, because it was issued together.
        // Asked about the whole credential, the second half finds the first half's
        // notification already there and adds nothing.
        List<String> credential = credentialFingerprintsOf(alert);

        List<Notification> created = new ArrayList<>();
        for (NotificationRecipients.Recipient recipient : resolve(alert.ownerType(), alert.ownerId())) {
            if (alreadyTold(recipient, credential, alert.severity(),
                    NotificationKind.CERTIFICATE_STATUS, since)) {
                continue;
            }
            created.add(new Notification(
                    recipient.userId(),
                    recipient.address(),
                    NotificationKind.CERTIFICATE_STATUS,
                    subject,
                    alert.certificateFingerprint(),
                    alert.severity(),
                    alert.summary(),
                    now));
        }
        notifications.saveAll(created);
        return created.size();
    }

    /**
     * One notification per contact for a certificate an authority has revoked.
     *
     * <p>Told about separately from everything else, and not held for the daily round-up.
     * Expiry is a date on the certificate that anybody can read and that arrives on a known
     * day; a revocation is a decision made elsewhere, that the certificate does not mention,
     * and that is already in force by the time this finds out.
     *
     * @return how many people were told
     */
    @Transactional
    public int notifyRevoked(CachedCertificate certificate, AuditEvent.SubjectRef subject, OwnerType type) {
        if (!properties.isEnabled() || subject.id() == null) {
            return 0;
        }
        Instant now = Instant.now(clock);
        Instant since = now.minus(properties.getRepeatAfter());
        String summary = "Certificate %s was revoked%s%s".formatted(
                certificate.getSerialNumber(),
                certificate.getRevokedAt() == null ? "" : " on " + certificate.getRevokedAt(),
                certificate.getRevocationReason() == null ? "" : " (" + certificate.getRevocationReason() + ")");

        List<Notification> created = new ArrayList<>();
        for (NotificationRecipients.Recipient recipient : resolve(type, subject.id())) {
            if (alreadyTold(recipient, certificate.getSha256Fingerprint(), Severity.CRITICAL,
                    NotificationKind.CERTIFICATE_REVOKED, since)) {
                continue;
            }
            created.add(new Notification(
                    recipient.userId(),
                    recipient.address(),
                    NotificationKind.CERTIFICATE_REVOKED,
                    subject,
                    certificate.getSha256Fingerprint(),
                    Severity.CRITICAL,
                    summary,
                    now));
        }
        notifications.saveAll(created);
        return created.size();
    }

    // -------------------------------------------------------------------------------------
    // The daily round-up
    // -------------------------------------------------------------------------------------

    /**
     * Gathers everything expiring inside the window, one round-up per person, and sends it.
     *
     * @return how many people were told
     */
    public DigestResult digest() {
        return digest(false);
    }

    /**
     * Works out the round-up and queues its messages in one transaction, then - with that
     * committed and no transaction held - sends them, so what comes back says what went.
     *
     * @param dryRun build every message and send none, writing nothing down either - so the
     *     question "who would hear from this, and what would it say" can be asked of a real
     *     directory without anybody's inbox or the notifications page being the answer
     */
    public DigestResult digest(boolean dryRun) {
        // A rehearsal reads in a read-only transaction - on PostgreSQL one the database
        // itself refuses to write in - and builds its messages after it has ended, holding
        // no connection while it does. A real run reads, writes the round-ups and queues
        // their messages in one transaction, as it always has.
        Prepared prepared = dryRun || properties.getEmail().isDryRun()
                ? rehearse(dryRun)
                : transactions.execute(status -> prepare(false));
        if (prepared.result() != null) {
            return prepared.result();
        }
        int emailed;
        List<NotificationMailer.Failure> unsent = new ArrayList<>();
        if (prepared.rehearsing()) {
            emailed = prepared.built();
        } else {
            MailOutbox.Delivery delivery = outbox.deliver(prepared.queued());
            emailed = delivery.deferred() ? prepared.queued().size() : delivery.sent();
            for (MailOutbox.Delivery.Failure failure : delivery.failures()) {
                unsent.add(new NotificationMailer.Failure(
                        String.join(", ", failure.to()), "not sent yet, queued to try again: " + failure.reason()));
            }
        }
        log.info("Expiry digest{}: {} certificate(s) expiring in the next {} day(s), {} already replaced, "
                        + "{} person(s) told, {} message(s) emailed{}",
                prepared.rehearsing() ? " (dry run)" : "", prepared.expiring(), prepared.leadDays(),
                prepared.superseded(), prepared.told(), emailed,
                unsent.isEmpty() ? "" : ", " + unsent.size() + " queued to try again");
        if (prepared.overCap() > 0) {
            // Every run, not once per process: a cap that binds today binds tomorrow too.
            log.warn("Expiry digest{}: stopped at the {} message cap for one run; {} message(s) were not {} "
                            + "this run. Upcoming expiries went first, the longest expired last. Raise "
                            + "cert-alert.notifications.email.max-per-run to send them all",
                    prepared.rehearsing() ? " (dry run)" : "", properties.getEmail().getMaxPerRun(),
                    prepared.overCap(), prepared.rehearsing() ? "built" : "sent");
        }
        if (prepared.outside() > 0) {
            log.info("Expiry digest{}: {} directory entr(ies) with something expiring are outside the allowed "
                            + "base DNs; nobody was told about them",
                    prepared.rehearsing() ? " (dry run)" : "", prepared.outside());
        }
        List<NotificationMailer.Failure> failures = new ArrayList<>(prepared.failures());
        failures.addAll(unsent);
        String note = emailed > 0 && failures.isEmpty()
                ? sentences(capped(prepared.overCap()), outside(prepared.outside()))
                : whyNothingWasBuilt(
                        prepared.expiring(),
                        prepared.superseded(),
                        prepared.reported(),
                        prepared.told(),
                        prepared.unaddressed(),
                        prepared.leadDays(),
                        prepared.failures(),
                        unsent,
                        prepared.overCap(),
                        prepared.outside(),
                        prepared.rehearsing());
        List<NotificationMailer.Rendered> built = prepared.messages();
        return new DigestResult(
                prepared.reported(),
                prepared.told(),
                emailed,
                prepared.rehearsing(),
                properties.getEmail().isEnabled(),
                note,
                failures,
                built.size() > DRY_RUN_PREVIEW_LIMIT ? built.subList(0, DRY_RUN_PREVIEW_LIMIT) : built,
                prepared.overCap(),
                prepared.outside());
    }

    /**
     * What the run says about the entries it told nobody about because they are outside the
     * allowed base DNs, or null where there were none.
     */
    private static String outside(int outside) {
        return outside == 0
                ? null
                : outside + " directory entr(ies) with something expiring are outside the allowed base DNs, "
                        + "so nobody was told about them";
    }

    /** Whichever of these say something, as one note; null where none does. */
    private static String sentences(String... parts) {
        List<String> said = new ArrayList<>();
        for (String part : parts) {
            if (part != null && !part.isBlank()) {
                said.add(part);
            }
        }
        return said.isEmpty() ? null : String.join(". ", said);
    }

    /** What the run says when the per-run cap held messages back, or null where it did not. */
    private String capped(int overCap) {
        return overCap == 0
                ? null
                : "Stopped at the " + properties.getEmail().getMaxPerRun() + " message cap for one run "
                        + "(cert-alert.notifications.email.max-per-run); " + overCap
                        + " message(s) were not sent this run, the longest expired among them";
    }

    /**
     * What one run worked out, before anything was sent.
     *
     * @param result the whole answer, where the run ended before there was anything to send
     */
    private record Prepared(
            DigestResult result,
            boolean rehearsing,
            int expiring,
            int superseded,
            int reported,
            int told,
            int unaddressed,
            int leadDays,
            int built,
            int overCap,
            int outside,
            List<Long> queued,
            List<NotificationMailer.Failure> failures,
            List<NotificationMailer.Rendered> messages) {

        static Prepared finished(DigestResult result) {
            return new Prepared(result, result.dryRun(), 0, 0, 0, 0, 0, 0, 0, 0, 0, List.of(), List.of(), List.of());
        }
    }

    /**
     * What a round-up finds before anything is written or built: who is owed one, and what
     * it says.
     *
     * @param finished the whole answer, where there turned out to be nothing to report
     * @param nothingExpiring whether that was because nothing is expiring, which leaves no
     *     round-up saying anything true
     * @param complete whether both reads finished rather than stopping at the scan limit
     * @param outside how many entries with something to report are outside the allowed base
     *     DNs, and so have nobody told about them
     */
    private record Plan(
            DigestResult finished,
            boolean nothingExpiring,
            boolean complete,
            Instant now,
            int expiring,
            int superseded,
            int leadDays,
            int outside,
            List<Round> rounds) {

        static Plan finished(DigestResult result, boolean nothingExpiring, boolean complete) {
            return new Plan(result, nothingExpiring, complete, null, 0, 0, 0, 0, List.of());
        }
    }

    /** A rehearsal: read without writing, then build the messages with no transaction held. */
    private Prepared rehearse(boolean dryRun) {
        Plan plan = readOnly.execute(status -> plan(dryRun));
        if (plan.finished() != null) {
            return Prepared.finished(plan.finished());
        }
        return deliver(plan, dryRun);
    }

    private Prepared prepare(boolean dryRun) {
        Plan plan = plan(dryRun);
        if (plan.finished() != null) {
            // Nothing expiring means nobody's round-up still says anything true.
            if (plan.nothingExpiring()) {
                clearRoundUpsExcept(Set.of(), List.of(), plan.complete());
            }
            return Prepared.finished(plan.finished());
        }
        // Everything read to work the round-ups out - tens of thousands of certificates and
        // entries - is finished with: what is left is plain values. Let go of it before
        // writing, or every statement from here on would first dirty-check all of it, which
        // on a large directory was nine-tenths of a run.
        entityManager.flush();
        entityManager.clear();
        return deliver(plan, dryRun);
    }

    /**
     * Works out who is owed a round-up and what it says, reading and writing nothing else.
     * Shared by a real run and a rehearsal, so the two cannot disagree about either.
     */
    private Plan plan(boolean dryRun) {
        NotificationProperties.Digest digestSettings = properties.getDigest();
        // A run that found nothing still says which kind of run it was: a rehearsal
        // reported as a real run reads as one that went out and sent nothing.
        if (!properties.isEnabled()) {
            return Plan.finished(nothing(dryRun, "Notifications are switched off in the configuration"), false, false);
        }
        // Read once for the whole run: every entry is asked about against the same list.
        AllowedBaseDnService.Scope scope = recipients.scope();
        if (scope.isEmpty()) {
            // Every run, not once per process: a deployment that has gone quiet should keep
            // saying so. Nothing is read, written or cleared - round-ups already on the page
            // stay as they are until a run with something on the list brings them up to date.
            log.warn("Expiry digest{}: {}", dryRun ? " (dry run)" : "", AllowedBaseDnService.EMPTY_WARNING);
            return Plan.finished(nothing(dryRun, AllowedBaseDnService.EMPTY_WARNING), false, false);
        }
        Instant now = Instant.now(clock);
        // How far ahead to look is somebody's decision, made in the UI, and it may be
        // further than the window certificates are marked EXPIRING_SOON in.
        int leadDays = settings.leadDays();
        Instant horizon = now.plus(Duration.ofDays(leadDays));

        // Nothing is written until every round is built, so no query before then needs the
        // automatic flush - which dirty-checks everything the transaction holds, once per
        // query, and on a large directory that was most of the run.
        FlushModeType flushMode = entityManager.getFlushMode();
        entityManager.setFlushMode(FlushModeType.COMMIT);
        try {
            return plan(dryRun, digestSettings, now, leadDays, horizon, scope);
        } finally {
            entityManager.setFlushMode(flushMode);
        }
    }

    private Plan plan(
            boolean dryRun,
            NotificationProperties.Digest digestSettings,
            Instant now,
            int leadDays,
            Instant horizon,
            AllowedBaseDnService.Scope scope) {
        // Two reads, each to its own limit, and what is about to expire first. Read as one,
        // soonest first, the expired came first: a directory publishing more old
        // certificates than the limit filled the read with them, and what expires next week
        // was never reached - the one thing a round-up is for. Each is read a page at a
        // time, renewed certificates left out by the query itself, and the expired only as
        // far back as the look-back.
        int limit = Math.clamp(digestSettings.getScanLimit(), 1, Integer.MAX_VALUE - 1);
        int pageSize = Math.clamp(digestSettings.getPageSize(), 1, limit + 1);
        Scan upcoming = readUpcoming(now, horizon, limit, pageSize);
        Instant lookBackFloor = lookBackFloor(now, digestSettings.getExpiredLookBack());
        Scan lapsed = digestSettings.isIncludeExpired()
                ? readLapsed(lookBackFloor, now, limit, pageSize)
                : Scan.NONE;
        // A rehearsal - asked for on the page, or every run of a deployment set to email.dry-run
        // - is not a run of the round-up, and the counter is there to be alerted on.
        warnIfCutShort(upcoming, lapsed, limit, leadDays, digestSettings.getExpiredLookBack(),
                dryRun || properties.getEmail().isDryRun());
        boolean complete = !upcoming.truncated() && !lapsed.truncated();
        int replacedInQuery = (int) Math.min(Integer.MAX_VALUE,
                certificates.countReplacedExpiringBetween(now, horizon, CertificateStatus.EXPIRED));

        // In the order the single read used to give, soonest to expire first: the lapsed
        // ones were read most recent first so a cap keeps those, and are turned around here.
        List<CachedCertificate> expiring = new ArrayList<>(lapsed.certificates().reversed());
        expiring.addAll(upcoming.certificates());
        if (expiring.isEmpty()) {
            log.debug("Expiry digest: nothing expiring in the next {} day(s) that has not been renewed", leadDays);
            return Plan.finished(nothing(dryRun, replacedInQuery > 0
                    ? "All " + replacedInQuery + " certificate(s) expiring in the next " + leadDays
                            + " day(s) have already been published again, so nobody needs telling"
                    : "Nothing is expiring in the next " + leadDays + " day(s)"), true, complete);
        }

        // What each owner still depends on, worked out once per owner rather than per
        // certificate: the entry is the same object for all of its own certificates.
        Map<DirectoryEntry, Set<Long>> dependedOn = new IdentityHashMap<>();
        // Counted with the ones the query already left out, so the run's account of itself
        // says how many were renewed, not just how many of those it happened to read.
        int superseded = replacedInQuery;

        // Held per entry before anything is reported, because a person's signing and key
        // encipherment certificates are one credential and have to be seen together to be
        // recognised as one. The order they arrived in - soonest to expire first - is kept.
        Map<Long, List<CachedCertificate>> byEntry = new LinkedHashMap<>();
        Map<Long, AuditEvent.SubjectRef> subjects = new LinkedHashMap<>();
        Map<Long, OwnerType> types = new LinkedHashMap<>();

        for (CachedCertificate certificate : expiring) {
            OwnerType type = certificate.getUser() != null ? OwnerType.USER : OwnerType.SERVER;
            AuditEvent.SubjectRef subject = subjectOf(certificate);
            if (subject.id() == null) {
                continue;
            }
            DirectoryEntry owner = certificate.getUser() != null ? certificate.getUser() : certificate.getServer();
            if (owner != null
                    && !dependedOn.computeIfAbsent(owner, this::stillDependedOn)
                            .contains(certificate.getId())) {
                superseded++;
                continue;
            }
            // Users and servers cannot collide: an id is unique within its own table, and
            // this key carries which table it came from.
            long key = type == OwnerType.USER ? subject.id() : -subject.id();
            byEntry.computeIfAbsent(key, id -> new ArrayList<>()).add(certificate);
            subjects.putIfAbsent(key, subject);
            types.putIfAbsent(key, type);
        }

        // Entries outside the allowed base DNs have nobody told about them. Counted here,
        // from the DN already in hand, so the run can say how many; NotificationRecipients
        // is what actually refuses them, for this and every other way of being told.
        int outside = 0;
        for (Map.Entry<Long, AuditEvent.SubjectRef> entry : subjects.entrySet()) {
            if (!scope.allows(entry.getValue().dn())) {
                outside++;
            }
        }

        // Every server's points of contact at once: asked one server at a time, that was
        // several queries for each, and most of a large round-up's queries.
        Map<Long, List<NotificationRecipients.Recipient>> serverRecipients = recipients.forServers(
                byEntry.keySet().stream()
                        .filter(key -> types.get(key) == OwnerType.SERVER)
                        .map(key -> subjects.get(key).id())
                        .toList(),
                scope);

        // Grouped by who has to do something about it, rather than by what is expiring:
        // one person with eight expiring certificates should get one email, not eight.
        Map<String, Round> rounds = new LinkedHashMap<>();
        for (Map.Entry<Long, List<CachedCertificate>> owned : byEntry.entrySet()) {
            AuditEvent.SubjectRef subject = subjects.get(owned.getKey());
            OwnerType type = types.get(owned.getKey());
            List<NotificationRecipients.Recipient> entryRecipients = type == OwnerType.USER
                    ? recipients.forUser(subject.id(), scope)
                    : serverRecipients.getOrDefault(subject.id(), List.of());
            for (Credential credential : Credential.group(owned.getValue(), credentialProperties.getPairWindow())) {
                for (NotificationRecipients.Recipient recipient : entryRecipients) {
                    rounds.computeIfAbsent(keyOf(recipient), key -> new Round(recipient))
                            .add(credential, subject, type, now);
                }
            }
        }
        return new Plan(null, false, complete, now, expiring.size() + replacedInQuery, superseded, leadDays,
                outside, List.copyOf(rounds.values()));
    }

    /**
     * Writes each person's round-up and builds their messages - or, on a rehearsal, only
     * builds them. The messages go to the outbox in the caller's transaction where there is
     * one; a rehearsal has none and needs none.
     */
    private Prepared deliver(Plan plan, boolean dryRun) {
        Instant now = plan.now();
        int told = 0;
        int unaddressed = 0;
        Set<Long> standing = new HashSet<>();
        NotificationMailer.Run run = mailer.beginRun(dryRun, DRY_RUN_PREVIEW_LIMIT);
        boolean rehearsing = run.isDryRun();
        // Everybody's round-up as it stands, read once: asked after one person at a time,
        // that was a query per person.
        List<Notification> held = rehearsing
                ? List.of()
                : notifications.findByKindOrderByCreatedAtDescIdDesc(NotificationKind.EXPIRY_DIGEST);
        Map<String, Notification> heldBy = new HashMap<>();
        for (Notification notification : held) {
            heldBy.putIfAbsent(notification.getRecipientUserId() != null
                    ? "user:" + notification.getRecipientUserId()
                    : "address:" + notification.getRecipientAddress(), notification);
        }
        // One message of each kind per address. Two entries publishing the same address -
        // somebody's two personas, a person and a role contact - are two rounds, and their
        // messages share an outbox supersede key: queued separately, the second would
        // replace the first unsent.
        Map<String, Mail> byAddress = new LinkedHashMap<>();
        for (Round round : plan.rounds()) {
            told++;
            boolean addressed = round.recipient.address() != null && !round.recipient.address().isBlank();
            if (!addressed) {
                unaddressed++;
            }
            Long notificationId = null;
            if (!rehearsing) {
                // The notification first, so the message knows which one it delivers: it is
                // marked emailed when the message actually goes, not when it is queued. A
                // rehearsal saves and marks nothing: one that left notifications behind
                // would be answering the question by doing the thing.
                Notification notification = roundUpFor(round, now, heldBy.get(keyOf(round.recipient)));
                standing.add(notification.getId());
                notificationId = notification.getId();
            }
            if (addressed) {
                byAddress.merge(round.recipient.address().toLowerCase(Locale.ROOT),
                        new Mail(round.recipient, round.entries, notificationId), Mail::with);
            }
        }
        // Most urgent first, so that where max-per-run binds it is the long-lapsed that wait
        // rather than everybody with something about to expire.
        List<Mail> mail = new ArrayList<>(byAddress.values());
        mail.sort(Comparator.comparing(Mail::urgency));
        for (Mail item : mail) {
            mailer.send(run, item.recipient(), item.entries(), item.notificationId());
        }
        List<Long> queued = run.queued();
        if (!rehearsing) {
            clearRoundUpsExcept(standing, held, plan.complete());
        }
        // Asked of the mailer rather than counted here: one person can be owed two messages,
        // and "how many emails" is a question about messages.
        return new Prepared(
                null,
                rehearsing,
                plan.expiring(),
                plan.superseded(),
                plan.expiring() - plan.superseded(),
                told,
                unaddressed,
                plan.leadDays(),
                run.sent(),
                run.overCap(),
                plan.outside(),
                queued,
                run.failures(),
                rehearsing ? run.rendered() : List.of());
    }

    /**
     * The one round-up this person has, brought up to date.
     *
     * <p>A round-up reports what is expiring now. Run nightly, a job that saved a new one
     * each time would leave a month of identical rows on the page of somebody who has one
     * certificate to renew - and the page is where they go to find out what to do.
     *
     * <p>So there is one per person. Unchanged, it is left exactly as it is, read or not:
     * marking it unread every night is how a notification becomes furniture. Changed, it
     * says the new thing and reads as unread again, because something is expiring that was
     * not before, or something has been renewed.
     */
    private Notification roundUpFor(Round round, Instant now, Notification held) {
        Notification fresh = round.toNotification(now);
        if (held == null) {
            return notifications.save(fresh);
        }
        if (!held.getMessage().equals(fresh.getMessage())) {
            held.refresh(fresh.getSeverity(), fresh.getMessage(), now);
        }
        // What it is about follows what it says; it alone changing - a round-up saved before
        // it named its entry - is not news, so it leaves the read state alone.
        held.about(new AuditEvent.SubjectRef(
                fresh.getSubjectType(), fresh.getSubjectId(), fresh.getSubjectDn(), fresh.getSubjectName()));
        return held;
    }

    /**
     * Takes away the round-ups this run did not write.
     *
     * <p>They are the ones that have stopped being true: everything they named has been
     * renewed, or the entry has gone from the directory. A report of the current state that
     * outlives the state is worse than no report, since somebody reading it goes looking for
     * work that is already done.
     */
    private void clearRoundUpsExcept(Set<Long> keep, List<Notification> held, boolean complete) {
        if (!complete) {
            // A read stopped at its limit, so "this run did not write it" does not mean
            // "there is nothing to report" - it may mean the certificate never came up.
            // Taking somebody's round-up away on that basis would hide real work.
            log.warn("Expiry digest: round-ups that no longer apply were left in place, since a run that "
                    + "stopped at cert-alert.notifications.digest.scan-limit cannot tell them from ones it "
                    + "never reached");
            return;
        }
        int removed;
        if (keep.isEmpty()) {
            removed = notifications.deleteOfKind(NotificationKind.EXPIRY_DIGEST);
        } else {
            // Named, a chunk at a time, from the round-ups this run read: "every one except
            // these" sends the ids of everybody told as one list, which on a directory of
            // any size is more than PostgreSQL takes in one statement.
            List<Long> stale = held.stream()
                    .map(Notification::getId)
                    .filter(id -> id != null && !keep.contains(id))
                    .toList();
            removed = 0;
            for (int from = 0; from < stale.size(); from += DELETE_CHUNK) {
                removed += notifications.deleteByIdIn(stale.subList(from, Math.min(stale.size(), from + DELETE_CHUNK)));
            }
        }
        if (removed > 0) {
            log.debug("Expiry digest: removed {} round-up(s) with nothing left to report", removed);
        }
    }

    /**
     * Why a run built no messages, in a sentence somebody can act on.
     *
     * <p>A rehearsal that comes back empty is the one result that says nothing by itself.
     * "No messages" is the answer to half a dozen different questions - a window nothing
     * falls inside, a directory that has renewed everything, points of contact with no
     * address published - and which of them it is decides whether anybody has anything to
     * do. So the run says which.
     */
    private String whyNothingWasBuilt(
            int expiring,
            int superseded,
            int reported,
            int told,
            int unaddressed,
            int leadDays,
            List<NotificationMailer.Failure> failures,
            List<NotificationMailer.Failure> unsent,
            int overCap,
            int outside,
            boolean rehearsing) {

        // First, because it is the answer that means somebody has something to fix, and the
        // only one that used to leave the page saying nothing at all.
        if (!failures.isEmpty()) {
            NotificationMailer.Failure first = failures.getFirst();
            return failures.size() + " message(s) could not be built: " + first.to() + " - " + first.reason();
        }
        if (!unsent.isEmpty()) {
            NotificationMailer.Failure first = unsent.getFirst();
            return unsent.size() + " message(s) could not be sent and are queued to try again: "
                    + first.to() + " - " + first.reason();
        }
        if (reported == 0 && superseded > 0) {
            return "All " + expiring + " certificate(s) expiring in the next " + leadDays
                    + " day(s) have already been published again, so nobody needs telling";
        }
        if (told == 0 && outside > 0) {
            return reported + " certificate(s) are expiring, but nobody was told: " + outside + " of the directory "
                    + "entries they belong to are outside the allowed base DNs";
        }
        return sentences(
                nothingBuiltBecause(reported, told, unaddressed, overCap, rehearsing),
                outside(outside));
    }

    /** The rest of {@link #whyNothingWasBuilt}: somebody was owed a round-up, and still no message was built. */
    private String nothingBuiltBecause(int reported, int told, int unaddressed, int overCap, boolean rehearsing) {
        if (told == 0) {
            return reported + " certificate(s) are expiring, but none of them has anybody to tell: "
                    + "no point of contact resolves to a person or an address";
        }
        if (unaddressed == told) {
            return told + " person/people would be told on the page, but none of them publishes an "
                    + "address to write to";
        }
        if (unaddressed > 0) {
            return unaddressed + " of the " + told + " to be told publish no address to write to";
        }
        NotificationProperties.Email email = properties.getEmail();
        // Only of a run that meant to send. A rehearsal builds its messages whether sending
        // is on or not - that is the state it is most wanted in - so blaming the setting
        // would send somebody to switch on the one thing that was not stopping it.
        if (!rehearsing && !email.isEnabled()) {
            return told + " person/people were told on the page; no email was built because sending is "
                    + "switched off (cert-alert.notifications.email.enabled)";
        }
        if (!rehearsing && !mailer.hasSender()) {
            return "Email is switched on but there is no mail server configured to send with "
                    + "(spring.mail.host)";
        }
        if (overCap > 0) {
            return capped(overCap);
        }
        return "Nothing was built, and nothing here says why - the log will have it";
    }

    /**
     * Says which read stopped at its limit, if either did, and what was left out by it - the
     * certificates furthest from expiring, or the longest expired.
     *
     * @param rehearsing a dry run says so in the log just the same - finding the limit is what
     *     a rehearsal is for - but is not counted in {@code ens_certalert_digest_truncated_total},
     *     which says how real runs went: a button pressed on the page would otherwise set off
     *     an alert about mail nobody was going to send
     */
    private void warnIfCutShort(
            Scan upcoming, Scan lapsed, int limit, int leadDays, Duration lookBack, boolean rehearsing) {
        EnsMetrics counting = metrics.getIfAvailable();
        if (!rehearsing && counting != null && (upcoming.truncated() || lapsed.truncated())) {
            counting.digestTruncated();
        }
        String which = rehearsing ? " (dry run)" : "";
        if (upcoming.truncated()) {
            log.warn("Expiry digest{}: more than {} certificate(s) expire in the next {} day(s); this round-up "
                            + "reports the {} soonest and the rest wait for a later run. Raise "
                            + "cert-alert.notifications.digest.scan-limit to report them all",
                    which, limit, leadDays, limit);
        }
        if (lapsed.truncated()) {
            log.warn("Expiry digest{}: more than {} expired certificate(s) are still published by entries holding "
                            + "nothing current (looking back {}); this round-up reports the {} most recently expired "
                            + "and leaves out older ones. Raise cert-alert.notifications.digest.scan-limit to report "
                            + "them all, shorten cert-alert.notifications.digest.expired-look-back, or clear what "
                            + "has been finished with out of the directory",
                    which, limit, lookBack == null || lookBack.isZero() || lookBack.isNegative()
                            ? "without limit" : lookBack.toDays() + " day(s)", limit);
        }
    }

    /** Where the look-back for expired certificates starts; the epoch for none, or one too long to subtract. */
    private static Instant lookBackFloor(Instant now, Duration lookBack) {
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

    /**
     * Everything about to expire, soonest first, a page at a time, up to the limit - read
     * one past it, which is how it knows there were more.
     */
    private Scan readUpcoming(Instant now, Instant horizon, int limit, int pageSize) {
        List<CachedCertificate> read = new ArrayList<>();
        Instant afterNotAfter = now;
        long afterId = 0;
        while (read.size() <= limit) {
            int want = Math.min(pageSize, limit + 1 - read.size());
            List<CachedCertificate> page = certificates.findExpiringPage(
                    now, horizon, afterNotAfter, afterId, CertificateStatus.EXPIRED, PageRequest.of(0, want));
            read.addAll(page);
            if (page.size() < want) {
                break;
            }
            CachedCertificate last = page.getLast();
            afterNotAfter = last.getNotAfter();
            afterId = last.getId();
        }
        return Scan.of(read, limit);
    }

    /** What has already expired inside the look-back, most recently first, read the same way. */
    private Scan readLapsed(Instant floor, Instant now, int limit, int pageSize) {
        List<CachedCertificate> read = new ArrayList<>();
        Instant beforeNotAfter = now;
        long beforeId = Long.MAX_VALUE;
        while (read.size() <= limit) {
            int want = Math.min(pageSize, limit + 1 - read.size());
            List<CachedCertificate> page = certificates.findLapsedPage(
                    floor, now, beforeNotAfter, beforeId, CertificateStatus.EXPIRED, PageRequest.of(0, want));
            read.addAll(page);
            if (page.size() < want) {
                break;
            }
            CachedCertificate last = page.getLast();
            beforeNotAfter = last.getNotAfter();
            beforeId = last.getId();
        }
        return Scan.of(read, limit);
    }

    /** What one read of the digest returned, and whether it stopped at its limit. */
    private record Scan(List<CachedCertificate> certificates, boolean truncated) {

        static final Scan NONE = new Scan(List.of(), false);

        /** From a read asked for one more than the limit, which is how it knows there were more. */
        static Scan of(List<CachedCertificate> read, int limit) {
            return read.size() > limit ? new Scan(read.subList(0, limit), true) : new Scan(read, false);
        }
    }

    private DigestResult nothing(boolean dryRun, String note) {
        return DigestResult.nothing(dryRun, properties.getEmail().isEnabled(), note);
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
    private Set<Long> stillDependedOn(DirectoryEntry entry) {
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

    /**
     * Every certificate of the credential this alert is about, by fingerprint.
     *
     * <p>Just the one for a server: its certificate signs and is encrypted to, so it is a
     * whole credential by itself. For a person it is the pair, which is the point - the two
     * halves are issued together, expire together and are renewed together, so being told
     * about them twice is being told the same thing twice.
     */
    private List<String> credentialFingerprintsOf(CertificateAlert alert) {
        String fingerprint = alert.certificateFingerprint();
        if (fingerprint == null) {
            return List.of();
        }
        if (alert.ownerType() != OwnerType.USER || alert.ownerId() == null) {
            return List.of(fingerprint);
        }
        List<CachedCertificate> held = certificates.findForUsers(List.of(alert.ownerId()));
        return Credential.group(held, credentialProperties.getPairWindow()).stream()
                .filter(credential -> credential.certificates().stream()
                        .anyMatch(certificate -> fingerprint.equals(certificate.getSha256Fingerprint())))
                .findFirst()
                .map(credential -> credential.certificates().stream()
                        .map(CachedCertificate::getSha256Fingerprint)
                        .filter(Objects::nonNull)
                        .toList())
                .orElse(List.of(fingerprint));
    }

    /**
     * Removes notifications that have gone stale, when asked to: those that have been read,
     * and those addressed to nobody who can read them.
     *
     * <p>A notification for an address with no person behind it in the directory - a
     * distribution list, a {@code serverPOC} that names no entry - waits for a sign-in that
     * never comes, so "read" never removed it and the table only grew. Those go once they are
     * older than {@code after} and than {@code repeat-after}, so the record that a recipient
     * was told goes only once it would no longer stop them being told again.
     */
    @Transactional
    public int trim() {
        NotificationProperties.Retention retention = properties.getRetention();
        if (!retention.isEnabled()) {
            return 0;
        }
        Instant now = Instant.now(clock);
        int read = notifications.deleteReadBefore(now.minus(retention.getAfter()));
        Duration unreadable = retention.getAfter().compareTo(properties.getRepeatAfter()) >= 0
                ? retention.getAfter()
                : properties.getRepeatAfter();
        int unread = entityManager.createQuery(
                        "delete from Notification n where n.recipientUserId is null and n.createdAt < :cutoff")
                .setParameter("cutoff", now.minus(unreadable))
                .executeUpdate();
        if (read + unread > 0) {
            log.info("Removed {} read notification(s), and {} addressed to nobody who can sign in", read, unread);
        }
        return read + unread;
    }

    /**
     * What one run of the digest did.
     *
     * @param certificates how many expiring certificates were reported, replaced ones aside
     * @param peopleTold how many recipients were written to
     * @param emailsSent how many messages went out - more than {@code peopleTold} where
     *     somebody is owed one message about their own certificates and another about the
     *     servers they look after
     * @param dryRun whether this was a rehearsal, in which case nothing was sent or saved
     * @param emailEnabled whether email is switched on - a rehearsal builds its messages
     *     either way, and this is what stops "3 would be sent" being read as "and they will"
     * @param note why no messages were built, where none were; where some were, what else
     *     the run has to say - the per-run cap, entries outside the allowed base DNs - or null
     * @param failures messages that could not be built or sent, and what went wrong
     * @param messages on a rehearsal, the messages as they would have gone out
     * @param notMailed messages not built this run because it reached
     *     {@code cert-alert.notifications.email.max-per-run}; those people are still told
     *     on the page
     * @param outsideAllowedDns directory entries with something to report that nobody was
     *     told about, because they are outside the allowed base DNs
     */
    public record DigestResult(
            int certificates,
            int peopleTold,
            int emailsSent,
            boolean dryRun,
            boolean emailEnabled,
            String note,
            List<NotificationMailer.Failure> failures,
            List<NotificationMailer.Rendered> messages,
            int notMailed,
            int outsideAllowedDns) {

        /** A run with nothing to do, which is still a run of one kind or the other. */
        static DigestResult nothing(boolean dryRun, boolean emailEnabled, String note) {
            return new DigestResult(0, 0, 0, dryRun, emailEnabled, note, List.of(), List.of(), 0, 0);
        }

        /**
         * The same answer with no more message text than this: the first messages, whole,
         * for as long as they fit. Everything else - the counts, the note, the failures - is
         * untouched, and {@code messages} holding fewer than {@code emailsSent} already says
         * that these are the first of more.
         */
        public DigestResult withPreviewsWithin(int characters) {
            List<NotificationMailer.Rendered> kept = new ArrayList<>();
            long used = 0;
            for (NotificationMailer.Rendered message : messages) {
                used += length(message.subject()) + length(message.text()) + length(message.html());
                if (used > characters) {
                    break;
                }
                kept.add(message);
            }
            return kept.size() == messages.size()
                    ? this
                    : new DigestResult(certificates, peopleTold, emailsSent, dryRun, emailEnabled, note, failures,
                            List.copyOf(kept), notMailed, outsideAllowedDns);
        }

        private static int length(String text) {
            return text == null ? 0 : text.length();
        }
    }

    /**
     * What to email one address, and the round-up it delivers (none on a rehearsal). Where
     * several round-ups share the address, the first is the one marked emailed.
     */
    private record Mail(NotificationRecipients.Recipient recipient, List<ExpiryDigest.Entry> entries, Long notificationId) {

        /** Another round-up for the same address, folded in: each credential once. */
        Mail with(Mail other) {
            Map<String, ExpiryDigest.Entry> merged = new LinkedHashMap<>();
            for (ExpiryDigest.Entry entry : entries) {
                merged.putIfAbsent(keyOf(entry), entry);
            }
            for (ExpiryDigest.Entry entry : other.entries) {
                merged.putIfAbsent(keyOf(entry), entry);
            }
            // Greeted by name only where both are the same person by name.
            String name = Objects.equals(recipient.name(), other.recipient.name()) ? recipient.name() : null;
            return new Mail(
                    new NotificationRecipients.Recipient(recipient.userId(), recipient.address(), name),
                    List.copyOf(merged.values()),
                    notificationId);
        }

        /**
         * How soon this wants sending, lowest first: whatever is next to expire, by days to
         * go, and only then what has lapsed, most recently first.
         */
        long urgency() {
            long soonest = Long.MAX_VALUE;
            long latestLapsed = Long.MAX_VALUE;
            for (ExpiryDigest.Entry entry : entries) {
                if (entry.isExpired()) {
                    latestLapsed = Math.min(latestLapsed, Math.abs(entry.getDays()));
                } else {
                    soonest = Math.min(soonest, entry.getDays());
                }
            }
            return soonest != Long.MAX_VALUE ? soonest : Integer.MAX_VALUE + Math.min(latestLapsed, Integer.MAX_VALUE);
        }

        private static String keyOf(ExpiryDigest.Entry entry) {
            return entry.getOwnerType() + ":" + entry.getOwnerId() + ":" + entry.getSerialNumbers() + ":"
                    + entry.getNotAfter();
        }
    }

    private List<NotificationRecipients.Recipient> resolve(OwnerType type, Long ownerId) {
        if (ownerId == null) {
            return List.of();
        }
        return type == OwnerType.USER ? recipients.forUser(ownerId) : recipients.forServer(ownerId);
    }

    private boolean alreadyTold(
            NotificationRecipients.Recipient recipient,
            String fingerprint,
            Severity severity,
            NotificationKind kind,
            Instant since) {

        return fingerprint != null && alreadyTold(recipient, List.of(fingerprint), severity, kind, since);
    }

    /** The same question about every certificate of one credential: told about any is told. */
    private boolean alreadyTold(
            NotificationRecipients.Recipient recipient,
            List<String> fingerprints,
            Severity severity,
            NotificationKind kind,
            Instant since) {

        if (fingerprints.isEmpty()) {
            return false;
        }
        if (recipient.userId() != null) {
            return notifications.existsByRecipientUserIdAndCertificateFingerprintInAndSeverityAndKindAndCreatedAtAfter(
                    recipient.userId(), fingerprints, severity, kind, since);
        }
        return notifications.existsByRecipientAddressAndCertificateFingerprintInAndSeverityAndKindAndCreatedAtAfter(
                recipient.address(), fingerprints, severity, kind, since);
    }

    private static String keyOf(NotificationRecipients.Recipient recipient) {
        return recipient.userId() != null ? "user:" + recipient.userId() : "address:" + recipient.address();
    }

    private static AuditEvent.SubjectRef subjectOf(CachedCertificate certificate) {
        DirectoryUser user = certificate.getUser();
        if (user != null) {
            return AuditEvent.SubjectRef.of(user);
        }
        DirectoryServer server = certificate.getServer();
        return server == null
                ? new AuditEvent.SubjectRef(OwnerType.SERVER, null, "unknown", null)
                : AuditEvent.SubjectRef.of(server);
    }

    /**
     * The subject DN of a round-up naming several entries, which no one entry stands for.
     * Round-ups saved before they named their entry carry {@link #LEGACY_ROUND_UP_DN} instead.
     */
    public static final String SEVERAL_ENTRIES_DN = "digest:entries";

    /**
     * The subject DN round-ups were saved with when they named their reader as what they
     * were about. Such a row says nothing true about its subject, so the page names none
     * until the next round-up brings it up to date.
     */
    public static final String LEGACY_ROUND_UP_DN = "digest";

    /** One person's round-up, built up as the expiring certificates are walked. */
    private static final class Round {

        private final NotificationRecipients.Recipient recipient;
        private final List<ExpiryDigest.Entry> entries = new ArrayList<>();
        private int expired;
        private int expiring;
        private Severity severity = Severity.INFO;

        private Round(NotificationRecipients.Recipient recipient) {
            this.recipient = recipient;
        }

        private void add(
                Credential credential, AuditEvent.SubjectRef subject, OwnerType ownerType, Instant now) {

            ExpiryDigest.Entry entry = ExpiryDigest.Entry.of(credential, subject, ownerType, now);
            if (entry.isExpired()) {
                expired++;
                severity = Severity.CRITICAL;
            } else {
                expiring++;
                if (severity == Severity.INFO) {
                    severity = Severity.WARNING;
                }
            }
            entries.add(entry);
        }

        private Notification toNotification(Instant now) {
            // One of them is named outright. Several on one entry name the entry; several
            // across the directory are counted by how many entries they are on. Repeating
            // the same number twice - "2 expiring across 2" - tells nobody anything.
            long named = entries.stream().map(ExpiryDigest.Entry::getOwnerDn).distinct().count();
            String where;
            if (entries.size() == 1) {
                // Dated rather than counted down: the count changes every day, and a message
                // that changes every day is marked unread every day.
                where = "(" + entries.getFirst().getDatedSummary() + ")";
            } else if (named == 1) {
                where = "for " + entries.getFirst().getOwnerName();
            } else {
                where = "across " + named + " directory entries";
            }
            String message = "%s %s".formatted(summary(), where);
            // What the page shows it is about: the one entry it names, linked like any other
            // notification about an entry, or how many it names. Never the reader - this is
            // their notification, not one about them, unless the entry happens to be theirs.
            ExpiryDigest.Entry first = entries.getFirst();
            AuditEvent.SubjectRef about = named == 1
                    ? new AuditEvent.SubjectRef(
                            first.getOwnerType(), first.getOwnerId(), first.getOwnerDn(), first.getOwnerName())
                    : new AuditEvent.SubjectRef(
                            OwnerType.USER, null, SEVERAL_ENTRIES_DN, named + " directory entries");
            return new Notification(
                    recipient.userId(),
                    recipient.address(),
                    NotificationKind.EXPIRY_DIGEST,
                    about,
                    null,
                    severity,
                    truncate(message),
                    now);
        }

        /**
         * What the page says. Counted in credentials, since that is what somebody has to
         * do something about: a person's pair is one of them, and two lines with two
         * serial numbers describing one renewal is the noise this avoids.
         */
        private String summary() {
            if (expired > 0 && expiring > 0) {
                return "%d credential(s) expired and %d expiring".formatted(expired, expiring);
            }
            return expired > 0
                    ? "%d credential(s) expired".formatted(expired)
                    : "%d credential(s) expiring".formatted(expiring);
        }

        private static String truncate(String message) {
            return message.length() <= 1000 ? message : message.substring(0, 997) + "...";
        }
    }
}
