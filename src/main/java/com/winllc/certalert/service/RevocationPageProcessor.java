package com.winllc.certalert.service;

import com.winllc.certalert.config.CredentialProperties;
import com.winllc.certalert.config.RevocationProperties;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryEntry;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.RevocationStatus;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.revocation.RevocationChecker;
import jakarta.annotation.PreDestroy;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * One page of the revocation check: a batch of entries, asked about and written back.
 *
 * <p>Each page is read in a short transaction, asked about with none open, and written back
 * in another short one. The check goes out over the network - to the directory for the
 * certificates themselves, to a CRL distribution point (the first entry through pays for the
 * download), to an OCSP responder per certificate - and any of those can take up to its
 * timeout. A transaction around the asking held a pooled database connection, and an open
 * snapshot, for every second of that: minutes a page against a responder that has stopped
 * answering, and one of ten connections gone for the whole night.
 *
 * <p>Entries rather than certificates, because which certificates are current is a question
 * about the entry: a person holds a signing certificate and an encryption certificate, and
 * the pair is what they are working with. Superseded certificates are left alone - an
 * authority revoking one that has already been replaced is not news.
 */
@Service
public class RevocationPageProcessor {

    private static final Logger log = LoggerFactory.getLogger(RevocationPageProcessor.class);

    private final CachedCertificateRepository certificates;
    private final RevocationChecker checker;
    private final NotificationService notifications;
    private final AuditService audit;
    private final CredentialProperties credentials;
    private final PublishedCertificates published;
    private final ExecutorService workers;
    private final TransactionTemplate readOnly;
    private final TransactionTemplate writing;

    public RevocationPageProcessor(
            CachedCertificateRepository certificates,
            RevocationChecker checker,
            NotificationService notifications,
            AuditService audit,
            CredentialProperties credentials,
            PublishedCertificates published,
            RevocationProperties properties,
            PlatformTransactionManager transactions) {
        this.readOnly = new TransactionTemplate(transactions);
        this.readOnly.setReadOnly(true);
        this.writing = new TransactionTemplate(transactions);
        this.certificates = certificates;
        this.checker = checker;
        this.notifications = notifications;
        this.audit = audit;
        this.credentials = credentials;
        this.published = published;
        this.workers = Executors.newFixedThreadPool(properties.getWorkers(), runnable -> {
            Thread thread = new Thread(runnable, "revocation-check");
            // Nothing here should hold the application open: a run in flight at shutdown
            // has a scheduled successor, and the cache is no worse for missing one.
            thread.setDaemon(true);
            return thread;
        });
    }

    @PreDestroy
    void stopAsking() {
        workers.shutdownNow();
    }

    /** What one page did, and where the next one starts. */
    public record Page(int entries, int checked, int revoked, int unknown, long lastOwnerId) {

        static final Page EMPTY = new Page(0, 0, 0, 0, 0);
    }

    public Page check(OwnerType type, long after, int size, Instant now) {
        Read read = readOnly.execute(status -> read(type, after, size, now));
        if (read.owners().isEmpty()) {
            return Page.EMPTY;
        }
        List<Answer> answers = ask(read.questions(), type, now);
        return writing.execute(status -> write(read.owners(), answers, type, now));
    }

    /** A page's entries, and what to ask about them. */
    private record Read(List<Long> owners, List<Question> questions) {}

    private Read read(OwnerType type, long after, int size, Instant now) {
        List<Long> owners = type == OwnerType.USER
                ? certificates.findUserIdsAfter(after, PageRequest.of(0, size))
                : certificates.findServerIdsAfter(after, PageRequest.of(0, size));
        if (owners.isEmpty()) {
            return new Read(owners, List.of());
        }
        // Owners fetched with them, so nothing the workers read of an entry is lazy once the
        // transaction has ended.
        Map<Long, List<CachedCertificate>> byOwner = byOwner(ownedBy(owners, type), type);

        // Which certificates to ask about, and where to get the bytes for the ones that
        // need a responder - both decided here, while the transaction is open, because
        // both read the entity and one of them follows an association.
        List<Question> questions = new ArrayList<>(byOwner.size());
        for (List<CachedCertificate> owned : byOwner.values()) {
            List<CachedCertificate> current =
                    CertificateIssuance.current(owned, credentials.getPairWindow(), now).current();
            questions.add(new Question(current, entryNeedingItsBytes(current, type)));
        }
        return new Read(owners, questions);
    }

    /**
     * Records the answers on the certificates as they stand now, read again by id: the copies
     * the questions were asked from were read in a transaction that has ended. A certificate
     * gone meanwhile (a sweep found it replaced or removed) has nothing to record on.
     */
    private Page write(List<Long> owners, List<Answer> answers, OwnerType type, Instant now) {
        Map<Long, CachedCertificate> stored = new LinkedHashMap<>();
        for (CachedCertificate certificate : ownedBy(owners, type)) {
            stored.put(certificate.getId(), certificate);
        }
        int checkedCount = 0;
        int revokedCount = 0;
        int unknownCount = 0;
        for (Answer asked : answers) {
            CachedCertificate certificate = stored.get(asked.certificate.getId());
            if (certificate == null) {
                continue;
            }
            Answer answer = new Answer(certificate, asked.outcome);
            RevocationStatus before = answer.certificate.getRevocationStatus();
            RevocationChecker.Outcome outcome = answer.outcome;
            answer.certificate.recordRevocation(
                    outcome.status(),
                    outcome.method(),
                    outcome.revokedAt(),
                    outcome.reason(),
                    outcome.detail(),
                    now);
            checkedCount++;
            if (outcome.status() == RevocationStatus.UNKNOWN) {
                unknownCount++;
            }
            if (outcome.isRevoked()) {
                revokedCount++;
                // Only on the transition: a certificate that was revoked last night is
                // still revoked tonight, and telling everybody again every night is how
                // people learn to ignore it.
                if (before != RevocationStatus.REVOKED) {
                    announce(answer.certificate, type, now);
                }
            }
        }
        return new Page(owners.size(), checkedCount, revokedCount, unknownCount, owners.getLast());
    }

    private List<CachedCertificate> ownedBy(List<Long> owners, OwnerType type) {
        return type == OwnerType.USER ? certificates.findForUsers(owners) : certificates.findForServers(owners);
    }

    private static Map<Long, List<CachedCertificate>> byOwner(List<CachedCertificate> all, OwnerType type) {
        Map<Long, List<CachedCertificate>> byOwner = new LinkedHashMap<>();
        for (CachedCertificate certificate : all) {
            byOwner.computeIfAbsent(ownerIdOf(certificate, type), key -> new ArrayList<>()).add(certificate);
        }
        return byOwner;
    }

    /** One entry's certificates, and the entry itself where its bytes will be needed. */
    private record Question(List<CachedCertificate> certificates, DirectoryEntry needsBytes) {}

    /** What an authority said about one certificate. */
    private record Answer(CachedCertificate certificate, RevocationChecker.Outcome outcome) {}

    /**
     * Asks the authorities, several at a time.
     *
     * <p>Every question here is a network round trip, and OCSP is one of them per
     * certificate: asked one after another at a few hundred milliseconds each, a directory
     * of any size does not finish overnight, and against a responder that has stopped
     * answering each one waits out the timeout before the next begins. Widthways it is the
     * same work in a fraction of the time, and the width is
     * {@code cert-alert.revocation.workers}.
     *
     * <p>No transaction is open while they ask. Everything that touches the database -
     * recording what came back, telling people, writing the audit trail - happens afterwards,
     * on this thread, on the answers, in order. What the workers read of an entity is the
     * columns that came with it: the serial, the endpoints, the issuer, and the owner's DN.
     * Nothing they touch is lazy, which is why the entry whose bytes are wanted is resolved
     * before they start.
     */
    private List<Answer> ask(List<Question> questions, OwnerType type, Instant now) {
        List<Future<List<Answer>>> pending = new ArrayList<>(questions.size());
        for (Question question : questions) {
            pending.add(workers.submit(() -> answer(question, type, now)));
        }

        List<Answer> answers = new ArrayList<>();
        for (Future<List<Answer>> future : pending) {
            try {
                answers.addAll(future.get());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while checking revocation", e);
            } catch (ExecutionException e) {
                // One entry that could not be asked about is not a reason to abandon the
                // page; the rest of it is still worth checking.
                log.warn("Could not check one entry's certificates: {}", e.getCause().toString());
            }
        }
        return answers;
    }

    private List<Answer> answer(Question question, OwnerType type, Instant now) {
        Map<String, X509Certificate> leaves =
                question.needsBytes == null ? Map.of() : published.of(question.needsBytes, type);
        List<Answer> answers = new ArrayList<>(question.certificates.size());
        for (CachedCertificate certificate : question.certificates) {
            answers.add(new Answer(
                    certificate,
                    checker.check(certificate, leaves.get(certificate.getSha256Fingerprint()), now)));
        }
        return answers;
    }

    /**
     * The certificates of this entry as the directory publishes them, or nothing.
     *
     * <p>Resolved while the page is read, in its transaction: the owner was fetched with the
     * certificates, so what the worker reads of it later needs no database.
     *
     * <p>Asked for only where a responder is the only way to answer: no list to fetch,
     * a responder address from the certificate or the configuration, and an issuer
     * certificate to name the certificate by. That is the check the scheduled job could
     * not make before - a list needs only the cached serial number, and OCSP needs the
     * certificate itself, so a job working from the cache alone could never ask a
     * responder anything - and it stays off the path of every deployment whose
     * certificates name their distribution points.
     */
    private DirectoryEntry entryNeedingItsBytes(List<CachedCertificate> current, OwnerType type) {
        for (CachedCertificate certificate : current) {
            if (checker.onlyAResponderCanAnswer(certificate)) {
                return type == OwnerType.USER ? certificate.getUser() : certificate.getServer();
            }
        }
        return null;
    }

    /** Records it against the entry and tells whoever is responsible for it. */
    private void announce(CachedCertificate certificate, OwnerType type, Instant now) {
        AuditEvent.SubjectRef subject = subjectOf(certificate, type);
        log.warn("Certificate {} (serial {}) for '{}' has been revoked: {}",
                certificate.getSha256Fingerprint(),
                certificate.getSerialNumber(),
                subject.dn(),
                certificate.getRevocationDetail());

        audit.record(AuditEvent.about(
                        subject,
                        AuditAction.CERTIFICATE_REVOKED,
                        "Revoked%s%s, according to %s".formatted(
                                certificate.getRevokedAt() == null ? "" : " on " + certificate.getRevokedAt(),
                                certificate.getRevocationReason() == null
                                        ? ""
                                        : " (" + certificate.getRevocationReason() + ")",
                                certificate.getRevocationDetail()),
                        now)
                .by(AuditActors.REVOCATION)
                .forCertificate(certificate.getSha256Fingerprint()));

        notifications.notifyRevoked(certificate, subject, type);
    }

    private static Long ownerIdOf(CachedCertificate certificate, OwnerType type) {
        if (type == OwnerType.USER) {
            DirectoryUser user = certificate.getUser();
            return user == null ? null : user.getId();
        }
        DirectoryServer server = certificate.getServer();
        return server == null ? null : server.getId();
    }

    private static AuditEvent.SubjectRef subjectOf(CachedCertificate certificate, OwnerType type) {
        if (type == OwnerType.USER) {
            return AuditEvent.SubjectRef.of(certificate.getUser());
        }
        return AuditEvent.SubjectRef.of(certificate.getServer());
    }
}
