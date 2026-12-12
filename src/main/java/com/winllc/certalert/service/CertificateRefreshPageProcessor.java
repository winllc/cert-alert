package com.winllc.certalert.service;

import com.winllc.certalert.alert.AlertDispatcher;
import com.winllc.certalert.alert.CertificateAlert;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.domain.Severity;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ServerContactRepository;
import jakarta.persistence.EntityManager;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Re-evaluates one page of cached certificates in its own transaction.
 *
 * <p>Separate from {@link CertificateRefreshService} because the transaction has to be
 * per page: the orchestrating loop calls in through the proxy, which a method calling
 * itself would bypass, and one long transaction over the whole table would hold locks for
 * the duration of the job.
 */
@Service
public class CertificateRefreshPageProcessor {

    private final CachedCertificateRepository certificateRepository;
    private final DirectoryUserRepository userRepository;
    private final DirectoryServerRepository serverRepository;
    private final ServerContactRepository contactRepository;
    private final CertificateStatusEvaluator evaluator;
    private final AlertDispatcher alertDispatcher;
    private final AuditService auditService;
    private final EntityManager entityManager;

    public CertificateRefreshPageProcessor(
            CachedCertificateRepository certificateRepository,
            DirectoryUserRepository userRepository,
            DirectoryServerRepository serverRepository,
            ServerContactRepository contactRepository,
            CertificateStatusEvaluator evaluator,
            AlertDispatcher alertDispatcher,
            AuditService auditService,
            EntityManager entityManager) {
        this.certificateRepository = certificateRepository;
        this.userRepository = userRepository;
        this.serverRepository = serverRepository;
        this.contactRepository = contactRepository;
        this.evaluator = evaluator;
        this.alertDispatcher = alertDispatcher;
        this.auditService = auditService;
        this.entityManager = entityManager;
    }

    /**
     * Refreshes the next page of possibly-stale certificates.
     *
     * @param afterId keyset cursor; pages stay stable as rows are updated underneath
     */
    @Transactional
    public RefreshPage refreshPage(Instant horizon, long afterId, Instant now, int pageSize) {
        List<CachedCertificate> stale = certificateRepository.findStale(
                CertificateStatus.EXPIRED, horizon, afterId, PageRequest.of(0, pageSize));
        if (stale.isEmpty()) {
            return new RefreshPage(0, 0, afterId);
        }

        List<Long> changedIds = new ArrayList<>();
        List<AuditEvent> records = new ArrayList<>();
        String actor = AuditActors.current(AuditActors.REFRESH);
        int alerts = 0;
        List<CachedCertificate> alertable = new ArrayList<>();
        for (CachedCertificate certificate : stale) {
            CertificateStatus previous = certificate.getStatus();
            CertificateStatus current = evaluator.evaluate(certificate.getNotAfter(), certificate.evaluationInstant(now));
            if (current == previous) {
                // Still expiring, and now inside the critical threshold: alerted as a
                // WARNING when it came into the window, and escalated once, here.
                if (current == CertificateStatus.EXPIRING_SOON
                        && certificate.getLastAlertSeverity() == Severity.WARNING
                        && severityOf(certificate, current, now) == Severity.CRITICAL) {
                    alertable.add(certificate);
                }
                continue;
            }
            certificate.updateStatus(current, now);
            changedIds.add(certificate.getId());
            records.add(statusChange(certificate, previous, current, now, actor));
            if (current.isAlertable()) {
                alertable.add(certificate);
            }
        }
        // Once every status on the page has moved, so a renewal is judged as it now stands.
        for (CachedCertificate certificate : alertable) {
            if (!renewed(certificate)) {
                alerts += raiseAlert(certificate, certificate.getStatus(), now);
            } else if (certificate.getStatus() == CertificateStatus.EXPIRING_SOON
                    && certificate.getLastAlertSeverity() == Severity.WARNING) {
                // Renewed before it needed escalating: as good as escalated. Left at WARNING,
                // it would be picked out above every hour until it expired, and its owner's
                // certificates loaded each time to find the renewal again.
                certificate.alerted(Severity.CRITICAL);
            }
        }
        auditService.recordAll(records);

        refreshOwnerSummaries(changedIds);
        return new RefreshPage(stale.size(), alerts, stale.getLast().getId());
    }

    /**
     * The other way a certificate's state changes: not because the directory published
     * something different, but because time passed. It reads the same in the history.
     */
    private AuditEvent statusChange(
            CachedCertificate certificate,
            CertificateStatus previous,
            CertificateStatus current,
            Instant now,
            String actor) {

        DirectoryUser user = certificate.getUser();
        AuditEvent.SubjectRef subject = user != null
                ? AuditEvent.SubjectRef.of(user)
                : AuditEvent.SubjectRef.of(certificate.getServer());
        return AuditEvent.about(
                        subject,
                        AuditAction.CERTIFICATE_STATUS_CHANGED,
                        "The certificate for %s went from %s to %s"
                                .formatted(certificate.getSubjectDn(), previous, current),
                        now)
                .by(actor)
                .forCertificate(certificate.getSha256Fingerprint());
    }

    /**
     * Whether its entry has already published its renewal. A directory keeps the old
     * certificate after a renewal, and it lapsing then is not news: the change is still in
     * the history, but nobody is alerted about a certificate somebody has already replaced.
     */
    private static boolean renewed(CachedCertificate certificate) {
        if (certificate.getUser() != null) {
            return Renewals.replaced(certificate, certificate.getUser().getCertificates());
        }
        if (certificate.getServer() != null) {
            return Renewals.replaced(certificate, certificate.getServer().getCertificates());
        }
        return false;
    }

    private Severity severityOf(CachedCertificate certificate, CertificateStatus status, Instant now) {
        return evaluator.severityFor(status, evaluator.daysUntilExpiry(certificate.getNotAfter(), now));
    }

    private int raiseAlert(CachedCertificate certificate, CertificateStatus status, Instant now) {
        long daysUntilExpiry = evaluator.daysUntilExpiry(certificate.getNotAfter(), now);
        certificate.alerted(evaluator.severityFor(status, daysUntilExpiry));
        DirectoryUser user = certificate.getUser();
        if (user != null) {
            alertDispatcher.dispatch(CertificateAlert.from(
                    OwnerType.USER,
                    user.getId(),
                    nameOf(user),
                    user.getDn(),
                    user.getEmail(),
                    certificate,
                    evaluator.severityFor(status, daysUntilExpiry),
                    daysUntilExpiry,
                    now));
            return 1;
        }
        DirectoryServer server = certificate.getServer();
        if (server != null) {
            alertDispatcher.dispatch(CertificateAlert.from(
                    OwnerType.SERVER,
                    server.getId(),
                    server.getCommonName() == null ? server.getDn() : server.getCommonName(),
                    server.getDn(),
                    // Who a sweep would have named: the published contacts and the ones added here.
                    DirectoryPersistenceService.contactsFor(server, contactRepository),
                    certificate,
                    evaluator.severityFor(status, daysUntilExpiry),
                    daysUntilExpiry,
                    now));
            return 1;
        }
        return 0;
    }

    /**
     * The entity roll-up columns are what the tables filter on, so they move too. The owners
     * are read with their certificates in one query per kind, not one per owner: a page on
     * which a CA's whole issuance batch crosses a threshold has as many owners as it has rows.
     */
    private void refreshOwnerSummaries(List<Long> changedCertificateIds) {
        if (changedCertificateIds.isEmpty()) {
            return;
        }
        List<Long> userIds = certificateRepository.findUserIdsByCertificateIds(changedCertificateIds);
        if (!userIds.isEmpty()) {
            List<DirectoryUser> users = entityManager.createQuery(
                            "select distinct u from DirectoryUser u left join fetch u.certificates where u.id in :ids",
                            DirectoryUser.class)
                    .setParameter("ids", userIds)
                    .getResultList();
            users.forEach(DirectoryUser::refreshCertificateSummary);
            userRepository.saveAll(users);
        }
        List<Long> serverIds = certificateRepository.findServerIdsByCertificateIds(changedCertificateIds);
        if (!serverIds.isEmpty()) {
            List<DirectoryServer> owners = entityManager.createQuery(
                            "select distinct s from DirectoryServer s left join fetch s.certificates where s.id in :ids",
                            DirectoryServer.class)
                    .setParameter("ids", serverIds)
                    .getResultList();
            owners.forEach(DirectoryServer::refreshCertificateSummary);
            serverRepository.saveAll(owners);
        }
    }

    private String nameOf(DirectoryUser user) {
        if (user.getDisplayName() != null) {
            return user.getDisplayName();
        }
        return user.getCommonName() == null ? user.getDn() : user.getCommonName();
    }

    /** @param lastId highest id examined, the cursor for the next page */
    public record RefreshPage(int examined, int alerts, long lastId) {}
}
