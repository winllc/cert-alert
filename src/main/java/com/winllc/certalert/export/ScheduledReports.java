package com.winllc.certalert.export;

import com.winllc.certalert.audit.AuditContext;
import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.security.DirectoryPrincipal;
import com.winllc.certalert.security.DirectoryPrincipalResolver;
import com.winllc.certalert.security.DirectoryStanding;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import com.winllc.certalert.audit.AuditRecord;
import com.winllc.certalert.cluster.JobLocks;
import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.EmailAddresses;
import com.winllc.certalert.domain.OutboundEmail;
import com.winllc.certalert.inventory.CertificateFilters;
import com.winllc.certalert.inventory.CertificateInventory;
import com.winllc.certalert.service.MailOutbox;
import com.winllc.certalert.service.ResourceNotFoundException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Scheduled reports: an administrator's standing request to email the certificate inventory,
 * narrowed by a saved filter, as CSV or Excel.
 *
 * <p>Looked at every few minutes, on every replica, under the database lock every scheduled job
 * takes (ShedLock, see {@link JobLocks}), so one replica sends each report once. Each send,
 * scheduled or by hand, also holds a lock of the report's own: a "Send now" pressed twice, or
 * while the schedule is sending the same report, sends it once. A report that
 * is due is built from a database cursor - at most {@code cert-alert.exports.report-max-rows}
 * rows, the email saying so when there were more - and queued through the mail outbox, which
 * sends it after the commit and retries it while the mail server is down. Each send is audited
 * as {@code report.sent}, with its recipients and row count; creating and deleting one too.
 *
 * <p>Administrators only: a report goes to addresses somebody types, so it is a way to send
 * the inventory out of the building. So {@code cert-alert.exports.report-recipient-domains}
 * is required - nothing can be scheduled or sent until it names the organisation's own - and
 * every run checks again that its owner is still an administrator in the live directory
 * (not deleted, disabled or locked; a single sign-on provider's groups do not count) and that
 * every recipient is still inside those domains. A run that fails a check sends nothing and
 * says why on the page and in the audit trail.
 */
@Service
@EnableScheduling
public class ScheduledReports {

    private static final Logger log = LoggerFactory.getLogger(ScheduledReports.class);

    static final String LOCK = "scheduled-reports";

    /** The largest attachment sent; a mail server's own limit is usually 10-25 MB. */
    static final int MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024;

    private final ScheduledReportRepository reports;
    private final CertificateExport export;
    private final CertificateInventory inventory;
    private final MailOutbox outbox;
    private final NotificationProperties notifications;
    private final ExportProperties properties;
    private final JobLocks locks;
    private final AuditLog audit;
    private final DirectoryStanding standing;
    private final Clock clock;
    private final TransactionTemplate independent;

    public ScheduledReports(
            ScheduledReportRepository reports,
            CertificateExport export,
            CertificateInventory inventory,
            MailOutbox outbox,
            NotificationProperties notifications,
            ExportProperties properties,
            JobLocks locks,
            AuditLog audit,
            DirectoryStanding standing,
            Clock clock,
            PlatformTransactionManager transactions) {
        this.reports = reports;
        this.export = export;
        this.inventory = inventory;
        this.outbox = outbox;
        this.notifications = notifications;
        this.properties = properties;
        this.locks = locks;
        this.audit = audit;
        this.standing = standing;
        this.clock = clock;
        this.independent = new TransactionTemplate(transactions);
        this.independent.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRES_NEW);
    }

    public record Request(
            String name,
            String query,
            String format,
            List<String> recipients,
            ScheduledReport.Frequency frequency,
            Integer dayOfWeek,
            Integer dayOfMonth,
            Integer hourUtc) {}

    @Transactional
    public ScheduledReport create(Request request, Authentication creator) {
        requireRecipientDomains();
        if (!(creator.getPrincipal() instanceof DirectoryPrincipal principal) || principal.getDirectoryDn() == null) {
            throw new AccessDeniedException("Scheduled reports are made by a person the directory holds");
        }
        String refusal = ownerRefusal(principal.getDirectoryDn());
        if (refusal != null) {
            throw new AccessDeniedException("You cannot schedule a report: " + refusal);
        }
        String owner = AuditContext.actorOf(creator).id();
        String name = request.name() == null ? "" : request.name().trim();
        if (name.isEmpty() || name.length() > 120) {
            throw new IllegalArgumentException("Give the report a name of up to 120 characters");
        }
        String query = CertificateFilters.normalise(request.query());
        CertificateFilters.parse(query);
        CertificateExport.Format format = CertificateExport.Format.of(request.format());
        List<String> recipients = recipients(request.recipients());
        ScheduledReport.Frequency frequency = request.frequency() == null ? ScheduledReport.Frequency.WEEKLY : request.frequency();
        int hour = request.hourUtc() == null ? 6 : request.hourUtc();
        if (hour < 0 || hour > 23) {
            throw new IllegalArgumentException("The hour is 0 to 23, UTC");
        }
        Integer dayOfWeek = null;
        Integer dayOfMonth = null;
        if (frequency == ScheduledReport.Frequency.WEEKLY) {
            dayOfWeek = request.dayOfWeek() == null ? 1 : request.dayOfWeek();
            if (dayOfWeek < 1 || dayOfWeek > 7) {
                throw new IllegalArgumentException("The day of the week is 1 (Monday) to 7 (Sunday)");
            }
        } else if (frequency == ScheduledReport.Frequency.MONTHLY) {
            dayOfMonth = request.dayOfMonth() == null ? 1 : request.dayOfMonth();
            if (dayOfMonth < 1 || dayOfMonth > 28) {
                throw new IllegalArgumentException("The day of the month is 1 to 28");
            }
        }
        if (reports.countByOwner(owner) >= properties.getMaxReportsPerUser()) {
            throw new IllegalArgumentException("You have " + properties.getMaxReportsPerUser() + " scheduled reports; delete one first");
        }
        ScheduledReport report = reports.save(new ScheduledReport(
                owner, principal.getDirectoryDn(), name, query, format, recipients, frequency, dayOfWeek, dayOfMonth, hour, Instant.now(clock)));
        audit.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "report.created")
                .severity(AuditRecord.Severity.NOTICE)
                .target("scheduled-report", String.valueOf(report.getId()), name)
                .detail("recipients", String.join(",", recipients))
                .detail("format", format.extension())
                .detail("frequency", frequency.name())
                .detail("filter", query));
        return report;
    }

    @Transactional
    public void delete(Long id) {
        ScheduledReport report = find(id);
        reports.delete(report);
        audit.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "report.deleted")
                .severity(AuditRecord.Severity.NOTICE)
                .target("scheduled-report", String.valueOf(id), report.getName()));
    }

    @Transactional
    public ScheduledReport enable(Long id, boolean enabled) {
        ScheduledReport report = find(id);
        report.enabled(enabled, Instant.now(clock));
        return report;
    }

    @Transactional(readOnly = true)
    public List<ScheduledReport> list() {
        return reports.findAllByOrderByNameAsc();
    }

    @Transactional(readOnly = true)
    public ScheduledReport find(Long id) {
        return reports.findById(id).orElseThrow(() -> new ResourceNotFoundException("No scheduled report " + id));
    }

    @Scheduled(fixedDelayString = "${cert-alert.exports.report-poll-interval:PT5M}", initialDelayString = "PT1M")
    public void poll() {
        try {
            locks.runScheduled(LOCK, this::runDue);
        } catch (RuntimeException e) {
            log.error("Sending the scheduled reports failed; they are tried again on the next pass", e);
        }
    }

    /**
     * The lock one report's send holds. Not {@link #LOCK}: a scheduled pass keeps that for
     * {@code scheduled-lock-at-least-for} after it starts, ten minutes by default, and a "Send
     * now" waiting on it would be refused nearly every time.
     */
    public static String lockFor(Long id) {
        return "scheduled-report-" + id;
    }

    /**
     * Sends every report that is due, and says how many went. One being sent by hand at the
     * moment is passed over; that send moves its schedule on, and it is looked at again only
     * once it is due again.
     */
    public int runDue() {
        int sent = 0;
        Instant now = Instant.now(clock);
        for (ScheduledReport due : reports.findByEnabledTrueAndNextRunAtLessThanEqualOrderByNextRunAtAsc(now)) {
            Long id = due.getId();
            // Read again under the lock: a "Send now" that finished since the list was read
            // has already sent it and moved its schedule on.
            boolean went = locks.runExclusively(lockFor(id), () -> stillDue(id, now) && send(id)).orElse(false);
            if (went) {
                sent++;
            }
        }
        return sent;
    }

    private boolean stillDue(Long id, Instant now) {
        return reports.findById(id)
                .map(report -> report.isEnabled() && report.getNextRunAt() != null && !report.getNextRunAt().isAfter(now))
                .orElse(false);
    }

    /** Builds one report's file and queues its email; the schedule moves on whether or not it worked. */
    public boolean send(Long id) {
        ScheduledReport report = find(id);
        Instant now = Instant.now(clock);
        CertificateFilters.Parsed parsed;
        long rows = 0;
        try {
            // On whose authority, and to whom: checked at every run, not just when it was
            // scheduled. Its owner still an administrator in the live directory, and every
            // recipient still inside the domains reports may go to.
            requireRecipientDomains();
            String refusal = ownerRefusal(report.getOwnerDn());
            if (refusal != null) {
                throw new IllegalStateException("Not sent: " + refusal);
            }
            for (String recipient : report.getRecipients()) {
                if (!allowedDomain(recipient)) {
                    throw new IllegalStateException("Not sent: " + recipient
                            + " is outside cert-alert.exports.report-recipient-domains");
                }
            }
            parsed = CertificateFilters.parse(report.getQuery());
            long matching = inventory.count(parsed.filter());
            long limit = Math.min(matching, properties.getReportMaxRows());
            ByteArrayOutputStream file = new ByteArrayOutputStream();
            rows = export.write(parsed.filter(), CertificateInventory.sort(parsed.sort()), report.getFormat(), limit,
                    "scheduled report \"" + report.getName() + "\"", new BoundedStream(file, MAX_ATTACHMENT_BYTES));
            // The classification marking, where there is one, is put on by the outbox, as on
            // every message.
            String subject = notifications.getEmail().getSubjectPrefix()
                    + report.getName() + " - " + rows + " certificate" + (rows == 1 ? "" : "s");
            StringBuilder body = new StringBuilder();
            body.append("The CertAlert report \"").append(report.getName()).append("\" is attached: ")
                    .append(rows).append(" certificate").append(rows == 1 ? "" : "s").append(", as of ").append(now).append(".\n");
            if (matching > rows) {
                body.append("\n").append(matching).append(" matched; the file holds the first ").append(rows)
                        .append(" (cert-alert.exports.report-max-rows). Narrow the filter or download the rest.\n");
            }
            body.append("\nFilters: ").append(report.getQuery().isBlank() ? "none" : report.getQuery()).append('\n');
            body.append("\nThis report is scheduled ").append(report.getFrequency().name().toLowerCase(Locale.ROOT))
                    .append(" by an administrator of CertAlert; ask them to change or stop it.\n");
            long written = rows;
            OutboundEmail message = new OutboundEmail(OutboundEmail.Kind.REPORT, notifications.getEmail().getFrom(),
                    report.getRecipients(), subject, body.toString(), null, "report:" + report.getId(), null, now)
                    .attach(export.fileName(report.getFormat()), report.getFormat().contentType(), file.toByteArray());
            independent.executeWithoutResult(status -> {
                outbox.queue(message);
                reports.findById(id).ifPresent(row -> row.ran(now, written, null));
                audit.record(AuditRecord.of(AuditRecord.Category.DATA, "report.sent")
                        .actor(AuditRecord.Actor.system("scheduler"))
                        .target("scheduled-report", String.valueOf(id), report.getName())
                        .detail("recipients", String.join(",", report.getRecipients()))
                        .detail("format", report.getFormat().extension())
                        .detail("count", written)
                        .detail("matching", matching));
            });
            return true;
        } catch (IOException | RuntimeException e) {
            String error = e instanceof BoundedStream.TooLargeException
                    ? "The file came to more than " + (MAX_ATTACHMENT_BYTES / (1024 * 1024)) + " MB; narrow the filter"
                    : (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            log.warn("The scheduled report {} could not be sent: {}", id, error.replaceAll("[\\r\\n]", " "));
            long written = rows;
            independent.executeWithoutResult(status -> reports.findById(id).ifPresent(row -> row.ran(now, written, error)));
            audit.recordQuietly(AuditRecord.of(AuditRecord.Category.DATA, "report.sent")
                    .actor(AuditRecord.Actor.system("scheduler"))
                    .outcome(AuditRecord.Outcome.FAILURE)
                    .target("scheduled-report", String.valueOf(id), report.getName())
                    .reason(error));
            return false;
        }
    }

    /** Reports go nowhere until the domains they may go to are named. */
    private void requireRecipientDomains() {
        List<String> domains = properties.getReportRecipientDomains();
        if (domains == null || domains.stream().allMatch(d -> d == null || d.isBlank())) {
            throw new IllegalArgumentException("Scheduled reports are off until cert-alert.exports.report-recipient-domains "
                    + "names the domains they may be sent to");
        }
    }

    /** Why this person may not (or no longer) send the inventory out, or null where they may. */
    private String ownerRefusal(String dn) {
        if (dn == null) {
            return "it has no owner in the directory";
        }
        DirectoryStanding.Standing owner = standing.of(dn, java.time.Duration.ZERO);
        if (!owner.active()) {
            return "its owner's directory entry: " + owner.reason();
        }
        if (!owner.roles().contains(DirectoryPrincipalResolver.ROLE_ADMIN)) {
            return "its owner is no longer an administrator in the directory";
        }
        return null;
    }

    private List<String> recipients(List<String> given) {
        Set<String> addresses = new LinkedHashSet<>();
        for (String value : given == null ? List.<String>of() : given) {
            for (String part : value.split("[,;\\s]+")) {
                if (part.isBlank()) {
                    continue;
                }
                String address = part.trim().toLowerCase(Locale.ROOT);
                if (address.length() > ScheduledReport.MAX_ADDRESS_LENGTH) {
                    throw new IllegalArgumentException(
                            "An email address is at most " + ScheduledReport.MAX_ADDRESS_LENGTH + " characters");
                }
                if (!EmailAddresses.isAddress(address)) {
                    throw new IllegalArgumentException("'" + part + "' is not an email address");
                }
                if (!allowedDomain(address)) {
                    throw new IllegalArgumentException("Reports may only be sent to "
                            + String.join(", ", properties.getReportRecipientDomains()) + " (cert-alert.exports.report-recipient-domains)");
                }
                addresses.add(address);
            }
        }
        if (addresses.isEmpty() || addresses.size() > 20) {
            throw new IllegalArgumentException("Send a report to between 1 and 20 addresses");
        }
        // Kept joined, in a column of 2,000 characters, which twenty long addresses overflow.
        if (String.join(",", addresses).length() > ScheduledReport.MAX_RECIPIENTS_LENGTH) {
            throw new IllegalArgumentException("The addresses come to more than " + ScheduledReport.MAX_RECIPIENTS_LENGTH
                    + " characters together; send the report to fewer, or to a list");
        }
        return new ArrayList<>(addresses);
    }

    private boolean allowedDomain(String address) {
        List<String> domains = properties.getReportRecipientDomains();
        if (domains == null || domains.isEmpty()) {
            return false;
        }
        String domain = address.substring(address.lastIndexOf('@') + 1);
        for (String allowed : domains) {
            String value = allowed.trim().toLowerCase(Locale.ROOT);
            if (value.startsWith("*.") ? domain.endsWith(value.substring(1)) : domain.equals(value)) {
                return true;
            }
        }
        return false;
    }

    /** An output that refuses to grow past a limit, so a report cannot fill the heap. */
    static final class BoundedStream extends java.io.OutputStream {

        static final class TooLargeException extends IOException {
            TooLargeException() {
                super("too large");
            }
        }

        private final ByteArrayOutputStream out;
        private final int limit;

        BoundedStream(ByteArrayOutputStream out, int limit) {
            this.out = out;
            this.limit = limit;
        }

        @Override
        public void write(int b) throws IOException {
            if (out.size() + 1 > limit) {
                throw new TooLargeException();
            }
            out.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (out.size() + len > limit) {
                throw new TooLargeException();
            }
            out.write(b, off, len);
        }
    }
}
