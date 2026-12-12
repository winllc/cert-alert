package com.winllc.certalert.service;

import com.winllc.certalert.config.CredentialProperties;
import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryEntry;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.KeyUsage;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.repository.CachedCertificateRepository;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Round-ups that are never sent: what an email template is previewed and checked against.
 *
 * <p>Two kinds. A sample, made up, which takes every branch the packaged templates have - a
 * pair and a single certificate, one expired and one not, a reader with a name and one
 * without - so a template that breaks on any of them is refused when it is saved rather
 * than on the night. And a real entry from the directory, built the way the round-up builds
 * it - the same certificates, chosen by the same {@link DigestSelection} - so somebody can
 * see their wording against their own data, and what they see is what would be sent.
 */
@Component
public class DigestPreviews {

    private static final AuditEvent.SubjectRef ALICE = new AuditEvent.SubjectRef(
            OwnerType.USER, 1L, "uid=alice,ou=people,dc=example,dc=gov", "Alice Archer");
    private static final AuditEvent.SubjectRef WWW = new AuditEvent.SubjectRef(
            OwnerType.SERVER, 2L, "cn=www.example.gov,ou=servers,dc=example,dc=gov", "www.example.gov");
    private static final AuditEvent.SubjectRef MAIL = new AuditEvent.SubjectRef(
            OwnerType.SERVER, 3L, "cn=mail.example.gov,ou=servers,dc=example,dc=gov", "mail.example.gov");

    /** How many of an entry's certificates a preview shows when none is due yet. */
    private static final int SOONEST = 5;

    private final DirectoryUserRepository users;
    private final DirectoryServerRepository servers;
    private final CachedCertificateRepository certificates;
    private final NotificationRecipients recipients;
    private final NotificationSettingsService settings;
    private final CredentialProperties credentials;
    private final NotificationProperties notifications;
    private final Clock clock;

    public DigestPreviews(
            DirectoryUserRepository users,
            DirectoryServerRepository servers,
            CachedCertificateRepository certificates,
            NotificationRecipients recipients,
            NotificationSettingsService settings,
            CredentialProperties credentials,
            NotificationProperties notifications,
            Clock clock) {
        this.users = users;
        this.servers = servers;
        this.certificates = certificates;
        this.recipients = recipients;
        this.settings = settings;
        this.credentials = credentials;
        this.notifications = notifications;
        this.clock = clock;
    }

    /** A made-up round-up of this kind, addressed to somebody by name or (null) not. */
    public static ExpiryDigest sample(OwnerType type, String recipientName, Instant now) {
        List<ExpiryDigest.Entry> entries = new ArrayList<>();
        if (type == OwnerType.USER) {
            Instant issued = now.minus(Duration.ofDays(360));
            CachedCertificate signing = certificate("1A2B", "CN=Alice Archer,OU=People,O=Example",
                    issued, now.plus(Duration.ofDays(5)), KeyUsage.DIGITAL_SIGNATURE);
            CachedCertificate encryption = certificate("1A2C", "CN=Alice Archer,OU=People,O=Example",
                    issued, now.plus(Duration.ofDays(5)), KeyUsage.KEY_ENCIPHERMENT);
            CachedCertificate older = certificate("0F31", "CN=Alice Archer (code signing),OU=People,O=Example",
                    now.minus(Duration.ofDays(368)), now.minus(Duration.ofDays(3)), KeyUsage.DIGITAL_SIGNATURE);
            for (Credential credential : Credential.group(List.of(older, signing, encryption), Duration.ofDays(7))) {
                entries.add(ExpiryDigest.Entry.of(credential, ALICE, OwnerType.USER, now));
            }
        } else {
            CachedCertificate www = certificate("7C01", "CN=www.example.gov",
                    now.minus(Duration.ofDays(400)), now.minus(Duration.ofDays(2)), null);
            CachedCertificate mail = certificate("7C02", "CN=mail.example.gov",
                    now.minus(Duration.ofDays(350)), now.plus(Duration.ofDays(12)), null);
            entries.add(ExpiryDigest.Entry.of(single(www), WWW, OwnerType.SERVER, now));
            entries.add(ExpiryDigest.Entry.of(single(mail), MAIL, OwnerType.SERVER, now));
        }
        return ExpiryDigest.split(recipientName, entries).getFirst();
    }

    /** Every sample of a kind: with a name to greet, and without one. */
    public static List<ExpiryDigest> samples(OwnerType type, Instant now) {
        return List.of(sample(type, "Alice Archer", now), sample(type, null, now));
    }

    /**
     * The round-up one directory entry's certificates make, addressed as the round-up would
     * address it - or, where nothing of theirs is due, their certificates expiring soonest,
     * as though they were, and a note saying so.
     *
     * <p>Due as the round-up decides it: not what has been renewed, not what a server holds
     * beside the certificate it stands on, and nothing expired before the look-back, or at
     * all where expired certificates are left out. Showing every certificate up to the
     * horizon put in front of somebody a message the round-up would never send.
     *
     * @return empty where there is no such entry, or it holds no certificates at all
     */
    @Transactional(readOnly = true)
    public Optional<ForEntry> forEntry(OwnerType type, long id) {
        Instant now = Instant.now(clock);
        int leadDays = settings.leadDays();
        AuditEvent.SubjectRef subject;
        DirectoryEntry owner;
        List<CachedCertificate> held;
        List<NotificationRecipients.Recipient> to;
        // Read once, so the recipients and the reason given for there being none agree.
        AllowedBaseDnService.Scope scope = recipients.scope();
        if (type == OwnerType.USER) {
            Optional<DirectoryUser> user = users.findById(id);
            if (user.isEmpty()) {
                return Optional.empty();
            }
            subject = AuditEvent.SubjectRef.of(user.get());
            owner = user.get();
            held = certificates.findForUsers(List.of(id));
            to = recipients.forUser(id, scope);
        } else {
            Optional<DirectoryServer> server = servers.findById(id);
            if (server.isEmpty()) {
                return Optional.empty();
            }
            subject = AuditEvent.SubjectRef.of(server.get());
            owner = server.get();
            held = certificates.findForServers(List.of(id));
            to = recipients.forServers(List.of(id), scope).getOrDefault(id, List.of());
        }
        if (held.isEmpty()) {
            return Optional.empty();
        }

        List<CachedCertificate> sorted = held.stream()
                .filter(certificate -> certificate.getNotAfter() != null)
                .sorted(Comparator.comparing(CachedCertificate::getNotAfter))
                .toList();
        Instant horizon = now.plus(Duration.ofDays(leadDays));
        List<CachedCertificate> due = DigestSelection.dueFor(owner, now, horizon, notifications.getDigest());
        String note = null;
        if (due.isEmpty()) {
            due = sorted.stream().limit(SOONEST).toList();
            note = "Today's round-up would not write about them: nothing they still depend on, and have not "
                    + "renewed, expires in the next " + leadDays + " day(s)" + lapsedWithin(notifications.getDigest())
                    + ". These are the ones expiring soonest, shown as though they were due.";
        }
        if (due.isEmpty()) {
            return Optional.empty();
        }
        NotificationRecipients.Recipient recipient = to.isEmpty() ? null : to.getFirst();
        if (!scope.allows(subject.dn())) {
            // Nobody to tell, and not for want of an address: say which, or somebody goes
            // looking in the directory for a contact that is already there.
            note = (note == null ? "" : note + " ") + (scope.isEmpty()
                    ? "No allowed base DNs are set, so the round-up tells nobody about anything, this included."
                    : subject.name() + " is not under any of the allowed base DNs, so the round-up tells nobody "
                            + "about it.");
        } else if (recipient == null || recipient.address() == null || recipient.address().isBlank()) {
            note = (note == null ? "" : note + " ")
                    + "The directory publishes no address to write to about them, so nothing would be sent.";
        }
        List<ExpiryDigest.Entry> entries = new ArrayList<>();
        for (Credential credential : Credential.group(due, credentials.getPairWindow())) {
            entries.add(ExpiryDigest.Entry.of(credential, subject, type, now));
        }
        String address = recipient == null ? null : recipient.address();
        String greeting = recipient == null ? null : greeting(recipient);
        return Optional.of(new ForEntry(address, subject.name(), ExpiryDigest.split(greeting, entries).getFirst(), note));
    }

    /**
     * A real entry's round-up.
     *
     * @param address where it would go, or null where the directory publishes nowhere
     * @param entryName the person or server it is about
     * @param note anything about it the preview should say, or null
     */
    public record ForEntry(String address, String entryName, ExpiryDigest digest, String note) {}

    /** The other half of what the round-up reports, as the note says it: what has expired, and since when. */
    private static String lapsedWithin(NotificationProperties.Digest digest) {
        if (!digest.isIncludeExpired()) {
            return "";
        }
        Duration lookBack = digest.getExpiredLookBack();
        return lookBack == null || lookBack.isZero() || lookBack.isNegative()
                ? " or has expired"
                : " or has expired in the last " + lookBack.toDays() + " day(s)";
    }

    /** As {@link NotificationMailer} greets: not by a name that is only the address again. */
    private static String greeting(NotificationRecipients.Recipient recipient) {
        String name = recipient.name();
        if (name == null || name.isBlank() || name.equalsIgnoreCase(recipient.address())) {
            return null;
        }
        return name;
    }

    private static Credential single(CachedCertificate certificate) {
        return Credential.group(List.of(certificate), Duration.ZERO).getFirst();
    }

    private static CachedCertificate certificate(
            String serial, String subject, Instant notBefore, Instant notAfter, KeyUsage usage) {
        CachedCertificate certificate = new CachedCertificate(
                "sample-" + serial, serial, subject, "CN=Example Issuing CA,O=Example", notBefore, notAfter,
                "SHA256withRSA", "SHA-256", "RSA", 2048, null, notBefore);
        if (usage != null) {
            certificate.describeKeyUsage(Set.of(usage));
        }
        return certificate;
    }
}
