package com.winllc.certalert.service;

import com.winllc.certalert.LogSafe;
import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.ProbeFinding;
import com.winllc.certalert.net.AddressRange;
import com.winllc.certalert.net.OutboundAddressPolicy;
import com.winllc.certalert.repository.DirectoryServerRepository;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Asks a server what certificate it is actually serving, and compares the answer with what
 * the directory publishes for it.
 *
 * <p>Those are two different facts, and the gap between them is the one this application
 * could not otherwise see. Everything else here reads the directory: the directory records
 * what was <em>issued</em>. Whether the new certificate was ever installed is known only to
 * the endpoint, and a renewal that was recorded and never deployed reads as perfectly
 * healthy on every page until the day the old one expires.
 *
 * <p>Nothing is stored. It is a question asked at a moment about a thing that changes when
 * somebody restarts a service, and an answer from last Tuesday would be worse than no
 * answer. The audit trail records that it was asked, and by whom.
 */
@Service
public class ServerProbeService {

    private static final Logger log = LoggerFactory.getLogger(ServerProbeService.class);

    /** The subject alternative name types: dNSName and iPAddress (RFC 5280). */
    private static final int DNS_NAME = 2;

    private static final int IP_ADDRESS = 7;

    private final DirectoryServerRepository servers;
    private final TlsEndpointProbe probe;
    private final AuditService audit;
    private final ProbeProperties properties;
    private final Clock clock;
    private final List<AddressRange> refused;

    public ServerProbeService(
            DirectoryServerRepository servers,
            TlsEndpointProbe probe,
            AuditService audit,
            ProbeProperties properties,
            Clock clock) {
        this.servers = servers;
        this.probe = probe;
        this.audit = audit;
        this.properties = properties;
        this.clock = clock;
        this.refused = properties.getRefusedNetworks().stream()
                .filter(range -> range != null && !range.isBlank())
                .map(String::trim)
                .map(AddressRange::parse)
                .toList();
        this.running = new Semaphore(Math.max(1, properties.getConcurrent()));
    }

    /** Probes under way on this replica, bounded by {@code cert-alert.probe.concurrent}. */
    private final Semaphore running;

    /** When each server was last probed here, for {@code cert-alert.probe.cooldown}. */
    private final java.util.Map<Long, Instant> lastProbed = new ConcurrentHashMap<>();

    /** What the endpoint presented, and what is wrong with it. */
    public record Result(
            String host,
            int port,
            boolean reachable,
            String error,
            String protocol,
            String cipherSuite,
            Long elapsedMillis,
            Presented presented,
            List<String> chain,
            Expected expected,
            Set<ProbeFinding> findings,
            Instant checkedAt) {

        /** Whether anything found needs doing something about. */
        public boolean hasProblem() {
            return findings.stream().anyMatch(ProbeFinding::isProblem);
        }
    }

    /** The leaf certificate the endpoint sent. */
    public record Presented(
            String subjectDn,
            String issuerDn,
            String serialNumber,
            Instant notBefore,
            Instant notAfter,
            String sha256Fingerprint,
            String signatureAlgorithm,
            String keyAlgorithm,
            List<String> subjectAlternativeNames) {}

    /** The certificate the directory says it should be serving, where it publishes one. */
    public record Expected(String serialNumber, Instant notBefore, Instant notAfter, String sha256Fingerprint) {}

    /**
     * Probes one server.
     *
     * @param port the port to ask on, or null for the one its URL names
     * @param actor who asked, for the audit trail
     * @throws ProbeUnavailableException if probing is switched off, the entry says nothing
     *     about where the server is, or the server was probed within the cooldown
     * @throws RejectedExecutionException where as many probes as may run at once already are
     */
    // No transaction around the whole: the handshake can take ten seconds and more, and a
    // pooled database connection held for it is one nobody else can have. The server (with
    // its certificates) is read in a short one, and the audit record written in another.
    public Result probe(Long serverId, Integer port, String actor) {
        if (!properties.isEnabled()) {
            throw new ProbeUnavailableException(
                    "Probing unavailable", "Endpoint probing is switched off for this deployment");
        }
        DirectoryServer server = servers.findWithCertificatesById(serverId)
                .orElseThrow(() -> ResourceNotFoundException.server(serverId));
        EndpointAddress address = EndpointAddress.of(server, port, properties.getDefaultPort())
                .orElseThrow(() -> new ProbeUnavailableException(
                        "Nowhere to probe",
                        "This entry publishes neither a serverURL nor an icServerAddress, so there is "
                                + "no address to connect to"));

        Instant now = Instant.now(clock);
        claimCooldown(serverId, now);
        if (!running.tryAcquire()) {
            lastProbed.remove(serverId, now);
            throw new RejectedExecutionException(
                    "As many endpoint probes as may run at once are running now; try again in a minute");
        }
        try {
            return probe(server, address, actor, now);
        } finally {
            running.release();
        }
    }

    /**
     * Claims this server's turn, or refuses: once per cooldown per server, whatever the port.
     * Atomic, so that clicks arriving together cannot all find the server unclaimed.
     */
    private void claimCooldown(Long serverId, Instant now) {
        java.time.Duration cooldown = properties.getCooldown();
        if (cooldown.isZero() || cooldown.isNegative()) {
            return;
        }
        if (lastProbed.size() > 10_000) {
            lastProbed.values().removeIf(at -> !at.plus(cooldown).isAfter(now));
        }
        Instant[] refusedSince = new Instant[1];
        lastProbed.compute(serverId, (id, last) -> {
            if (last != null && last.plus(cooldown).isAfter(now)) {
                refusedSince[0] = last;
                return last;
            }
            return now;
        });
        if (refusedSince[0] != null) {
            Instant ready = refusedSince[0].plus(cooldown);
            throw new ProbeUnavailableException("Probed moments ago",
                    "This server was probed at %s; it can be probed again in %d seconds"
                            .formatted(refusedSince[0], Math.max(1, java.time.Duration.between(now, ready).toSeconds())));
        }
    }

    private Result probe(DirectoryServer server, EndpointAddress address, String actor, Instant now) {
        Optional<CachedCertificate> latest = CertificateIssuance.mostRecentlyIssued(server.getCertificates());
        Expected expected = latest.map(certificate -> new Expected(
                        certificate.getSerialNumber(),
                        certificate.getNotBefore(),
                        certificate.getNotAfter(),
                        certificate.getSha256Fingerprint()))
                .orElse(null);

        Result result;
        try {
            // Resolved once, checked, and connected to as checked: a name looked up again to
            // connect could answer differently the second time.
            InetAddress checked = resolveAndCheck(address.host());
            TlsEndpointProbe.Handshake handshake = probe.probe(checked, address.host(), address.port());
            result = describe(address, handshake, server.getCertificates(), latest.orElse(null), expected, now);
        } catch (EndpointProbeException e) {
            // The host and the DN are the directory's, and the failure names the host: one line
            // each, so an entry cannot write log lines of its own (OUT-6).
            log.info("Probe of {} for '{}' failed: {}",
                    LogSafe.oneLine(address), LogSafe.oneLine(server.getDn()), LogSafe.oneLine(e.getMessage()));
            result = new Result(
                    address.host(), address.port(), false, e.getMessage(),
                    null, null, null, null, List.of(), expected, Set.of(), now);
        }

        audit.record(AuditEvent.about(AuditEvent.SubjectRef.of(server), AuditAction.ENDPOINT_PROBED, summary(result), now)
                .by(actor)
                .forCertificate(result.presented() == null ? null : result.presented().sha256Fingerprint()));
        return result;
    }

    /**
     * The first address the name resolves to, once every one of them has been checked: against
     * {@code cert-alert.probe.refused-networks}, and against the addresses no outbound
     * connection here goes to, whatever that list says (OUT-8).
     */
    private InetAddress resolveAndCheck(String host) {
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw new EndpointProbeException("'%s' does not resolve".formatted(host), e);
        }
        for (InetAddress resolved : addresses) {
            String refusal = OutboundAddressPolicy.refusal(resolved, refused, "cert-alert.probe.refused-networks");
            if (refusal != null) {
                throw new EndpointProbeException(
                        "%s resolves to %s, %s".formatted(host, resolved.getHostAddress(), refusal));
            }
        }
        return addresses[0];
    }

    /** The port the page offers before anybody changes it. */
    public int defaultPortFor(DirectoryServer server) {
        return EndpointAddress.defaultPortFor(server, properties.getDefaultPort());
    }

    // -------------------------------------------------------------------------------------
    // Reading the answer
    // -------------------------------------------------------------------------------------

    private Result describe(
            EndpointAddress address,
            TlsEndpointProbe.Handshake handshake,
            Collection<CachedCertificate> cached,
            CachedCertificate latest,
            Expected expected,
            Instant now) {

        X509Certificate leaf = handshake.leaf();
        String fingerprint = fingerprintOf(leaf);
        List<String> names = dnsNames(leaf);

        Set<ProbeFinding> findings = EnumSet.noneOf(ProbeFinding.class);
        findings.addAll(comparison(fingerprint, cached, latest));

        if (leaf.getNotAfter().toInstant().isBefore(now)) {
            findings.add(ProbeFinding.EXPIRED);
        }
        if (leaf.getNotBefore().toInstant().isAfter(now)) {
            findings.add(ProbeFinding.NOT_YET_VALID);
        }
        if (!hostMatches(address.host(), leaf)) {
            findings.add(ProbeFinding.NAME_MISMATCH);
        }
        boolean selfSigned = leaf.getSubjectX500Principal().equals(leaf.getIssuerX500Principal());
        if (selfSigned) {
            findings.add(ProbeFinding.SELF_SIGNED);
        } else if (handshake.chain().size() == 1) {
            // A self-signed certificate has no intermediates to send and is not missing any.
            findings.add(ProbeFinding.NO_INTERMEDIATES);
        }

        return new Result(
                address.host(),
                address.port(),
                true,
                null,
                handshake.protocol(),
                handshake.cipherSuite(),
                handshake.elapsed().toMillis(),
                new Presented(
                        leaf.getSubjectX500Principal().getName(),
                        leaf.getIssuerX500Principal().getName(),
                        leaf.getSerialNumber().toString(16),
                        leaf.getNotBefore().toInstant(),
                        leaf.getNotAfter().toInstant(),
                        fingerprint,
                        leaf.getSigAlgName(),
                        leaf.getPublicKey().getAlgorithm(),
                        names),
                handshake.chain().stream()
                        .map(certificate -> certificate.getSubjectX500Principal().getName())
                        .toList(),
                expected,
                findings,
                now);
    }

    /**
     * The question the probe exists to answer: is this the certificate the directory says
     * it should be serving?
     */
    private static Set<ProbeFinding> comparison(
            String fingerprint, Collection<CachedCertificate> cached, CachedCertificate latest) {

        if (latest == null) {
            return EnumSet.of(ProbeFinding.NOTHING_PUBLISHED);
        }
        if (fingerprint.equalsIgnoreCase(latest.getSha256Fingerprint())) {
            return EnumSet.of(ProbeFinding.SERVING_CURRENT);
        }
        boolean published = cached.stream()
                .anyMatch(certificate -> fingerprint.equalsIgnoreCase(certificate.getSha256Fingerprint()));
        // Published but not the newest: the renewal is in the directory and not on the
        // server, which is the failure this whole feature is for.
        return EnumSet.of(published ? ProbeFinding.SERVING_SUPERSEDED : ProbeFinding.NOT_PUBLISHED);
    }

    /**
     * Whether the certificate is good for the name that was asked for.
     *
     * <p>Subject alternative names decide it, with the common name as the fallback for a
     * certificate old enough not to carry any. A wildcard covers one label and not a dot,
     * so {@code *.example.gov} is good for {@code web01.example.gov} and not for
     * {@code web01.eu.example.gov}.
     *
     * <p>An address is good only for an iPAddress name holding the same address, compared as
     * addresses: a URL's IPv6 host keeps its brackets ({@code [2001:db8::1]}), and the JDK
     * writes the certificate's address out in full ({@code 2001:db8:0:0:0:0:0:1}), so as
     * strings no IPv6 endpoint ever matched. A DNS name never matches an address, even one
     * that reads as the address, and the common name is not read for one. Recognised as an
     * address by its shape alone, so nothing here looks a name up.
     */
    static boolean hostMatches(String host, X509Certificate leaf) {
        List<String> dnsNames = subjectAlternativeNames(leaf, DNS_NAME);
        List<String> addresses = subjectAlternativeNames(leaf, IP_ADDRESS);
        InetAddress wantedAddress = AddressRange.literal(host);
        if (wantedAddress != null) {
            return addresses.stream().map(AddressRange::literal).anyMatch(wantedAddress::equals);
        }
        String wanted = host.toLowerCase(Locale.ROOT);
        List<String> candidates = new ArrayList<>(dnsNames);
        if (dnsNames.isEmpty() && addresses.isEmpty()) {
            commonNameOf(leaf).ifPresent(candidates::add);
        }
        for (String name : candidates) {
            if (matches(wanted, name.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static boolean matches(String host, String name) {
        if (name.equals(host)) {
            return true;
        }
        if (!name.startsWith("*.")) {
            return false;
        }
        String suffix = name.substring(1);
        if (!host.endsWith(suffix)) {
            return false;
        }
        // One label deep: the wildcard stands for a label, not for the rest of the name.
        return host.substring(0, host.length() - suffix.length()).indexOf('.') < 0;
    }

    private static Optional<String> commonNameOf(X509Certificate leaf) {
        for (String part : leaf.getSubjectX500Principal().getName().split(",")) {
            String trimmed = part.trim();
            if (trimmed.regionMatches(true, 0, "CN=", 0, 3)) {
                return Optional.of(trimmed.substring(3));
            }
        }
        return Optional.empty();
    }

    /** The names an endpoint answers to, as the certificate gives them: DNS names and addresses. */
    private static List<String> dnsNames(X509Certificate leaf) {
        return subjectAlternativeNames(leaf, DNS_NAME, IP_ADDRESS);
    }

    private static List<String> subjectAlternativeNames(X509Certificate leaf, Integer... types) {
        try {
            Collection<List<?>> names = leaf.getSubjectAlternativeNames();
            if (names == null) {
                return List.of();
            }
            List<Integer> wanted = List.of(types);
            List<String> found = new ArrayList<>();
            for (List<?> entry : names) {
                if (entry.size() >= 2 && wanted.contains(entry.get(0))) {
                    found.add(String.valueOf(entry.get(1)));
                }
            }
            return found;
        } catch (CertificateParsingException e) {
            log.debug("Could not read the names from the presented certificate", e);
            return List.of();
        }
    }

    private static String fingerprintOf(X509Certificate leaf) {
        try {
            return CertificateFingerprints.sha256(leaf.getEncoded());
        } catch (CertificateEncodingException e) {
            throw new EndpointProbeException("The presented certificate could not be re-encoded to compare it", e);
        }
    }

    /** One line for the audit trail: what was asked, and what came back. */
    private static String summary(Result result) {
        if (!result.reachable()) {
            return "Probed %s:%d - unreachable".formatted(result.host(), result.port());
        }
        String findings = result.findings().stream()
                .map(ProbeFinding::label)
                .reduce((one, two) -> one + "; " + two)
                .orElse("nothing to report");
        return "Probed %s:%d - %s".formatted(result.host(), result.port(), findings);
    }
}
