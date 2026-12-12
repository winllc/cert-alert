package com.winllc.certalert.pqc;

import com.winllc.certalert.LogSafe;
import com.winllc.certalert.cluster.JobLocks;
import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.CertificateUse;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.KeyUsage;
import com.winllc.certalert.net.AddressRange;
import com.winllc.certalert.net.OutboundAddressPolicy;
import com.winllc.certalert.pqc.tls.PqTlsProbe;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.service.AuditService;
import com.winllc.certalert.service.EndpointAddress;
import com.winllc.certalert.service.EndpointProbeException;
import com.winllc.certalert.service.ProbeUnavailableException;
import com.winllc.certalert.service.ResourceNotFoundException;
import com.winllc.certalert.service.TlsEndpointProbe;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

/**
 * Tests a server's TLS endpoint for post-quantum key exchange, judges it against the policy,
 * and keeps the result.
 *
 * <p>The same safety as the endpoint probe, and some more:
 *
 * <ul>
 *   <li>The host comes from the directory entry ({@link EndpointAddress}), never from the
 *       request; the caller chooses only the port.
 *   <li>The name is resolved once, every address it resolves to is checked against
 *       {@code cert-alert.pqc.endpoint-test.refused-networks} (loopback by default) and the
 *       addresses no outbound connection here goes to ({@link OutboundAddressPolicy}:
 *       link-local - where cloud metadata services listen - and the like), and the
 *       connections go to the checked address, so a name cannot be re-pointed between the
 *       check and the connection.
 *   <li>The endpoint probe's switch and timeouts ({@code cert-alert.probe}) apply.
 *   <li>The same server is not tested again within {@code cooldown}, nor while it is being
 *       tested: the check and the test are made holding a lock on the server ({@link JobLocks}),
 *       so two clicks, or two replicas, cannot both pass the check before either has a result.
 *   <li>A test runs in the request that asked for it, so it is bounded: every connection by the
 *       probe's timeouts together, the whole by {@code time-limit}, and the number at once on
 *       this replica by {@code concurrent} - past which a test is turned away as busy.
 *   <li>Nothing but ClientHellos is ever sent, and nothing is read past the server's first
 *       handshake message - apart from the one ordinary handshake that reads the served
 *       certificate chain, as the endpoint probe does.
 *   <li>Every test is audited as {@code ENDPOINT_PROBED} against the server, by whoever asked.
 * </ul>
 *
 * <p>The network work happens outside any transaction; only the result is written in one.
 */
@Service
public class PqcEndpointTestService {

    private static final Logger log = LoggerFactory.getLogger(PqcEndpointTestService.class);

    /** The most a kept check says, in characters: several times what any says of itself. */
    static final int CHECK_TEXT = 1_000;

    private final DirectoryServerRepository servers;
    private final PqcEndpointTestRepository tests;
    private final PqTlsProbe tlsProbe;
    private final TlsEndpointProbe certificateProbe;
    private final PqcPolicyService policies;
    private final ProbeProperties probeProperties;
    private final PqcProperties properties;
    private final AuditService audit;
    private final TransactionTemplate transactions;
    private final ObjectMapper json;
    private final Clock clock;
    private final List<AddressRange> refused;
    private final JobLocks locks;
    private final Semaphore running;

    public PqcEndpointTestService(
            DirectoryServerRepository servers,
            PqcEndpointTestRepository tests,
            PqTlsProbe tlsProbe,
            TlsEndpointProbe certificateProbe,
            PqcPolicyService policies,
            ProbeProperties probeProperties,
            PqcProperties properties,
            AuditService audit,
            PlatformTransactionManager transactionManager,
            ObjectMapper json,
            Clock clock,
            JobLocks locks) {
        this.servers = servers;
        this.tests = tests;
        this.tlsProbe = tlsProbe;
        this.certificateProbe = certificateProbe;
        this.policies = policies;
        this.probeProperties = probeProperties;
        this.properties = properties;
        this.audit = audit;
        this.transactions = new TransactionTemplate(transactionManager);
        this.json = json;
        this.clock = clock;
        this.locks = locks;
        this.running = new Semaphore(Math.max(1, properties.getEndpointTest().getConcurrent()));
        this.refused = properties.getEndpointTest().getRefusedNetworks().stream()
                .filter(range -> range != null && !range.isBlank())
                .map(String::trim)
                .map(AddressRange::parse)
                .toList();
    }

    /**
     * Tests one server's endpoint.
     *
     * @param port the port, or null for the one its URL names
     * @param actor who asked, for the audit trail and the history
     * @throws ProbeUnavailableException where probing is switched off, the entry names no
     *     address, or the server was tested within the cooldown or is being tested now
     * @throws RejectedExecutionException where as many tests as may run at once already are
     */
    public PqcEndpointTest test(Long serverId, Integer port, String actor) {
        if (!probeProperties.isEnabled()) {
            throw new ProbeUnavailableException(
                    "Probing unavailable", "Endpoint probing is switched off for this deployment");
        }
        DirectoryServer server = servers.findById(serverId).orElseThrow(() -> ResourceNotFoundException.server(serverId));
        EndpointAddress address = EndpointAddress.of(server, port, probeProperties.getDefaultPort())
                .orElseThrow(() -> new ProbeUnavailableException(
                        "Nowhere to test",
                        "This entry publishes neither a serverURL nor an icServerAddress, so there is no address to connect to"));
        if (!running.tryAcquire()) {
            throw new RejectedExecutionException("As many post-quantum tests as may run at once are running now; "
                    + "try again in a minute");
        }
        try {
            return locks.runExclusively("pqc-endpoint-test-" + serverId, () -> test(server, address, actor))
                    .orElseThrow(() -> new ProbeUnavailableException("Being tested",
                            "This server is being tested now; the result will be on its page when the test finishes"));
        } finally {
            running.release();
        }
    }

    /** The test itself, holding the server's lock. */
    private PqcEndpointTest test(DirectoryServer server, EndpointAddress address, String actor) {
        Long serverId = server.getId();
        Instant now = Instant.now(clock);
        long deadline = System.nanoTime() + properties.getEndpointTest().getTimeLimit().toNanos();
        Duration cooldown = properties.getEndpointTest().getCooldown();
        tests.findFirstByServerIdOrderByTestedAtDescIdDesc(serverId).ifPresent(last -> {
            Instant ready = last.getTestedAt().plus(cooldown);
            if (ready.isAfter(now)) {
                throw new ProbeUnavailableException("Tested moments ago",
                        "This server was tested at %s; it can be tested again in %d seconds"
                                .formatted(last.getTestedAt(), Math.max(1, Duration.between(now, ready).toSeconds())));
            }
        });

        PqcPolicy policy = policies.current();
        PqcEndpointTest result = new PqcEndpointTest(server, address.host(), address.port(), now, actor, policy.framework().id());
        try {
            InetAddress target = resolveAndCheck(address.host());
            String serverName = isIpLiteral(address.host()) ? null : address.host();
            PqTlsProbe.Findings findings = tlsProbe.run(target, serverName, address.port(), policies.standards(), deadline);

            List<PqcEndpointEvaluator.ChainEntry> chain = new ArrayList<>();
            String chainError = null;
            if (System.nanoTime() - deadline > 0) {
                chainError = "Not read: the test ran out of time";
            } else {
                try {
                    TlsEndpointProbe.Handshake handshake = certificateProbe.probe(target, address.host(), address.port());
                    for (X509Certificate certificate : handshake.chain()) {
                        chain.add(new PqcEndpointEvaluator.ChainEntry(
                                certificate.getSubjectX500Principal().getName(),
                                PqcClassifier.classify(facts(certificate), policy, policies.today())));
                    }
                } catch (EndpointProbeException e) {
                    // Java 21's TLS cannot finish a handshake whose only certificate is ML-DSA, and a
                    // server that refuses classical key exchange refuses it too: said, not fatal.
                    chainError = e.getMessage();
                }
            }

            fill(result, findings, chain, chainError, policy);
        } catch (EndpointProbeException | RefusedAddressException e) {
            // The host and the DN are the directory's, and the failure names the host (OUT-6).
            log.info("Post-quantum test of {} for '{}' did not run: {}",
                    LogSafe.oneLine(address), LogSafe.oneLine(server.getDn()), LogSafe.oneLine(e.getMessage()));
            result.failed(e.getMessage());
        }

        return transactions.execute(status -> {
            PqcEndpointTest saved = tests.save(result);
            prune(serverId);
            audit.record(AuditEvent.about(
                            AuditEvent.SubjectRef.of(server),
                            AuditAction.ENDPOINT_PROBED,
                            "Post-quantum TLS test of %s:%d - %s".formatted(result.getHost(), result.getPort(), result.getSummary()),
                            now)
                    .by(actor));
            return saved;
        });
    }

    /** The verdict on what was found, written onto the result. */
    private void fill(
            PqcEndpointTest result,
            PqTlsProbe.Findings findings,
            List<PqcEndpointEvaluator.ChainEntry> chain,
            String chainError,
            PqcPolicy policy) {
        PqcEndpointEvaluator.Verdict verdict =
                PqcEndpointEvaluator.evaluate(findings, chain, chainError, policy, policies.today());
        PqcClassifier.Classification leaf = chain.isEmpty() ? null : chain.getFirst().classification();
        result.found(
                verdict.outcome(),
                verdict.summary(),
                findings.tls13(),
                findings.classicalAccepted(),
                findings.tls12Accepted(),
                findings.preferredGroup(),
                codes(findings.supported()),
                codes(findings.refused()),
                leaf == null ? null : leaf.keyLabel(),
                leaf == null ? null : leaf.signatureLabel(),
                leaf == null ? null : leaf.readiness(),
                chain.stream()
                        .map(entry -> "%s | %s | %s | %s".formatted(entry.subject(), entry.classification().keyLabel(),
                                entry.classification().signatureLabel(), entry.classification().readiness().name()))
                        .collect(Collectors.joining("\n")),
                json.writeValueAsString(verdict.checks().stream().map(PqcEndpointTestService::bounded).toList()));
    }

    /**
     * A check as it is kept: what it says, cut to {@value #CHECK_TEXT} characters. It can quote
     * what the endpoint sent - a DN, an error - which is as long as the endpoint makes it, and
     * the list is kept as JSON, which is cut as a whole only at the cost of all of it.
     */
    private static PqcEndpointEvaluator.Check bounded(PqcEndpointEvaluator.Check check) {
        String explanation = check.explanation();
        if (explanation == null || explanation.length() <= CHECK_TEXT) {
            return check;
        }
        return new PqcEndpointEvaluator.Check(
                check.id(), check.label(), check.outcome(), explanation.substring(0, CHECK_TEXT - 3) + "...");
    }

    /**
     * Records findings that were not measured here - the demo's, which has no real endpoints
     * to connect to. Judged exactly as a live test is; {@code actor} says where they came
     * from, and nothing is audited as a probe, since nothing was probed.
     */
    public PqcEndpointTest recordCanned(
            Long serverId, String host, int port, PqTlsProbe.Findings findings,
            List<PqcEndpointEvaluator.ChainEntry> chain, String actor) {
        DirectoryServer server = servers.findById(serverId).orElseThrow(() -> ResourceNotFoundException.server(serverId));
        PqcPolicy policy = policies.current();
        PqcEndpointTest result =
                new PqcEndpointTest(server, host, port, Instant.now(clock), actor, policy.framework().id());
        fill(result, findings, chain, null, policy);
        return transactions.execute(status -> tests.save(result));
    }

    /** Only the newest results are kept per server. */
    private void prune(Long serverId) {
        int keep = Math.max(1, properties.getEndpointTest().getHistory());
        List<PqcEndpointTest> kept = tests.findForServer(serverId, PageRequest.of(keep - 1, 1));
        if (!kept.isEmpty()) {
            tests.deleteForServerBefore(serverId, kept.getFirst().getTestedAt());
        }
    }

    /** A test refused by the address rules. */
    static final class RefusedAddressException extends Exception {
        RefusedAddressException(String message) {
            super(message);
        }
    }

    /**
     * The first address the name resolves to, once every one of them has been checked: against
     * {@code refused-networks}, and against the addresses no outbound connection here goes to,
     * whatever that list says (OUT-8).
     */
    InetAddress resolveAndCheck(String host) throws RefusedAddressException {
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw new EndpointProbeException("'%s' does not resolve".formatted(host), e);
        }
        for (InetAddress address : addresses) {
            String refusal = OutboundAddressPolicy.refusal(
                    address, refused, "cert-alert.pqc.endpoint-test.refused-networks");
            if (refusal != null) {
                throw new RefusedAddressException(
                        "%s resolves to %s, %s".formatted(host, address.getHostAddress(), refusal));
            }
        }
        return addresses[0];
    }

    private static boolean isIpLiteral(String host) {
        return host.indexOf(':') >= 0 || host.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }

    private static String codes(List<PqcStandards.TlsGroup> groups) {
        return groups.isEmpty() ? null : groups.stream().map(g -> String.valueOf(g.code())).collect(Collectors.joining(","));
    }

    /** What the classifier is told about a served certificate. */
    static PqcClassifier.Facts facts(X509Certificate certificate) {
        String keyOid;
        try {
            keyOid = SubjectPublicKeyInfo.getInstance(certificate.getPublicKey().getEncoded()).getAlgorithm().getAlgorithm().getId();
        } catch (RuntimeException e) {
            keyOid = null;
        }
        return new PqcClassifier.Facts(
                keyOid,
                certificate.getPublicKey().getAlgorithm(),
                keySize(certificate.getPublicKey()),
                certificate.getSigAlgOID(),
                certificate.getSigAlgName(),
                CertificateUse.from(KeyUsage.of(certificate.getKeyUsage())),
                certificate.getNotAfter().toInstant());
    }

    private static Integer keySize(PublicKey key) {
        return switch (key) {
            case RSAPublicKey rsa -> rsa.getModulus().bitLength();
            case DSAPublicKey dsa -> dsa.getParams().getP().bitLength();
            case ECPublicKey ec -> ec.getParams().getCurve().getField().getFieldSize();
            default -> null;
        };
    }
}
