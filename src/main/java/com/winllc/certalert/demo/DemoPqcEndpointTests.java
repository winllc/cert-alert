package com.winllc.certalert.demo;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.pqc.PqcClassificationService;
import com.winllc.certalert.pqc.PqcClassifier;
import com.winllc.certalert.pqc.PqcEndpointEvaluator;
import com.winllc.certalert.pqc.PqcEndpointTestRepository;
import com.winllc.certalert.pqc.PqcEndpointTestService;
import com.winllc.certalert.pqc.PqcPolicy;
import com.winllc.certalert.pqc.PqcPolicyService;
import com.winllc.certalert.pqc.PqcStandards;
import com.winllc.certalert.pqc.tls.KeyShares;
import com.winllc.certalert.pqc.tls.PqTlsProbe;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.service.EndpointAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Conditional;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Two post-quantum TLS results for the demo, which has no real endpoints to test: one server
 * that negotiates the ML-KEM hybrids and asks for one when a client leads with x25519, and
 * one that is classical throughout. They are findings the demo states, not ones it measured,
 * and say so in who ran them; they are judged exactly as a live test's are, against the
 * certificate the server really publishes in the demo directory.
 */
@Component
@Conditional(DemoMode.On.class)
public class DemoPqcEndpointTests {

    private static final Logger log = LoggerFactory.getLogger(DemoPqcEndpointTests.class);

    /** Who the results say ran them. */
    static final String ACTOR = "demo (stated result, not a live test)";

    private final DirectoryServerRepository servers;
    private final PqcEndpointTestService endpointTests;
    private final PqcEndpointTestRepository results;
    private final PqcPolicyService policies;
    private final TransactionTemplate reads;

    public DemoPqcEndpointTests(
            DirectoryServerRepository servers,
            PqcEndpointTestService endpointTests,
            PqcEndpointTestRepository results,
            PqcPolicyService policies,
            PlatformTransactionManager transactionManager) {
        this.servers = servers;
        this.endpointTests = endpointTests;
        this.results = results;
        this.policies = policies;
        this.reads = new TransactionTemplate(transactionManager);
        this.reads.setReadOnly(true);
    }

    private record Target(Long serverId, String host, int port, List<PqcEndpointEvaluator.ChainEntry> chain) {}

    /** Records them, once. */
    public void seed() {
        if (results.count() > 0) {
            return;
        }
        PqcPolicy policy = policies.current();
        PqcStandards standards = policies.standards();
        Optional<Target> hybrid = reads.execute(status -> pick(policy, true));
        Optional<Target> classical = reads.execute(status -> pick(policy, false));
        hybrid.ifPresent(target -> endpointTests.recordCanned(
                target.serverId(), target.host(), target.port(), hybridFindings(standards), target.chain(), ACTOR));
        classical.ifPresent(target -> endpointTests.recordCanned(
                target.serverId(), target.host(), target.port(), classicalFindings(standards), target.chain(), ACTOR));
        log.info("Demo: recorded {} stated post-quantum TLS result(s)", (hybrid.isPresent() ? 1 : 0) + (classical.isPresent() ? 1 : 0));
    }

    /** A server on a post-quantum certificate, or one on RSA. */
    private Optional<Target> pick(PqcPolicy policy, boolean postQuantum) {
        for (DirectoryServer server : servers.findAll()) {
            List<CachedCertificate> certificates = server.getCertificates();
            if (certificates.isEmpty()) {
                continue;
            }
            CachedCertificate certificate = certificates.getFirst();
            boolean isPostQuantum = certificate.getKeyAlgorithmOid() != null
                    && policy.standards().algorithm(certificate.getKeyAlgorithmOid()).isPresent();
            if (isPostQuantum != postQuantum || certificate.getNotAfter().isBefore(java.time.Instant.now())) {
                continue;
            }
            Optional<EndpointAddress> address = EndpointAddress.of(server, null, 443);
            if (address.isEmpty()) {
                continue;
            }
            List<PqcEndpointEvaluator.ChainEntry> chain = new ArrayList<>();
            chain.add(new PqcEndpointEvaluator.ChainEntry(certificate.getSubjectDn(), PqcClassifier.classify(
                    PqcClassificationService.facts(certificate), policy, policies.today())));
            return Optional.of(new Target(server.getId(), address.get().host(), address.get().port(), chain));
        }
        return Optional.empty();
    }

    /**
     * Accepts X25519MLKEM768 and SecP256r1MLKEM768, refuses the rest; offered post-quantum
     * first with only an x25519 share, asks for X25519MLKEM768 with a HelloRetryRequest.
     */
    private static PqTlsProbe.Findings hybridFindings(PqcStandards standards) {
        List<PqTlsProbe.GroupResult> groups = new ArrayList<>();
        for (PqcStandards.TlsGroup group : standards.testedGroups()) {
            boolean accepted = group.code() == KeyShares.X25519_MLKEM768 || group.code() == KeyShares.SECP256R1_MLKEM768;
            groups.add(new PqTlsProbe.GroupResult(group,
                    accepted ? PqTlsProbe.GroupOutcome.SUPPORTED : PqTlsProbe.GroupOutcome.REFUSED,
                    accepted ? "ServerHello with " + group.name() : "handshake_failure alert"));
        }
        return new PqTlsProbe.Findings(true, KeyShares.X25519, "ServerHello with x25519", groups,
                KeyShares.X25519_MLKEM768, true, "HelloRetryRequest for X25519MLKEM768",
                KeyShares.X25519_MLKEM768, false, "protocol_version alert");
    }

    /** TLS 1.3 and 1.2, x25519, no post-quantum group at all. */
    private static PqTlsProbe.Findings classicalFindings(PqcStandards standards) {
        List<PqTlsProbe.GroupResult> groups = standards.testedGroups().stream()
                .map(group -> new PqTlsProbe.GroupResult(group, PqTlsProbe.GroupOutcome.REFUSED, "handshake_failure alert"))
                .toList();
        return new PqTlsProbe.Findings(true, KeyShares.X25519, "ServerHello with x25519", groups,
                KeyShares.X25519, false, "ServerHello with x25519", KeyShares.X25519, true, "ServerHello, TLS 1.2");
    }
}
