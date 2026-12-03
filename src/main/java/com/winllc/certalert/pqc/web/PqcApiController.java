package com.winllc.certalert.pqc.web;

import com.winllc.certalert.license.RequiresFeature;
import com.winllc.certalert.pqc.PqcEndpointTestService;
import com.winllc.certalert.pqc.PqcPolicyService;
import com.winllc.certalert.pqc.PqcReportService;
import com.winllc.certalert.security.DirectoryPrincipal;
import com.winllc.certalert.security.ServerAccessPolicy;
import java.util.List;
import java.util.Locale;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Post-quantum compliance through the API: the report, the policy, the entity breakdown, an
 * entry's standing, and the endpoint tests. The certificate-level data is the inventory's own
 * ({@code GET /api/v1/certificates?pqc=VULNERABLE&pqcDueBy=2030-12-31}). Documented in the
 * OpenAPI document; with a token, {@code certificates:read} (people's standing,
 * {@code people:read}; running a test, {@code admin}).
 */
@RestController
@RequestMapping("/api/v1")
public class PqcApiController {

    private final PqcReportService reports;
    private final PqcPolicyService policies;
    private final PqcEndpointTestService endpointTests;
    private final ServerAccessPolicy accessPolicy;

    public PqcApiController(
            PqcReportService reports,
            PqcPolicyService policies,
            PqcEndpointTestService endpointTests,
            ServerAccessPolicy accessPolicy) {
        this.reports = reports;
        this.policies = policies;
        this.endpointTests = endpointTests;
        this.accessPolicy = accessPolicy;
    }

    @RequiresFeature("risky-names")
    @GetMapping("/pqc/summary")
    public PqcReportService.Report summary() {
        return reports.report();
    }

    @RequiresFeature("risky-names")
    @GetMapping("/pqc/policy")
    public PqcReportService.PolicyView policy() {
        return reports.policyView(policies.current(), policies.today());
    }

    /**
     * Every server, person, project, organisation and sub-organisation with certificates, by
     * class, worst first within each kind.
     *
     * @param type server, person, project, organization or sub-organization; all of them if absent
     */
    @RequiresFeature("risky-names")
    @GetMapping("/pqc/entities")
    public List<PqcReportService.EntityRow> entities(@RequestParam(required = false) String type) {
        List<PqcReportService.EntityRow> rows = reports.allEntities();
        if (type == null || type.isBlank()) {
            return rows;
        }
        String wanted = type.trim().toLowerCase(Locale.ROOT);
        return rows.stream().filter(row -> row.type().equals(wanted)).toList();
    }

    @RequiresFeature("risky-names")
    @GetMapping("/pqc/servers/{id:\\d+}")
    public PqcReportService.Section server(@PathVariable Long id) {
        return reports.server(id);
    }

    @RequiresFeature("risky-names")
    @GetMapping("/pqc/people/{id:\\d+}")
    public PqcReportService.Section person(@PathVariable Long id) {
        return reports.user(id);
    }

    /** The newest endpoint tests across every server. */
    @RequiresFeature("endpoint-checks")
    @GetMapping("/pqc/endpoint-tests")
    public List<PqcReportService.EndpointRow> endpointTests(@RequestParam(defaultValue = "50") int limit) {
        return reports.recentEndpointTests(Math.clamp(limit, 1, 500));
    }

    @RequiresFeature("endpoint-checks")
    @GetMapping("/servers/{id:\\d+}/pqc-tests")
    public List<PqcReportService.EndpointRow> serverEndpointTests(@PathVariable Long id) {
        return reports.endpointTests(id, 50);
    }

    /**
     * Tests the server's endpoint for post-quantum key exchange, now. A POST for the reason
     * the endpoint probe is one: it makes this application connect somewhere else. The same
     * people may ask as may run the probe (see {@link ServerAccessPolicy}).
     */
    @RequiresFeature("endpoint-checks")
    @PostMapping("/servers/{id:\\d+}/pqc-test")
    public PqcReportService.EndpointRow test(
            @PathVariable Long id, @RequestParam(required = false) Integer port, Authentication authentication) {
        if (!accessPolicy.mayManageContacts(id, authentication)) {
            throw new AccessDeniedException("You are not a point of contact for this server");
        }
        return reports.endpointRow(endpointTests.test(id, port, nameOf(authentication)));
    }

    private static String nameOf(Authentication authentication) {
        if (authentication == null) {
            return null;
        }
        if (authentication.getPrincipal() instanceof DirectoryPrincipal principal) {
            return principal.getUsername();
        }
        return authentication.getName();
    }
}
