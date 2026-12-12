package com.winllc.certalert.pqc.web;

import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.license.Licensing;
import com.winllc.certalert.pqc.PqcReportService;
import com.winllc.certalert.security.ServerAccessPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

/**
 * What the post-quantum sections on the server, person and project pages read, as
 * {@code @pqcViews} - so those pages need nothing added to their controllers, only the
 * fragment ({@code fragments/pqc}). Each answers null where risk analysis is not licensed,
 * and the fragment then draws nothing.
 */
@Component("pqcViews")
public class PqcViews {

    private final PqcReportService reports;
    private final Licensing licensing;
    private final ServerAccessPolicy accessPolicy;
    private final ProbeProperties probeProperties;

    public PqcViews(
            PqcReportService reports, Licensing licensing, ServerAccessPolicy accessPolicy, ProbeProperties probeProperties) {
        this.reports = reports;
        this.licensing = licensing;
        this.accessPolicy = accessPolicy;
        this.probeProperties = probeProperties;
    }

    /**
     * A server's section. Two fragments on the server page read it, so it is worked out once a
     * request and kept on the request for the second (PQX-8).
     */
    public PqcReportService.Section server(Long serverId) {
        if (!licensing.shows("risky-names")) {
            return null;
        }
        org.springframework.web.context.request.RequestAttributes request =
                org.springframework.web.context.request.RequestContextHolder.getRequestAttributes();
        String key = PqcViews.class.getName() + ".server." + serverId;
        int scope = org.springframework.web.context.request.RequestAttributes.SCOPE_REQUEST;
        if (request != null && request.getAttribute(key, scope) instanceof PqcReportService.Section held) {
            return held;
        }
        PqcReportService.Section section = reports.server(serverId);
        if (request != null) {
            request.setAttribute(key, section, scope);
        }
        return section;
    }

    public PqcReportService.Section user(Long userId) {
        return licensing.shows("risky-names") ? reports.user(userId) : null;
    }

    public PqcReportService.Section project(Long projectId) {
        return licensing.shows("risky-names") && licensing.shows("projects") ? reports.project(projectId) : null;
    }

    /** The classes, worst first. */
    public com.winllc.certalert.domain.PqcReadiness[] classes() {
        return com.winllc.certalert.domain.PqcReadiness.values();
    }

    /** A class by its name; null for none or a name this version does not know. */
    public com.winllc.certalert.domain.PqcReadiness readiness(String name) {
        if (name == null) {
            return null;
        }
        try {
            return com.winllc.certalert.domain.PqcReadiness.valueOf(name);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Whether the endpoint tests' history is shown: endpoint checks licensed, readable mode. */
    public boolean showsTests() {
        return licensing.shows("endpoint-checks");
    }

    /** Whether whoever is looking may run a test now: licensed, switched on, and theirs to run. */
    public boolean mayTest(Long serverId) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return probeProperties.isEnabled()
                && licensing.isEnabled("endpoint-checks")
                && accessPolicy.mayManageContacts(serverId, authentication);
    }
}
