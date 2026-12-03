package com.winllc.certalert.pqc.web;

import com.winllc.certalert.cluster.JobRunView;
import com.winllc.certalert.cluster.JobRuns;
import com.winllc.certalert.license.RequiresFeature;
import com.winllc.certalert.pqc.PqcBackfill;
import com.winllc.certalert.pqc.PqcClassificationService;
import com.winllc.certalert.pqc.PqcPolicy;
import com.winllc.certalert.pqc.PqcPolicyService;
import com.winllc.certalert.pqc.PqcReportService;
import com.winllc.certalert.security.DirectoryPrincipal;
import java.time.LocalDate;
import java.util.Map;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Choosing the post-quantum framework, and moving its dates. Administrators only, auditors
 * read (the {@code /api/v1/admin/**} rules in SecurityConfig), as with the notification
 * settings. A change is audited as {@code settings.changed} and starts a background run that
 * classifies every certificate again under the new policy; the answer is the policy and that
 * run, which {@code /api/v1/jobs/{id}} reports on.
 */
@RestController
@RequestMapping("/api/v1/admin/pqc")
@RequiresFeature("risky-names")
public class PqcAdminController {

    private final PqcPolicyService policies;
    private final PqcReportService reports;
    private final PqcClassificationService classification;
    private final JobRuns runs;

    public PqcAdminController(
            PqcPolicyService policies, PqcReportService reports, PqcClassificationService classification, JobRuns runs) {
        this.policies = policies;
        this.reports = reports;
        this.classification = classification;
        this.runs = runs;
    }

    /**
     * @param framework the framework's id in the standards file
     * @param overrides milestone id to the date that replaces the published one
     */
    public record PolicyRequest(String framework, Map<String, LocalDate> overrides) {}

    public record PolicyResponse(PqcReportService.PolicyView policy, JobRunView reclassification) {}

    @GetMapping("/policy")
    public PqcReportService.PolicyView policy() {
        return reports.policyView(policies.current(), policies.today());
    }

    @PutMapping("/policy")
    public PolicyResponse update(@RequestBody PolicyRequest request, Authentication authentication) {
        if (request == null || request.framework() == null || request.framework().isBlank()) {
            throw new IllegalArgumentException("Choose a framework");
        }
        PqcPolicy policy = policies.update(request.framework().trim(), request.overrides(), nameOf(authentication));
        return new PolicyResponse(reports.policyView(policy, policies.today()), reclassify());
    }

    /** Back to the configured framework and its published dates. */
    @DeleteMapping("/policy")
    public PolicyResponse reset(Authentication authentication) {
        PqcPolicy policy = policies.reset(nameOf(authentication));
        return new PolicyResponse(reports.policyView(policy, policies.today()), reclassify());
    }

    private JobRunView reclassify() {
        return runs.submit(PqcBackfill.JOB, step -> step.exclusive(PqcBackfill.LOCK, PqcBackfill.JOB, classification::reclassifyStale));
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
