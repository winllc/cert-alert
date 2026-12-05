package com.winllc.certalert.export;

import com.winllc.certalert.api.ApiTokenAuthentication;
import com.winllc.certalert.audit.AuditContext;
import com.winllc.certalert.cluster.JobRunController;
import com.winllc.certalert.cluster.JobRunView;
import com.winllc.certalert.cluster.JobRuns;
import com.winllc.certalert.security.SignedInDirectoryUser;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Scheduled reports, managed by a signed-in administrator; auditors may list them. Never with
 * an API token.
 */
@RestController
public class ScheduledReportController {

    public static final String PATH = "/api/v1/admin/reports";

    private final ScheduledReports reports;
    private final JobRuns runs;

    public ScheduledReportController(ScheduledReports reports, JobRuns runs) {
        this.reports = reports;
        this.runs = runs;
    }

    public record ReportRow(
            Long id,
            String name,
            String owner,
            String query,
            String format,
            List<String> recipients,
            String frequency,
            Integer dayOfWeek,
            Integer dayOfMonth,
            int hourUtc,
            boolean enabled,
            Instant nextRunAt,
            Instant lastRunAt,
            Long lastRows,
            String lastError) {

        static ReportRow of(ScheduledReport report) {
            return new ReportRow(report.getId(), report.getName(), report.getOwner(), report.getQuery(),
                    report.getFormat().extension(), report.getRecipients(), report.getFrequency().name(),
                    report.getDayOfWeek(), report.getDayOfMonth(), report.getHourUtc(), report.isEnabled(),
                    report.getNextRunAt(), report.getLastRunAt(), report.getLastRows(), report.getLastError());
        }
    }

    public record EnabledRequest(boolean enabled) {}

    @GetMapping(PATH)
    public List<ReportRow> list(Authentication authentication) {
        requireReader(authentication);
        return reports.list().stream().map(ReportRow::of).toList();
    }

    @PostMapping(PATH)
    @ResponseStatus(HttpStatus.CREATED)
    public ReportRow create(@RequestBody ScheduledReports.Request request, Authentication authentication) {
        requireAdministrator(authentication);
        return ReportRow.of(reports.create(request, authentication));
    }

    @PutMapping(PATH + "/{id}/enabled")
    public ReportRow enable(@PathVariable Long id, @RequestBody EnabledRequest request, Authentication authentication) {
        requireAdministrator(authentication);
        return ReportRow.of(reports.enable(id, request.enabled()));
    }

    /**
     * Sends it now, outside its schedule - to check what the recipients will get.
     *
     * <p>In the background, as a run to ask after, like every job started by hand: building
     * the file reads up to {@code report-max-rows} rows and holds up to 15 MB. Under the
     * report's own lock, so a second press while it is being sent, by hand or by the
     * schedule, does nothing rather than sending it twice. A send that fails - a recipient
     * outside the allowed domains, an owner who is no longer an administrator, a file too
     * large - fails the run, with the reason the report row records.
     */
    @PostMapping(PATH + "/{id}/send")
    public ResponseEntity<JobRunView> sendNow(@PathVariable Long id, Authentication authentication) {
        requireAdministrator(authentication);
        reports.find(id);
        return JobRunController.accepted(runs, "scheduled report", step ->
                step.exclusive(ScheduledReports.lockFor(id), "scheduled report", () -> {
                    if (!reports.send(id)) {
                        throw new IllegalStateException(reports.find(id).getLastError());
                    }
                    return ReportRow.of(reports.find(id));
                }));
    }

    @DeleteMapping(PATH + "/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable Long id, Authentication authentication) {
        requireAdministrator(authentication);
        reports.delete(id);
    }

    private static void requireAdministrator(Authentication authentication) {
        if (authentication instanceof ApiTokenAuthentication || !SignedInDirectoryUser.isAdmin(authentication)) {
            throw new AccessDeniedException("Scheduled reports are an administrator's to manage");
        }
    }

    private static void requireReader(Authentication authentication) {
        if (authentication instanceof ApiTokenAuthentication
                || (!SignedInDirectoryUser.isAdmin(authentication) && !SignedInDirectoryUser.isAuditor(authentication))) {
            throw new AccessDeniedException("Scheduled reports are an administrator's or an auditor's to read");
        }
    }
}
