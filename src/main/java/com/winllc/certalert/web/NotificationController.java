package com.winllc.certalert.web;

import com.winllc.certalert.cluster.JobLocks;
import com.winllc.certalert.cluster.JobRunController;
import com.winllc.certalert.cluster.JobRuns;
import com.winllc.certalert.scheduling.DirectoryJobScheduler;
import org.springframework.http.ResponseEntity;
import com.winllc.certalert.license.RequiresFeature;
import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.security.SignedInDirectoryUser;
import com.winllc.certalert.service.AllowedBaseDnService;
import com.winllc.certalert.service.AuditActors;
import com.winllc.certalert.service.NotificationService;
import com.winllc.certalert.service.NotificationSettingsService;
import com.winllc.certalert.web.dto.AllowedBaseDnRequest;
import com.winllc.certalert.web.dto.AllowedBaseDnsView;
import com.winllc.certalert.web.dto.NotificationRow;
import com.winllc.certalert.web.dto.NotificationSettingsRequest;
import com.winllc.certalert.web.dto.NotificationSettingsView;
import com.winllc.certalert.web.dto.PageResponse;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Somebody's own notifications.
 *
 * <p>Everything here is scoped to whoever is asking, taken from the security context rather
 * than a path variable: there is no reading somebody else's, so there is no way to ask.
 *
 * <p>Somebody signed in who the directory does not know - an administrator named in the
 * configuration but holding no entry - has none, because a notification is addressed to a
 * directory entry. They see an empty list rather than an error.
 */
@RestController
@RequestMapping("/api/v1/notifications")
public class NotificationController {

    private final JobRuns runs;
    private final JobLocks locks;

    /** What a background rehearsal is called on the run, and the lock that keeps it to one at a time. */
    static final String DRY_RUN_JOB = "expiry digest dry run";

    static final String DRY_RUN_LOCK = "expiry-digest-dry-run";

    /**
     * How much message text a background rehearsal's answer carries: it is kept on the run
     * ({@code job_run.result}, a million characters), and a round-up to somebody with a
     * hundred servers is a long message.
     */
    private static final int DRY_RUN_RESULT_CHARS = 600_000;

    private static final int DEFAULT_PAGE_SIZE = 20;
    private static final int MAX_PAGE_SIZE = 100;

    private final NotificationService notificationService;
    private final NotificationSettingsService settingsService;
    private final AllowedBaseDnService allowedBaseDns;
    private final NotificationProperties properties;
    private final SignedInDirectoryUser signedIn;

    public NotificationController(
            NotificationService notificationService,
            NotificationSettingsService settingsService,
            AllowedBaseDnService allowedBaseDns,
            NotificationProperties properties,
            SignedInDirectoryUser signedIn,
            JobRuns runs,
            JobLocks locks) {
        this.runs = runs;
        this.locks = locks;
        this.notificationService = notificationService;
        this.settingsService = settingsService;
        this.allowedBaseDns = allowedBaseDns;
        this.properties = properties;
        this.signedIn = signedIn;
    }

    @GetMapping
    public PageResponse<NotificationRow> mine(
            Authentication authentication,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "" + DEFAULT_PAGE_SIZE) int size) {

        Long userId = directoryUserId(authentication);
        if (userId == null) {
            return new PageResponse<>(List.of(), 0, size, 0, 0, true, true);
        }
        return PageResponse.of(
                notificationService.forRecipient(userId, PageLimits.of(page, size, MAX_PAGE_SIZE)),
                NotificationRow::from);
    }

    /** What the bell in the navigation bar counts. */
    @GetMapping("/unread-count")
    public Map<String, Long> unreadCount(Authentication authentication) {
        Long userId = directoryUserId(authentication);
        return Map.of("count", userId == null ? 0L : notificationService.unreadCount(userId));
    }

    @PostMapping("/{id}/read")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void markRead(@PathVariable Long id, Authentication authentication) {
        Long userId = directoryUserId(authentication);
        if (userId != null) {
            notificationService.markRead(userId, id);
        }
    }

    @PostMapping("/read-all")
    public Map<String, Integer> markAllRead(Authentication authentication) {
        Long userId = directoryUserId(authentication);
        return Map.of("read", userId == null ? 0 : notificationService.markAllRead(userId));
    }

    /**
     * How far ahead the round-up looks. Anybody signed in may read it - it is what the page
     * says the email will tell them about - and administrators may change it.
     */
    @GetMapping("/settings")
    public NotificationSettingsView settings(Authentication authentication) {
        return NotificationSettingsView.of(
                settingsService.current(), properties.getEmail().isEnabled(), isAdmin(authentication));
    }

    /** Administrators only; see SecurityConfig. */
    @PutMapping("/settings")
    public NotificationSettingsView updateSettings(
            @RequestBody NotificationSettingsRequest request, Authentication authentication) {

        return NotificationSettingsView.of(
                settingsService.update(request.leadDays(), AuditActors.current(AuditActors.SYSTEM)),
                properties.getEmail().isEnabled(),
                isAdmin(authentication));
    }

    /**
     * The base DNs notifications are sent about, and how many servers and people are outside
     * them. Anybody signed in may read it - it decides whether they are told about their own
     * certificate at all - and administrators may change it.
     */
    @GetMapping("/allowed-dns")
    public AllowedBaseDnsView allowedDns(Authentication authentication) {
        return AllowedBaseDnsView.of(allowedBaseDns.list(), allowedBaseDns.outside(), isAdmin(authentication));
    }

    /**
     * Adds a base DN. Administrators only; see SecurityConfig. 400 where it is not a DN, 409
     * where it is on the list already.
     */
    @PostMapping("/allowed-dns")
    @ResponseStatus(HttpStatus.CREATED)
    public AllowedBaseDnsView.Entry addAllowedDn(@RequestBody AllowedBaseDnRequest request) {
        if (request == null || request.dn() == null) {
            throw new IllegalArgumentException("A base DN is required, for example ou=servers,dc=example,dc=com");
        }
        return AllowedBaseDnsView.Entry.of(
                allowedBaseDns.add(request.dn(), AuditActors.current(AuditActors.SYSTEM)));
    }

    /** Takes a base DN off the list. Administrators only; see SecurityConfig. */
    @DeleteMapping("/allowed-dns/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void removeAllowedDn(@PathVariable long id) {
        allowedBaseDns.remove(id, AuditActors.current(AuditActors.SYSTEM));
    }

    /**
     * Runs the round-up now rather than waiting for the schedule. Administrators only.
     *
     * @param dryRun build every message and send none, and write nothing down - what a
     *     round-up would do, asked without doing it
     */
    @RequiresFeature("notifications")
    @PostMapping("/digest")
    public ResponseEntity<?> digest(
            @RequestParam(defaultValue = "false") boolean dryRun,
            @RequestParam(defaultValue = "false") boolean background) {
        // A rehearsal writes nothing and sends nothing, so it is not a run of the job. Asked
        // for plainly it answers straight away; with background=true - which the page asks,
        // since over a large directory it takes longer than a request should be held - it
        // runs like a job started by hand, 202 and a run to ask after, under a lock of its
        // own so it never holds up the real round-up, and without being recorded as a run of
        // it. A real one runs in the background under the scheduled round-up's lock: 202,
        // and a run to ask after whose result is a DigestResult.
        if (dryRun && background) {
            return JobRunController.accepted(runs, DRY_RUN_JOB, step -> step.alone(
                    DRY_RUN_LOCK, DRY_RUN_JOB,
                    () -> notificationService.digest(true).withPreviewsWithin(DRY_RUN_RESULT_CHARS)));
        }
        if (dryRun) {
            // Answered straight away, but under the same lock as one in the background: a
            // rehearsal plans and renders the round-up for the whole directory, and a token
            // allowed to run jobs could otherwise start one per request, side by side.
            return ResponseEntity.ok(locks.runExclusively(DRY_RUN_LOCK, () -> notificationService.digest(true))
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT,
                            "A rehearsal of the round-up is already running; try again when it has finished")));
        }
        return JobRunController.accepted(runs, "expiry digest", step -> step.exclusive(
                DirectoryJobScheduler.EXPIRY_DIGEST, "expiry digest", () -> notificationService.digest(false)));
    }

    private boolean isAdmin(Authentication authentication) {
        return SignedInDirectoryUser.isAdmin(authentication);
    }

    /** Which directory entry is asking. A notification is addressed to one of those. */
    private Long directoryUserId(Authentication authentication) {
        return signedIn.idOf(authentication);
    }
}
