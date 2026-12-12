package com.winllc.certalert.mailtemplate;

import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.audit.AuditRecord;
import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.OutboundEmail;
import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.mailtemplate.EmailRenderer.Draft;
import com.winllc.certalert.mailtemplate.EmailTemplate.Part;
import com.winllc.certalert.mailtemplate.EmailTemplateSources.Resolved;
import com.winllc.certalert.mailtemplate.EmailTemplateVersion.Action;
import com.winllc.certalert.service.DigestPreviews;
import com.winllc.certalert.service.ExpiryDigest;
import com.winllc.certalert.service.MailOutbox;
import com.winllc.certalert.service.NotificationMailer;
import com.winllc.certalert.service.NotificationRecipients;
import com.winllc.certalert.service.ResourceNotFoundException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Administration &gt; Email templates: reading, editing, previewing and putting back the
 * templates the round-up is written from.
 *
 * <p>Nothing is saved that the sandbox would not render: a draft is checked by {@link
 * SandboxPolicy} and rendered against every sample round-up first, and refused with what
 * went wrong (see {@link TemplateRejectedException}). A revert is checked the same way,
 * because the sandbox may since have grown stricter than the version being put back.
 *
 * <p>Every change is a new version - see {@link EmailTemplateVersion} - and an audit record
 * ({@code email-template.changed}, {@code .reverted}, {@code .reset}); sending a test is
 * audited too ({@code email-template.test-sent}). The change is read back at once on this
 * replica, and by the next round-up anywhere else.
 */
@Service
public class EmailTemplateService {

    private static final Logger log = LoggerFactory.getLogger(EmailTemplateService.class);

    /** What a version's note may say. */
    static final int MAX_NOTE = 500;

    private final EmailTemplateVersionRepository versions;
    private final EmailTemplateSources sources;
    private final EmailRenderer renderer;
    private final DigestPreviews previews;
    private final NotificationRecipients recipients;
    private final NotificationMailer mailer;
    private final MailOutbox outbox;
    private final NotificationProperties properties;
    private final AuditLog auditLog;
    private final TransactionTemplate transactions;
    private final Clock clock;

    /**
     * Previews and the check before a save, rendering at once on this replica. Each is held to
     * RenderBudget's limits; this holds how many may use them together, so a few requests
     * cannot take every thread or most of the heap between them (NOTIFY-1).
     */
    static final int CONCURRENT_RENDERS = 2;

    private final java.util.concurrent.Semaphore rendering = new java.util.concurrent.Semaphore(CONCURRENT_RENDERS);

    public EmailTemplateService(
            EmailTemplateVersionRepository versions,
            EmailTemplateSources sources,
            EmailRenderer renderer,
            DigestPreviews previews,
            NotificationRecipients recipients,
            NotificationMailer mailer,
            MailOutbox outbox,
            NotificationProperties properties,
            AuditLog auditLog,
            PlatformTransactionManager transactionManager,
            Clock clock) {
        this.versions = versions;
        this.sources = sources;
        this.renderer = renderer;
        this.previews = previews;
        this.recipients = recipients;
        this.mailer = mailer;
        this.outbox = outbox;
        this.properties = properties;
        this.auditLog = auditLog;
        this.transactions = new TransactionTemplate(transactionManager);
        this.clock = clock;
    }

    // -------------------------------------------------------------------------------------
    // What there is
    // -------------------------------------------------------------------------------------

    /** One half of a template: its text, and where that came from. */
    public record PartView(String content, String source, String sourceLabel) {

        static PartView of(Resolved resolved) {
            return new PartView(resolved.content(), resolved.source().name(), resolved.source().label());
        }
    }

    /**
     * A template as it stands.
     *
     * @param html what the HTML half says, and where from
     * @param text the plain-text half; null for the shared parts, which have none
     * @param defaultHtml what a reset would give back: the directory's, or the jar's
     * @param version the version in effect where it is edited here, else null
     * @param subject how a message's subject is made, which is not a template
     */
    public record TemplateView(
            String id,
            String label,
            String description,
            boolean hasText,
            boolean message,
            PartView html,
            PartView text,
            PartView defaultHtml,
            PartView defaultText,
            boolean edited,
            Integer version,
            String updatedBy,
            Instant updatedAt,
            String subject,
            int latestVersion) {}

    /** One version in a template's history, without its text. */
    public record VersionView(
            int version,
            String action,
            String actionLabel,
            Integer revertedFrom,
            String note,
            String createdBy,
            Instant createdAt,
            boolean current) {}

    /**
     * One version, with its text. A half the version left as it was reads as that half reads
     * without an edit, today.
     *
     * @param htmlEdited whether the version holds HTML of its own
     * @param textEdited whether the version holds plain text of its own
     */
    public record VersionDetail(
            VersionView version, String html, String text, boolean htmlEdited, boolean textEdited) {}

    // Every read and write starts from the database, not this replica's snapshot: an edit
    // saved through another replica is otherwise shown under its version number with the
    // text from before it, and a save from that editor quietly puts the old text back.

    public List<TemplateView> list() {
        sources.refresh();
        return List.of(EmailTemplate.values()).stream().map(this::view).toList();
    }

    public TemplateView get(EmailTemplate template) {
        sources.refresh();
        return view(template);
    }

    public List<VersionView> versions(EmailTemplate template) {
        List<EmailTemplateVersion> history = versions.findByTemplateOrderByVersionDesc(template.id());
        Integer newest = history.isEmpty() ? null : history.getFirst().getVersion();
        return history.stream().map(version -> versionView(version, newest)).toList();
    }

    public VersionDetail version(EmailTemplate template, int number) {
        sources.refresh();
        EmailTemplateVersion version = find(template, number);
        Integer newest = versions.findFirstByTemplateOrderByVersionDesc(template.id())
                .map(EmailTemplateVersion::getVersion)
                .orElse(null);
        if (!version.isEdit()) {
            return new VersionDetail(versionView(version, newest), null, null, false, false);
        }
        return new VersionDetail(
                versionView(version, newest),
                effective(version, Part.HTML),
                template.hasText() ? effective(version, Part.TEXT) : null,
                version.getHtmlBody() != null,
                version.getTextBody() != null);
    }

    // -------------------------------------------------------------------------------------
    // Changing it
    // -------------------------------------------------------------------------------------

    /** As {@link #save(EmailTemplate, String, String, String, String, Integer)}, without checking the version. */
    public TemplateView save(EmailTemplate template, String html, String text, String note, String actor) {
        return save(template, html, text, note, actor, null);
    }

    /**
     * Saves new text, once the sandbox has rendered it against every sample.
     *
     * @param text the plain-text half; null keeps what it says now, and the shared parts
     *     have none
     * @param baseVersion the newest version when the editor was opened ({@code
     *     latestVersion}, 0 for none); where another has been saved since, nothing is saved
     *     and the answer is a conflict. Null not to check.
     * @throws TemplateRejectedException with what is wrong, and nothing saved
     * @throws StaleVersionException where a version was saved after {@code baseVersion}
     */
    public TemplateView save(
            EmailTemplate template, String html, String text, String note, String actor, Integer baseVersion) {
        sources.refresh();
        requireLatest(template, baseVersion);
        Draft draft = draft(template, html, text);
        requireValid(draft);
        if (unchanged(draft)) {
            // Word for word what the template says without an edit: an edit of nothing is a
            // reset, where there is an edit to take away, and nothing at all where there is not.
            return reset(template, actor);
        }
        int number = write(template, Action.EDITED, draft, null, note, actor, baseVersion, written ->
                AuditRecord.of(AuditRecord.Category.CONFIGURATION, "email-template.changed")
                        .target("email-template", template.id(), template.label())
                        .detail("version", written)
                        .detail("characters", length(draft)));
        log.info("Email template {} saved as version {} by {}", template.id(), number, actor);
        return view(template);
    }

    /** Another version was saved after the one the editor was opened on. */
    public static final class StaleVersionException extends RuntimeException {
        public StaleVersionException(int newest, int base) {
            super("Version " + newest + " was saved after version " + base + ", which this was edited from. "
                    + "Nothing was saved: load the template again and make the change to what it says now.");
        }
    }

    private void requireLatest(EmailTemplate template, Integer baseVersion) {
        if (baseVersion == null) {
            return;
        }
        int newest = newest(template);
        if (newest != baseVersion) {
            throw new StaleVersionException(newest, baseVersion);
        }
    }

    private int newest(EmailTemplate template) {
        return versions.findFirstByTemplateOrderByVersionDesc(template.id())
                .map(EmailTemplateVersion::getVersion)
                .orElse(0);
    }

    /**
     * Puts an earlier version's text back, as a new version: history only grows.
     *
     * @throws TemplateRejectedException where that text would not pass today
     */
    public TemplateView revert(EmailTemplate template, int number, String actor) {
        sources.refresh();
        EmailTemplateVersion earlier = find(template, number);
        if (!earlier.isEdit()) {
            throw new IllegalArgumentException("Version " + number + " is a reset and holds no text of its own: "
                    + "reset the template instead");
        }
        Draft draft = new Draft(template, effective(earlier, Part.HTML),
                template.hasText() ? effective(earlier, Part.TEXT) : null);
        requireValid(draft);
        if (unchanged(draft)) {
            // What it put back is what the template now says without an edit anyway.
            return reset(template, actor);
        }
        int written = write(template, Action.REVERTED, draft, number, "Version " + number + " put back", actor, null,
                version -> AuditRecord.of(AuditRecord.Category.CONFIGURATION, "email-template.reverted")
                        .target("email-template", template.id(), template.label())
                        .detail("version", version)
                        .detail("from", number));
        log.info("Email template {} reverted to version {} (now version {}) by {}", template.id(), number, written, actor);
        return view(template);
    }

    /**
     * Takes the edit away: the template directory's, or the jar's, applies again. Nothing is
     * written where there is no edit to take away.
     */
    public TemplateView reset(EmailTemplate template, String actor) {
        sources.refresh();
        boolean edited = versions.findFirstByTemplateOrderByVersionDesc(template.id())
                .map(EmailTemplateVersion::isEdit)
                .orElse(false);
        if (!edited) {
            return view(template);
        }
        Source source = Source.of(sources.belowEdit(template, Part.HTML));
        int written = write(template, Action.RESET, null, null, null, actor, null,
                version -> AuditRecord.of(AuditRecord.Category.CONFIGURATION, "email-template.reset")
                        .target("email-template", template.id(), template.label())
                        .detail("version", version)
                        .detail("now-from", source.name()));
        log.info("Email template {} reset to the {} one by {}", template.id(), source.label(), actor);
        return view(template);
    }

    // -------------------------------------------------------------------------------------
    // Seeing it
    // -------------------------------------------------------------------------------------

    /**
     * What to preview.
     *
     * @param html a draft of the HTML half, or null for what is saved
     * @param text a draft of the plain-text half, or null for what is saved
     * @param message for the shared parts, which message to show them in; ignored otherwise
     * @param entryId a person (for {@code expiring-user}) or a server (for {@code
     *     expiring-server}) to build the round-up from; null for the sample
     * @param named whether the sample greets its reader by name
     */
    public record PreviewRequest(String html, String text, String message, Long entryId, Boolean named) {}

    /**
     * A message as it would be built.
     *
     * @param to the address it would go to; null for the sample, or where there is none
     * @param about the person or server it is about
     * @param note anything about it worth saying: no address, nothing due yet
     */
    public record Preview(
            String message, String to, String about, String subject, String html, String text, String note,
            boolean sample) {}

    /** Renders, in the sandbox, without saving or sending anything. */
    public Preview preview(EmailTemplate template, PreviewRequest request) {
        sources.refresh();
        EmailTemplate message = messageFor(template, request.message());
        OwnerType type = message == EmailTemplate.EXPIRING_USER ? OwnerType.USER : OwnerType.SERVER;
        ExpiryDigest digest;
        String to = null;
        String about;
        String note = null;
        boolean sample = request.entryId() == null;
        if (sample) {
            digest = DigestPreviews.sample(type, Boolean.FALSE.equals(request.named()) ? null : "Alice Archer",
                    Instant.now(clock));
            about = "a made-up " + (type == OwnerType.USER ? "person" : "pair of servers");
        } else {
            DigestPreviews.ForEntry entry = previews.forEntry(type, request.entryId())
                    .orElseThrow(() -> new ResourceNotFoundException("No " + (type == OwnerType.USER ? "person" : "server")
                            + " " + request.entryId() + " with any certificates in the directory"));
            digest = entry.digest();
            to = entry.address();
            about = entry.entryName();
            note = entry.note();
        }
        Draft draft = request.html() == null && request.text() == null
                ? null
                : draft(template, request.html(), request.text());
        if (draft != null) {
            List<String> problems = new ArrayList<>();
            for (Part part : EmailTemplateSources.parts(template)) {
                SandboxPolicy.problems(template, draft.body(part), part).forEach(problem ->
                        problems.add((part == Part.HTML ? "HTML: " : "Plain text: ") + problem));
            }
            if (!problems.isEmpty()) {
                throw new TemplateRejectedException(problems);
            }
        }
        EmailRenderer.Message rendered;
        try {
            rendered = whileRendering(() -> renderer.preview(digest, draft));
        } catch (org.springframework.web.server.ResponseStatusException busy) {
            throw busy;
        } catch (RuntimeException e) {
            throw new TemplateRejectedException(List.of(EmailRenderer.describe(e)));
        }
        return new Preview(message.id(), to, about, subject(digest), rendered.html(), rendered.text(), note, sample);
    }

    /** Whether a test message could be sent: there is a mail server to send it with. */
    public boolean canSendTest() {
        return mailer.hasSender();
    }

    /**
     * Sends the preview to the person asking, and to nobody else: their own address in the
     * directory, never one typed in. Through the outbox, like any message.
     *
     * @return where it went
     */
    public String sendTest(EmailTemplate template, PreviewRequest request, Long directoryUserId, String actor) {
        if (!mailer.hasSender()) {
            throw new IllegalStateException("No mail server is configured (spring.mail.host), so there is nothing to "
                    + "send a test with");
        }
        // The person asking, wherever their own entry is. The allowed base DNs decide who is
        // told about an entry's certificates; a test is not about an entry, it is the
        // template sent to the administrator trying it, so they do not apply. Asked through
        // the filtered lookup, an administrator outside the list - or anybody, while the list
        // is empty, which is exactly when the templates are being got ready - could not send
        // themselves one.
        String address = recipients.person(directoryUserId)
                .map(NotificationRecipients.Recipient::address)
                .filter(candidate -> candidate != null && !candidate.isBlank())
                .orElse(null);
        if (address == null) {
            throw new IllegalArgumentException("The directory publishes no email address for you, so there is "
                    + "nowhere to send a test");
        }
        Preview preview = preview(template, request);
        OutboundEmail message = new OutboundEmail(
                OutboundEmail.Kind.DIGEST,
                properties.getEmail().getFrom(),
                List.of(address),
                "[Test] " + preview.subject(),
                preview.text() == null ? "" : preview.text(),
                preview.html(),
                null,
                null,
                Instant.now(clock));
        outbox.queue(message);
        auditLog.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "email-template.test-sent")
                .target("email-template", template.id(), template.label())
                .detail("message", preview.message())
                .detail("draft", request.html() != null || request.text() != null)
                .detail("sample", preview.sample()));
        log.info("Test of email template {} sent to {} for {}", template.id(), address, actor);
        return address;
    }

    // -------------------------------------------------------------------------------------

    private void requireValid(Draft draft) {
        List<String> problems = whileRendering(() -> renderer.validate(draft));
        if (!problems.isEmpty()) {
            throw new TemplateRejectedException(problems);
        }
    }

    private <T> T whileRendering(java.util.function.Supplier<T> render) {
        if (!rendering.tryAcquire()) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.TOO_MANY_REQUESTS,
                    "Other email templates are being rendered just now; try again in a moment");
        }
        try {
            return render.get();
        } finally {
            rendering.release();
        }
    }

    /** A draft with both halves filled in: what is not given is what it says now. */
    private Draft draft(EmailTemplate template, String html, String text) {
        String htmlBody = html != null ? html : sources.current(template, Part.HTML).content();
        String textBody = !template.hasText() ? null
                : text != null ? text : sources.current(template, Part.TEXT).content();
        return new Draft(template, normalise(htmlBody), normalise(textBody));
    }

    /** Line endings as a browser's textarea would not send them: one kind, the Unix one. */
    private static String normalise(String body) {
        return body == null ? null : body.replace("\r\n", "\n");
    }

    /** A version's text for one half: its own, or - where it left that half alone - the default's. */
    private String effective(EmailTemplateVersion version, Part part) {
        String body = version.body(part);
        return body != null ? body : sources.belowEdit(EmailTemplate.byId(version.getTemplate()).orElseThrow(), part)
                .content();
    }

    /** Whether a draft says exactly what the template says without an edit, both halves. */
    private boolean unchanged(Draft draft) {
        for (Part part : EmailTemplateSources.parts(draft.template())) {
            if (!draft.body(part).equals(normalise(sources.belowEdit(draft.template(), part).content()))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Writes a version, and its audit record in the same transaction: a change that cannot
     * be audited is not made. A half that says word for word what it says without an edit is
     * stored as nothing, so it goes on following the template directory, or the jar - an
     * edit to the plain text alone does not freeze a copy of the HTML, and a later release's
     * HTML still arrives.
     *
     * @param baseVersion where given, the version that must still be the newest, checked
     *     again in the transaction that writes the next
     */
    private int write(EmailTemplate template, Action action, Draft draft, Integer revertedFrom, String note,
            String actor, Integer baseVersion, java.util.function.IntFunction<AuditRecord> audit) {
        String html = draft == null ? null : own(template, Part.HTML, draft.html());
        String text = draft == null ? null : own(template, Part.TEXT, draft.text());
        String trimmedNote = note == null || note.isBlank() ? null
                : note.strip().length() > MAX_NOTE ? note.strip().substring(0, MAX_NOTE) : note.strip();
        Integer number = transactions.execute(status -> {
            requireLatest(template, baseVersion);
            int next = newest(template) + 1;
            versions.save(new EmailTemplateVersion(template, next, action, html, text,
                    revertedFrom, trimmedNote, actor, Instant.now(clock)));
            auditLog.record(audit.apply(next));
            return next;
        });
        sources.refresh();
        return number;
    }

    private String own(EmailTemplate template, Part part, String body) {
        if (body == null || (part == Part.TEXT && !template.hasText())) {
            return null;
        }
        return body.equals(normalise(sources.belowEdit(template, part).content())) ? null : body;
    }

    private EmailTemplateVersion find(EmailTemplate template, int number) {
        return versions.findByTemplateAndVersion(template.id(), number)
                .orElseThrow(() -> new ResourceNotFoundException(
                        template.id() + " has no version " + number));
    }

    private TemplateView view(EmailTemplate template) {
        Optional<EmailTemplateVersion> current = versions.findFirstByTemplateOrderByVersionDesc(template.id())
                .filter(EmailTemplateVersion::isEdit);
        return new TemplateView(
                template.id(),
                template.label(),
                template.description(),
                template.hasText(),
                template.isMessage(),
                PartView.of(sources.current(template, Part.HTML)),
                template.hasText() ? PartView.of(sources.current(template, Part.TEXT)) : null,
                PartView.of(sources.belowEdit(template, Part.HTML)),
                template.hasText() ? PartView.of(sources.belowEdit(template, Part.TEXT)) : null,
                current.isPresent(),
                current.map(EmailTemplateVersion::getVersion).orElse(null),
                current.map(EmailTemplateVersion::getCreatedBy).orElse(null),
                current.map(EmailTemplateVersion::getCreatedAt).orElse(null),
                template.isMessage()
                        ? "\"" + properties.getEmail().getSubjectPrefix() + "\" and the round-up's headline, such as \""
                                + properties.getEmail().getSubjectPrefix() + "2 of your credential(s) expiring soon\""
                        : null,
                newest(template));
    }

    private static VersionView versionView(EmailTemplateVersion version, Integer newest) {
        return new VersionView(
                version.getVersion(),
                version.getAction().name(),
                version.getAction().label(),
                version.getRevertedFrom(),
                version.getNote(),
                version.getCreatedBy(),
                version.getCreatedAt(),
                newest != null && newest == version.getVersion());
    }

    private String subject(ExpiryDigest digest) {
        return properties.getEmail().getSubjectPrefix() + digest.getHeadline();
    }

    private static EmailTemplate messageFor(EmailTemplate template, String message) {
        if (template.isMessage()) {
            return template;
        }
        if (message == null || message.isBlank()) {
            return EmailTemplate.EXPIRING_USER;
        }
        return EmailTemplate.byId(message.trim())
                .filter(EmailTemplate::isMessage)
                .orElseThrow(() -> new IllegalArgumentException("Show the shared parts in expiring-user or expiring-server"));
    }

    private static int length(Draft draft) {
        return draft.html().length() + (draft.text() == null ? 0 : draft.text().length());
    }

    private record Source(String name, String label) {

        static Source of(Resolved resolved) {
            return new Source(resolved.source().name(), resolved.source().label());
        }
    }
}
