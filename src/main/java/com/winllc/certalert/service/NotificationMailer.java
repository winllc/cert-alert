package com.winllc.certalert.service;

import com.winllc.certalert.LogSafe;
import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.domain.OutboundEmail;
import com.winllc.certalert.license.Licensing;
import com.winllc.certalert.mailtemplate.EmailRenderer;
import com.winllc.certalert.mailtemplate.EmailTemplate;
import java.io.Writer;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

/**
 * Sends a round-up to the person who has to do something about it.
 *
 * <p>Distinct from the alert channels, which tell a fixed list of operators about every
 * alert as it happens. This writes to the contact of the certificate in question, once a
 * day, with everything of theirs that is expiring - which is the message somebody can
 * actually act on.
 *
 * <p>The message is rendered from Thymeleaf templates, one pair per kind of thing expiring:
 * a person's own certificates and the certificates on servers they are a point of contact
 * for read differently and ask for different things, so somebody who has both gets one of
 * each rather than a single mixed list. Each goes out as HTML with a plain-text alternative,
 * and nothing in either is fetched when the message is opened. The templates are an
 * administrator's edit, a template directory's or the jar's, and are rendered in a sandbox
 * whichever they are ({@link EmailRenderer}).
 *
 * <p>Absent a mail sender, or with sending switched off, this does nothing and says so
 * once. The notifications are still written and still show on the page. The same goes for
 * a license that does not include email notifications, or is not in full effect.
 *
 * <p>Nothing is sent from here. A built message is written to the {@link MailOutbox} in the
 * round-up's own transaction, alongside the notification it delivers, and sent once that
 * commits - so a mail server that is down loses nothing, and one that is slow holds no
 * transaction open. A newer round-up for the same address replaces one still waiting.
 */
@Component
public class NotificationMailer {

    private static final Logger log = LoggerFactory.getLogger(NotificationMailer.class);

    private final Optional<JavaMailSender> mailSender;
    private final EmailRenderer templates;
    private final NotificationProperties properties;
    private final Licensing licensing;
    private final MailOutbox outbox;
    private final Clock clock;

    public NotificationMailer(
            Optional<JavaMailSender> mailSender,
            EmailRenderer templates,
            NotificationProperties properties,
            Licensing licensing,
            MailOutbox outbox,
            Clock clock) {
        this.mailSender = mailSender;
        this.templates = templates;
        this.properties = properties;
        this.licensing = licensing;
        this.outbox = outbox;
        this.clock = clock;
    }

    /** Writes to one person about everything of theirs that is expiring. */
    public boolean send(Run run, NotificationRecipients.Recipient recipient, List<ExpiryDigest.Entry> entries) {
        return send(run, recipient, entries, null);
    }

    /**
     * Writes to one person about everything of theirs that is expiring: builds the messages
     * and queues them.
     *
     * @param run the run this is part of, from {@link #beginRun(boolean)}
     * @param notificationId the round-up these deliver, marked emailed when they go
     * @return whether anything was queued (or, on a dry run, built)
     */
    public boolean send(
            Run run,
            NotificationRecipients.Recipient recipient,
            List<ExpiryDigest.Entry> entries,
            Long notificationId) {
        NotificationProperties.Email settings = properties.getEmail();
        if (entries.isEmpty()) {
            return false;
        }
        // A rehearsal runs with sending switched off, which is the case it is most wanted
        // in: the question "what would this send" is asked before email is turned on, not
        // after. What comes back says which it was, so nothing reads as having gone out.
        if (!settings.isEnabled() && !run.dryRun) {
            return false;
        }
        if (!run.dryRun && !licensing.isEnabled("notifications")) {
            run.warnOnce("Notification email is enabled but the license does not allow it: "
                    + (licensing.isFullyLicensed() ? "email notifications are not included" : licensing.current().message()));
            return false;
        }
        // A dry run needs no transport, which is rather the point: the question it answers -
        // how many messages, and what do they say - is one to settle before there is a mail
        // server to answer it against.
        if (mailSender.isEmpty() && !run.dryRun) {
            run.warnOnce("Notification email is enabled but no mail sender is configured");
            return false;
        }
        if (recipient.address() == null || recipient.address().isBlank()) {
            // A person the directory publishes no address for. They will see it on the page.
            return false;
        }

        boolean sent = false;
        for (ExpiryDigest digest : ExpiryDigest.split(greeting(recipient), entries)) {
            if (run.sent >= settings.getMaxPerRun()) {
                // Counted, not built: the run reports how many the cap held back.
                run.overCap++;
                continue;
            }
            sent |= send(run, settings, recipient.address(), digest, notificationId);
        }
        return sent;
    }

    /**
     * What to call them, or null. A point of contact the directory publishes as a bare
     * address has that address for a name, and writing "Hello ops@example.gov" to a role
     * mailbox reads worse than not greeting it by name at all.
     */
    private static String greeting(NotificationRecipients.Recipient recipient) {
        String name = recipient.name();
        if (name == null || name.isBlank() || name.equalsIgnoreCase(recipient.address())) {
            return null;
        }
        return name;
    }

    /** Called at the start of a run, so the per-run cap means what it says. */
    public Run beginRun() {
        return beginRun(false);
    }

    /**
     * Starts a run: what it counts, builds and queues belongs to it, so a rehearsal and a
     * real round-up running at once on one replica each keep their own.
     *
     * @param dryRun forces this run to build its messages and send none of them, on top of
     *     the configured mode - so somebody can ask what a round-up would do without
     *     putting the whole deployment into dry run to find out
     */
    public Run beginRun(boolean dryRun) {
        return beginRun(dryRun, Integer.MAX_VALUE);
    }

    /**
     * @param previews how many of a rehearsal's messages to keep, as they would have gone
     *     out. Every one is still built - a rehearsal that skipped the rest could not say
     *     which of them would fail, nor count them as a real run would - but past this many
     *     the text is thrown away as it is written rather than held for an answer that
     *     shows only the first few.
     */
    public Run beginRun(boolean dryRun, int previews) {
        // What the templates say is read again here, so an edit saved on another replica,
        // or a file changed in the template directory, is what this run sends.
        templates.refresh();
        return new Run(dryRun || properties.getEmail().isDryRun(), Math.max(previews, 0), outbox);
    }

    /** One run's messages: what it built, queued and could not build, and how many. */
    public static final class Run {

        private final boolean dryRun;
        private final int previews;
        private final MailOutbox outbox;
        private int sent;
        private int overCap;
        private boolean warned;
        /** What a dry run built, in the order it built it. Empty on a run that really sent. */
        private final List<Rendered> rendered = new ArrayList<>();
        /** What could not be built, and why. */
        private final List<Failure> failures = new ArrayList<>();
        /** What this run put in the outbox, for the caller to send once its transaction is done. */
        private final List<Long> queued = new ArrayList<>();
        /** Built and not yet in the outbox: written together, by {@link #queued()}. */
        private final List<OutboundEmail> building = new ArrayList<>();

        private Run(boolean dryRun, int previews, MailOutbox outbox) {
            this.dryRun = dryRun;
            this.previews = previews;
            this.outbox = outbox;
        }

        /**
         * What this run queued, by outbox id - writing to the outbox, in the caller's
         * transaction, whatever it has built since it was last asked. Hundreds of messages
         * go in a few batched statements rather than two each.
         */
        public List<Long> queued() {
            if (!building.isEmpty()) {
                queued.addAll(outbox.queueAll(List.copyOf(building)));
                building.clear();
            }
            return List.copyOf(queued);
        }

        /**
         * How many messages this run has queued - or built and dropped, on a dry run.
         *
         * <p>Not the same as the number of people written to: somebody who holds an expiring
         * certificate and looks after an expiring server gets one message about each, and "how
         * many emails" is a question about messages.
         */
        public int sent() {
            return sent;
        }

        /** Messages this run did not build because it had reached {@code max-per-run}. */
        public int overCap() {
            return overCap;
        }

        /** Whether messages are being built and thrown away rather than sent. */
        public boolean isDryRun() {
            return dryRun;
        }

        /** What the run just built, for showing somebody what would have gone out. */
        public List<Rendered> rendered() {
            return List.copyOf(rendered);
        }

        /**
         * What went wrong, for saying so where it will be read.
         *
         * <p>A message that cannot be built used to leave a line in the log and nothing else -
         * so a deployment with a template of its own that does not compile saw "nothing would be
         * sent" and no way to find out why. A rehearsal exists to surface exactly that.
         */
        public List<Failure> failures() {
            return List.copyOf(failures);
        }

        /** Once per run: the same reason applies to every message in it. */
        private void warnOnce(String message) {
            if (!warned) {
                log.warn(message);
                warned = true;
            }
        }
    }

    /** Whether there is anything to send with, which {@code spring.mail.*} decides. */
    public boolean hasSender() {
        return mailSender.isPresent();
    }

    /**
     * One message as it would have been sent.
     *
     * @param to the address it was addressed to
     * @param subject the subject line, prefix and all
     * @param text the plain-text alternative
     * @param html the HTML body
     */
    public record Rendered(String to, String subject, String text, String html) {}

    /**
     * One message that could not be built or sent.
     *
     * @param to who it was for
     * @param reason what the failure said, as short as it comes
     */
    public record Failure(String to, String reason) {}

    private boolean send(
            Run run,
            NotificationProperties.Email settings,
            String address,
            ExpiryDigest digest,
            Long notificationId) {
        try {
            String subject = settings.getSubjectPrefix() + digest.getHeadline();

            if (run.dryRun) {
                // Built and dropped, which is the point: everything that could go wrong in
                // the building has already happened by here. Past the previews it is built
                // into nothing, so a rehearsal of thousands holds only what it shows.
                if (run.rendered.size() < run.previews) {
                    String text = templates.render(EmailTemplate.Part.TEXT, digest);
                    String html = templates.render(EmailTemplate.Part.HTML, digest);
                    run.rendered.add(new Rendered(address, subject, text, html));
                } else {
                    templates.render(EmailTemplate.Part.TEXT, digest, Writer.nullWriter());
                    templates.render(EmailTemplate.Part.HTML, digest, Writer.nullWriter());
                }
                run.sent++;
                return true;
            }

            String text = templates.render(EmailTemplate.Part.TEXT, digest);
            String html = templates.render(EmailTemplate.Part.HTML, digest);
            // One round-up of each kind per address is worth sending: a newer one replaces
            // whatever is still waiting from an earlier run.
            String supersedes = "digest:" + digest.getOwnerType() + ":" + address.toLowerCase(Locale.ROOT);
            run.building.add(new OutboundEmail(
                    OutboundEmail.Kind.DIGEST,
                    settings.getFrom(),
                    List.of(address),
                    subject,
                    text,
                    html,
                    supersedes,
                    notificationId,
                    Instant.now(clock)));
            run.sent++;
            return true;
        } catch (RuntimeException e) {
            // The address is the directory's: one line, so it cannot forge another (NOTIFY-10).
            log.error("Could not build the expiry round-up for {}", LogSafe.oneLine(address), e);
            run.failures.add(new Failure(address, describe(e)));
            return false;
        }
    }

    /**
     * The shortest true thing about a failure.
     *
     * <p>The cause where there is one: a template that will not compile arrives wrapped in
     * a Thymeleaf exception whose own message names the wrapper, and the line underneath is
     * the one that says which template and which line.
     */
    private static String describe(Exception e) {
        Throwable cause = e.getCause() == null ? e : e.getCause();
        String message = cause.getMessage();
        return (message == null || message.isBlank() ? cause.getClass().getSimpleName() : message)
                .lines()
                .findFirst()
                .orElse(cause.getClass().getSimpleName());
    }
}
