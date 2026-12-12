package com.winllc.certalert.webhook;

import com.winllc.certalert.LogSafe;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

/**
 * Writes an event down for every enabled endpoint that wants it, in the caller's
 * transaction, to be posted once that commits (see {@link WebhookOutbox}).
 *
 * <p>What is written is the body exactly as it will be sent - CertAlert's JSON envelope, or a
 * Slack or Teams message - so the delivery log shows what the receiver got, and a retry
 * sends the same bytes (with a fresh timestamp and signature).
 *
 * <p>The enabled endpoints are read at most once every {@link #ENDPOINTS_FOR}, not once per
 * event: a day on which a CA's whole issuance batch crosses the warning threshold raises an
 * alert per certificate. Changes made here are seen at once ({@link #endpointsChanged});
 * those made on another replica within that time. An endpoint deleted elsewhere in the
 * meantime fails the delivery's foreign key when the transaction commits; the list is then
 * read again for the next event. An alert's deliveries are written in a transaction of their
 * own (see {@code AlertDispatcher}), so that costs one alert's webhooks, recorded as a failed
 * delivery, rather than the page that raised it.
 */
@Service
public class WebhookPublisher {

    static final Duration ENDPOINTS_FOR = Duration.ofSeconds(30);

    /** Markdown a Teams TextBlock acts on: links, emphasis, and the backslash that escapes them. */
    private static final Pattern TEAMS_MARKDOWN = Pattern.compile("([\\\\\\[\\]()*_])");

    /** What an event needs from an endpoint, so the cache holds no entity. */
    private record Target(Long id, WebhookEndpoint.Format format, Set<WebhookEvent> events) {}

    private record Targets(List<Target> list, Instant until) {}

    private final WebhookEndpointRepository endpoints;
    private final WebhookDeliveryRepository deliveries;
    private final WebhookOutbox outbox;
    private final WebhookProperties properties;
    private final ObjectMapper json;
    private final Clock clock;
    private final TransactionTemplate joining;
    private volatile Targets targets;

    public WebhookPublisher(
            WebhookEndpointRepository endpoints,
            WebhookDeliveryRepository deliveries,
            WebhookOutbox outbox,
            WebhookProperties properties,
            ObjectMapper json,
            Clock clock,
            PlatformTransactionManager transactions) {
        this.endpoints = endpoints;
        this.deliveries = deliveries;
        this.outbox = outbox;
        this.properties = properties;
        this.json = json;
        this.clock = clock;
        this.joining = new TransactionTemplate(transactions);
    }

    /**
     * @param data the event's own fields
     * @param summary one line for a person: what a chat message says
     * @return how many endpoints it was queued for
     */
    public int publish(WebhookEvent type, Map<String, ?> data, String summary) {
        if (!properties.isEnabled()) {
            return 0;
        }
        Integer queued = joining.execute(status -> write(type, data, summary));
        if (queued != null && queued > 0) {
            outbox.sendAfterCommit();
        }
        return queued == null ? 0 : queued;
    }

    private int write(WebhookEvent type, Map<String, ?> data, String summary) {
        List<Target> wanting = enabled().stream()
                .filter(target -> target.events().contains(type))
                .toList();
        if (wanting.isEmpty()) {
            return 0;
        }
        forgetIfRolledBack();
        String eventId = UUID.randomUUID().toString();
        Instant now = Instant.now(clock);
        for (Target target : wanting) {
            deliveries.save(new WebhookDelivery(
                    target.id(), eventId, type, render(target.format(), eventId, type, now, data, summary), now));
        }
        return wanting.size();
    }

    private List<Target> enabled() {
        Instant now = Instant.now(clock);
        Targets held = targets;
        if (held == null || !now.isBefore(held.until())) {
            List<Target> read = endpoints.findByEnabledTrue().stream()
                    .map(endpoint -> new Target(endpoint.getId(), endpoint.getFormat(), Set.copyOf(endpoint.getEvents())))
                    .toList();
            held = new Targets(read, now.plus(ENDPOINTS_FOR));
            targets = held;
        }
        return held.list();
    }

    /** An endpoint deleted since the list was read is the likeliest reason for a write to fail. */
    private void forgetIfRolledBack() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCompletion(int status) {
                    if (status != STATUS_COMMITTED) {
                        targets = null;
                    }
                }
            });
        }
    }

    /**
     * Forgets the enabled endpoints, now and again once the transaction making the change
     * commits - a page that read them in between would otherwise keep the old list.
     */
    void endpointsChanged() {
        targets = null;
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCompletion(int status) {
                    targets = null;
                }
            });
        }
    }

    /** A test event to one endpoint, whatever it subscribes to and whether or not it is enabled. */
    public Long test(WebhookEndpoint endpoint, String requestedBy) {
        Long id = joining.execute(status -> {
            String eventId = UUID.randomUUID().toString();
            Instant now = Instant.now(clock);
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("endpoint", endpoint.getName());
            data.put("requestedBy", requestedBy);
            String summary = "CertAlert test message for webhook \"" + endpoint.getName() + "\"";
            return deliveries.save(new WebhookDelivery(endpoint.getId(), eventId, WebhookEvent.TEST,
                    render(endpoint.getFormat(), eventId, WebhookEvent.TEST, now, data, summary), now)).getId();
        });
        outbox.sendAfterCommit();
        return id;
    }

    String render(
            WebhookEndpoint.Format format, String eventId, WebhookEvent type, Instant at, Map<String, ?> data, String summary) {
        Map<String, Object> body = new LinkedHashMap<>();
        switch (format) {
            case SLACK -> body.put("text", slackText(summary));
            case TEAMS -> {
                Map<String, Object> text = new LinkedHashMap<>();
                text.put("type", "TextBlock");
                text.put("text", teamsText(summary));
                text.put("wrap", true);
                Map<String, Object> card = new LinkedHashMap<>();
                card.put("$schema", "http://adaptivecards.io/schemas/adaptive-card.json");
                card.put("type", "AdaptiveCard");
                card.put("version", "1.4");
                card.put("body", List.of(text));
                Map<String, Object> attachment = new LinkedHashMap<>();
                attachment.put("contentType", "application/vnd.microsoft.card.adaptive");
                attachment.put("content", card);
                body.put("type", "message");
                body.put("attachments", List.of(attachment));
            }
            // An integration's own JSON: the summary as it is, for the receiver to show as it sees fit.
            case JSON -> {
                body.put("id", eventId);
                body.put("type", type.id());
                body.put("createdAt", at.toString());
                body.put("summary", summary);
                body.put("data", data);
            }
        }
        return json.writeValueAsString(body);
    }

    /**
     * The summary as Slack is to show it: as text (OUT-7). Slack reads {@code <...>} in a
     * message as a link with a label of its own, a mention or {@code <!channel>}, and the
     * summary carries names from the directory - somebody else's text. Slack's documented
     * escaping turns {@code &}, {@code <} and {@code >} into the entities it shows as those
     * characters. On one line, as a summary is meant to be.
     */
    static String slackText(String summary) {
        if (summary == null) {
            return null;
        }
        // One line with no control characters, as LogSafe makes a log line.
        return LogSafe.oneLine(summary).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    /**
     * The summary as a Teams TextBlock is to show it: as text (OUT-7). A TextBlock reads
     * Markdown - a link with a label of its own, bold, italics - so those characters are
     * escaped with a backslash, and a backslash with another. On one line, so nothing in a name
     * can start a list item of its own.
     */
    static String teamsText(String summary) {
        if (summary == null) {
            return null;
        }
        return TEAMS_MARKDOWN.matcher(LogSafe.oneLine(summary)).replaceAll("\\\\$1");
    }
}
