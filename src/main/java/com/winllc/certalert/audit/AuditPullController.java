package com.winllc.certalert.audit;

import java.util.List;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The SIEM pull API: {@code GET /api/audit/events?after=<seq>&limit=<1..1000>}.
 *
 * <p>Newline-delimited JSON by default - one stored line per event, ascending seq, exactly
 * as the chain holds it - or, with {@code Accept: application/json},
 * {@code {"events":[...],"next":<seq>,"prunedThrough":<seq>}}, where {@code next} is the
 * {@code after} to ask with next time. NDJSON carries the two numbers in the
 * {@code X-Audit-Next} and {@code X-Audit-Pruned-Through} headers. Authenticated by an audit API
 * token ({@link AuditApiSecurityConfig}). Not itself audited: the token's last use is recorded
 * instead.
 *
 * <p>Retention waits for the forwarding outputs, not for readers of this API, so a reader that
 * falls behind can find the events it was due deleted. Seq has no gaps, so a first event
 * numbered above {@code after + 1} shows that already; {@code prunedThrough}, the last seq
 * retention has deleted, says it outright: where it is above {@code after}, the events up to it
 * that were not returned are gone.
 */
@RestController
public class AuditPullController {

    public static final MediaType NDJSON = MediaType.parseMediaType("application/x-ndjson;charset=UTF-8");

    private static final int DEFAULT_LIMIT = 500;
    private static final int MAX_LIMIT = 1000;

    private final AuditStore store;

    public AuditPullController(AuditStore store) {
        this.store = store;
    }

    @GetMapping("/api/audit/events")
    public ResponseEntity<String> events(
            @RequestParam(defaultValue = "0") long after,
            @RequestParam(defaultValue = "" + DEFAULT_LIMIT) int limit,
            @RequestHeader(name = "Accept", required = false) String accept) {
        int bounded = Math.clamp(limit, 1, MAX_LIMIT);
        List<StoredEvent> events = store.after(Math.max(0, after), bounded);
        long next = events.isEmpty() ? Math.max(0, after) : events.getLast().seq();
        // Read after the events: a prune that made a gap in them has moved this past it already.
        long prunedThrough = store.chainState().prunedThroughSeq();
        boolean json = accept != null && accept.contains("application/json") && !accept.contains("ndjson");
        if (json) {
            StringBuilder body = new StringBuilder("{\"events\":[");
            for (int i = 0; i < events.size(); i++) {
                if (i > 0) {
                    body.append(',');
                }
                body.append(events.get(i).line());
            }
            body.append("],\"next\":").append(next)
                    .append(",\"prunedThrough\":").append(prunedThrough)
                    .append('}');
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(body.toString());
        }
        StringBuilder body = new StringBuilder();
        for (StoredEvent event : events) {
            body.append(event.line()).append('\n');
        }
        return ResponseEntity.ok()
                .contentType(NDJSON)
                .header("X-Audit-Next", Long.toString(next))
                .header("X-Audit-Pruned-Through", Long.toString(prunedThrough))
                .body(body.toString());
    }
}
