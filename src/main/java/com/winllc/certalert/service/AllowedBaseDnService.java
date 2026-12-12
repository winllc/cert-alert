package com.winllc.certalert.service;

import com.winllc.certalert.LogSafe;
import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.audit.AuditRecord;
import com.winllc.certalert.domain.AllowedBaseDn;
import com.winllc.certalert.repository.AllowedBaseDnRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.persistence.TypedQuery;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Which parts of the directory notifications are sent about.
 *
 * <p>Administrators keep a list of base DNs. A certificate's points of contact are told about
 * it - by email and on the page - only when the entry it belongs to, the person or the
 * server, is one of those DNs or is under one. Who is told about an allowed entry does not
 * change: every point of contact, the project administrators and, for a person's own
 * certificate, the person. An entry anywhere else has nobody told about it.
 *
 * <p>An empty list sends nothing at all. That is deliberate: a deployment says which parts of
 * the directory it is answerable for, rather than writing to everybody the directory
 * publishes from the first sweep. Because it also means an upgrade goes quiet until somebody
 * adds a base, it is said wherever it can be: at startup and at every round-up in the log, on
 * every page an administrator opens, and in what a round-up reports.
 *
 * <p>Nothing here caches. The list is a handful of rows read once per round-up, once per
 * alert and once per page that shows it, and a change made on the page applies to the very
 * next of those, on every replica.
 */
@Service
public class AllowedBaseDnService {

    private static final Logger log = LoggerFactory.getLogger(AllowedBaseDnService.class);

    /** Who the configuration's base DNs are recorded as added by. */
    public static final String CONFIGURATION = "configuration";

    /** What is said, wherever it is said, while there is nothing on the list. */
    public static final String EMPTY_WARNING = "No allowed base DNs are set, so no notifications are sent to "
            + "anybody. Add the base DNs whose entries should be notified about on the notifications page.";

    private final AllowedBaseDnRepository repository;
    private final AuditLog auditLog;
    private final Clock clock;

    @PersistenceContext
    private EntityManager entityManager;

    private final com.winllc.certalert.api.ApiProperties api;

    /** The last counts, the list they were counted against, and when (System.nanoTime). */
    private record KeptOutside(Outside outside, List<String> bases, long at) {}

    private volatile KeptOutside keptOutside;

    public AllowedBaseDnService(AllowedBaseDnRepository repository, AuditLog auditLog, Clock clock,
            com.winllc.certalert.api.ApiProperties api) {
        this.repository = repository;
        this.auditLog = auditLog;
        this.clock = clock;
        this.api = api;
    }

    @Transactional(readOnly = true)
    public List<AllowedBaseDn> list() {
        return repository.findAllByOrderByNormalisedDnAsc();
    }

    @Transactional(readOnly = true)
    public boolean isEmpty() {
        return repository.count() == 0;
    }

    /**
     * Adds a base DN.
     *
     * @throws IllegalArgumentException where it is not a DN, is empty or is too long
     * @throws AlreadyExistsException where the same base is on the list already, however it
     *     was spelled there
     */
    @Transactional
    public AllowedBaseDn add(String dn, String actor) {
        String normalised = DistinguishedNames.normalise(dn);
        String typed = dn.strip();
        if (repository.existsByNormalisedDn(normalised)) {
            throw new AlreadyExistsException(
                    "Already an allowed base DN", typed + " is already on the list of allowed base DNs");
        }
        boolean wasEmpty = repository.count() == 0;
        AllowedBaseDn added = repository.save(new AllowedBaseDn(typed, normalised, actor, Instant.now(clock)));
        log.info("Notifications are now sent about entries under {}, added by {}", LogSafe.oneLine(typed), actor);
        if (wasEmpty) {
            log.info("The allowed base DN list is no longer empty; notifications are sent again");
        }
        // In the same transaction: a change that cannot be audited is not made.
        auditLog.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "allowed-base-dn.added")
                .target("allowed-base-dn", String.valueOf(added.getId()), typed)
                .detail("dn", typed)
                .detail("normalisedDn", normalised));
        return added;
    }

    /**
     * Takes a base DN off the list. The entries under it stop being notified about at once,
     * and taking the last one off stops every notification.
     *
     * @throws ResourceNotFoundException where there is no such entry on the list
     */
    @Transactional
    public void remove(long id, String actor) {
        AllowedBaseDn existing = repository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("No allowed base DN with id " + id));
        repository.delete(existing);
        repository.flush();
        log.info("Notifications are no longer sent about entries under {}, removed by {}",
                LogSafe.oneLine(existing.getDn()), actor);
        boolean nowEmpty = repository.count() == 0;
        if (nowEmpty) {
            log.warn("{} (the last one was removed by {})", EMPTY_WARNING, actor);
        }
        auditLog.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "allowed-base-dn.removed")
                .target("allowed-base-dn", String.valueOf(existing.getId()), existing.getDn())
                .detail("dn", existing.getDn())
                .detail("normalisedDn", existing.getNormalisedDn())
                .detail("listNowEmpty", nowEmpty));
    }

    /**
     * Starts the list from {@code cert-alert.notifications.allowed-base-dns}, where it is
     * empty. Anything already on the list wins: the configuration is a starting point, as
     * the round-up's look-ahead is, and a base somebody removed on the page stays removed.
     *
     * @return how many were added
     */
    @Transactional
    public int seed(List<String> configured) {
        if (configured == null || configured.isEmpty() || repository.count() > 0) {
            return 0;
        }
        int added = 0;
        List<String> seen = new ArrayList<>();
        for (String dn : configured) {
            String normalised;
            try {
                normalised = DistinguishedNames.normalise(dn);
            } catch (IllegalArgumentException e) {
                log.warn("cert-alert.notifications.allowed-base-dns: {}; left out", e.getMessage());
                continue;
            }
            if (seen.contains(normalised)) {
                continue;
            }
            seen.add(normalised);
            AllowedBaseDn saved = repository.save(
                    new AllowedBaseDn(dn.strip(), normalised, CONFIGURATION, Instant.now(clock)));
            auditLog.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "allowed-base-dn.added")
                    .actor(AuditRecord.Actor.system(CONFIGURATION))
                    .target("allowed-base-dn", String.valueOf(saved.getId()), saved.getDn())
                    .detail("dn", saved.getDn())
                    .detail("normalisedDn", normalised)
                    .detail("source", "cert-alert.notifications.allowed-base-dns"));
            added++;
        }
        if (added > 0) {
            log.info("Started the allowed base DN list from the configuration: {} base DN(s)", added);
        }
        return added;
    }

    /**
     * The list as a round-up or an alert uses it, read once. Asked of every entry in a
     * round-up, so each base is parsed here rather than once per entry.
     */
    @Transactional(readOnly = true)
    public Scope scope() {
        List<List<String>> bases = new ArrayList<>();
        for (String normalised : repository.findAllNormalised()) {
            DistinguishedNames.components(normalised)
                    .filter(components -> !components.isEmpty())
                    .ifPresent(bases::add);
        }
        return new Scope(List.copyOf(bases));
    }

    /**
     * The allowed base DNs, ready to be asked about entries.
     *
     * @param bases each base's components, rightmost first
     */
    public record Scope(List<List<String>> bases) {

        /** A list with nothing on it, which allows nothing. */
        public static final Scope NOTHING = new Scope(List.of());

        public boolean isEmpty() {
            return bases.isEmpty();
        }

        /** Whether an entry with this DN is one of the bases or under one. */
        public boolean allows(String dn) {
            if (bases.isEmpty()) {
                return false;
            }
            List<String> entry = DistinguishedNames.components(dn).orElse(null);
            if (entry == null) {
                return false;
            }
            for (List<String> base : bases) {
                if (DistinguishedNames.isWithin(entry, base)) {
                    return true;
                }
            }
            return false;
        }
    }

    /**
     * How many servers and people are outside the list, and so are never notified about.
     *
     * <p>One count query each, on the DN as the directory spells it, lower-cased and with the
     * space after each comma taken out: an entry is counted as inside where its DN is a base,
     * or ends with a comma and a base. That agrees with the component-by-component match the
     * notifications use for every DN spelled the usual way; one escaped unusually can be
     * counted on the wrong side, so the page offers this as an indication rather than the rule.
     *
     * <p>Both counts read every cached entry, and anybody opening the notifications page asks
     * for them, so they are kept for {@code cert-alert.api.table-total-kept-for} (a minute)
     * against the list they were counted for (NOTIFY-11): a change to the list is counted again
     * at once; a sync shows up within the minute.
     */
    @Transactional(readOnly = true)
    public Outside outside() {
        List<String> bases = repository.findAllNormalised();
        java.time.Duration keptFor = api.getTableTotalKeptFor();
        boolean keeping = keptFor != null && keptFor.isPositive();
        long now = System.nanoTime();
        KeptOutside kept = keptOutside;
        if (keeping && kept != null && kept.bases().equals(bases) && now - kept.at() < keptFor.toNanos()) {
            return kept.outside();
        }
        Outside fresh = new Outside(countOutside("DirectoryServer", bases), countOutside("DirectoryUser", bases));
        if (keeping) {
            keptOutside = new KeptOutside(fresh, List.copyOf(bases), now);
        }
        return fresh;
    }

    /**
     * @param servers servers whose certificates nobody is told about
     * @param people people whose certificates nobody is told about
     */
    public record Outside(long servers, long people) {}

    private long countOutside(String entity, List<String> bases) {
        if (bases.isEmpty()) {
            return entityManager.createQuery("select count(e) from " + entity + " e", Long.class).getSingleResult();
        }
        String spelled = "replace(lower(e.dn), ', ', ',')";
        StringBuilder inside = new StringBuilder();
        for (int i = 0; i < bases.size(); i++) {
            if (i > 0) {
                inside.append(" or ");
            }
            inside.append(spelled).append(" = :base").append(i)
                    .append(" or ").append(spelled).append(" like :under").append(i).append(" escape '!'");
        }
        TypedQuery<Long> query = entityManager.createQuery(
                "select count(e) from " + entity + " e where not (" + inside + ")", Long.class);
        for (int i = 0; i < bases.size(); i++) {
            query.setParameter("base" + i, bases.get(i));
            query.setParameter("under" + i, "%," + escapeLike(bases.get(i)));
        }
        return Optional.ofNullable(query.getSingleResult()).orElse(0L);
    }

    /** A base DN as text a LIKE pattern matches literally, escaped with {@code !}. */
    private static String escapeLike(String text) {
        return text.replace("!", "!!").replace("%", "!%").replace("_", "!_");
    }
}
