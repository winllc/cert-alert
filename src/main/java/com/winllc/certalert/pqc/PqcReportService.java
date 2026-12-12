package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.PqcReadiness;
import com.winllc.certalert.license.Licensing;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/**
 * The numbers behind the Post-quantum page, its exports and its API.
 *
 * <p>Read from the classification stored on each certificate, so every number is a grouped
 * count in the database. A certificate not yet classified under the policy in force (the
 * backfill still running, or the policy just changed) is counted as it was last classified
 * and the report says how many there are.
 */
@Service
public class PqcReportService {

    private static final Logger log = LoggerFactory.getLogger(PqcReportService.class);

    /** How many entries each breakdown lists, worst first. */
    public static final int TOP = 10;

    /** How far back the trend runs. */
    private static final int TREND_DAYS = 365;

    private final PqcReportRepository certificates;
    private final PqcSnapshotRepository snapshots;
    private final PqcEndpointTestRepository tests;
    private final PqcPolicyService policies;
    private final PqcClassificationService classification;
    private final Licensing licensing;
    private final ObjectMapper json;
    private final Clock clock;
    private final Duration reportFor;
    private final TransactionTemplate reading;
    private final Object working = new Object();
    private volatile Kept kept;

    /** The report as last worked out, and what it was worked out under. */
    private record Kept(Report report, PqcPolicy policy, LocalDate today, Long lastTest, Instant at) {}

    public PqcReportService(
            PqcReportRepository certificates,
            PqcSnapshotRepository snapshots,
            PqcEndpointTestRepository tests,
            PqcPolicyService policies,
            PqcClassificationService classification,
            Licensing licensing,
            ObjectMapper json,
            Clock clock,
            PqcProperties properties,
            PlatformTransactionManager transactionManager) {
        this.certificates = certificates;
        this.snapshots = snapshots;
        this.tests = tests;
        this.policies = policies;
        this.classification = classification;
        this.licensing = licensing;
        this.json = json;
        this.clock = clock;
        this.reportFor = properties.getReportFor() == null ? Duration.ZERO : properties.getReportFor();
        this.reading = new TransactionTemplate(transactionManager);
        this.reading.setReadOnly(true);
    }

    // -------------------------------------------------------------------------------------
    // What the report is made of
    // -------------------------------------------------------------------------------------

    public record Report(
            Instant asOf,
            PolicyView policy,
            long total,
            long notYetClassified,
            Map<String, Long> byReadiness,
            Map<String, Long> serversByReadiness,
            Map<String, Long> peopleByReadiness,
            double quantumSafeShare,
            double needsActionShare,
            List<KeyCount> byKey,
            List<NameCount> bySignature,
            List<MilestoneRow> milestones,
            List<TrendPoint> trend,
            Map<String, List<EntityRow>> entities,
            EndpointSummary endpoints) {}

    /** The policy, as the page and the API show it, with every value's source and status. */
    public record PolicyView(
            String framework,
            String name,
            String description,
            String status,
            String note,
            String source,
            String sourceUrl,
            LocalDate checked,
            String weakestStatus,
            boolean fromConfiguration,
            Instant updatedAt,
            String updatedBy,
            Integer minimumClassicalStrength,
            Map<String, Integer> minimumClassical,
            List<String> approvedPq,
            List<String> tlsAccepted,
            String tlsStatus,
            String tlsNote,
            List<MilestoneView> milestones,
            List<FrameworkOption> frameworks,
            String standardsRevision,
            List<SourceView> sources) {}

    /** A document a value was read from, when it was checked, and how far it could be verified. */
    public record SourceView(String id, String title, String url, LocalDate checked, String status, String note) {}

    public record MilestoneView(
            String id,
            String label,
            LocalDate date,
            LocalDate publishedDate,
            boolean overridden,
            String action,
            String scope,
            String use,
            String status,
            String quote,
            String source,
            String sourceUrl,
            LocalDate checked,
            boolean passed) {}

    public record FrameworkOption(String id, String name, String status) {}

    public record KeyCount(String name, String readiness, long total) {}

    public record NameCount(String name, long total) {}

    /**
     * What is due by one milestone.
     *
     * @param due certificates whose next deadline falls on or before it: they must move by then
     * @param validAfter of those, the ones still valid after it - caught out unless replaced
     * @param nonCompliant certificates already non-compliant under it
     */
    public record MilestoneRow(
            String id,
            String label,
            LocalDate date,
            String action,
            String status,
            boolean passed,
            boolean counted,
            long due,
            long validAfter,
            long nonCompliant) {}

    public record TrendPoint(LocalDate day, Map<String, Long> counts) {

        public long total() {
            return counts.values().stream().mapToLong(Long::longValue).sum();
        }

        /** The percentage that is non-compliant or quantum-vulnerable. */
        public double needingShare() {
            long total = total();
            long needing = counts.getOrDefault(PqcReadiness.NON_COMPLIANT.name(), 0L)
                    + counts.getOrDefault(PqcReadiness.VULNERABLE.name(), 0L);
            return total == 0 ? 0 : needing * 100.0 / total;
        }
    }

    /** One entity's certificates by class; {@code href} is its page, {@code filter} the drill-down. */
    public record EntityRow(
            String type,
            Long id,
            String name,
            String href,
            String filter,
            long nonCompliant,
            long vulnerable,
            long unknown,
            long hybrid,
            long quantumSafe,
            long total,
            LocalDate migrateBy) {

        public PqcReadiness worst() {
            if (nonCompliant > 0) {
                return PqcReadiness.NON_COMPLIANT;
            }
            if (vulnerable > 0) {
                return PqcReadiness.VULNERABLE;
            }
            if (unknown > 0) {
                return PqcReadiness.UNKNOWN;
            }
            if (hybrid > 0) {
                return PqcReadiness.HYBRID;
            }
            return PqcReadiness.QUANTUM_SAFE;
        }
    }

    public record EndpointSummary(Map<String, Long> byOutcome, List<EndpointRow> recent) {}

    public record EndpointRow(
            Long id,
            Long serverId,
            String serverName,
            String host,
            int port,
            Instant testedAt,
            String testedBy,
            String framework,
            String outcome,
            String outcomeLabel,
            String outcomeStyle,
            String summary,
            Boolean tls13,
            Boolean classicalAccepted,
            Boolean tls12Accepted,
            String preferredGroup,
            List<String> groupsSupported,
            List<String> groupsRefused,
            String certificateKey,
            String certificateSignature,
            String certificateReadiness,
            List<String> chain,
            List<PqcEndpointEvaluator.Check> checks) {}

    /** A server's, a person's or a project's post-quantum section. */
    public record Section(
            Map<String, Long> byReadiness,
            long total,
            List<CertificateRow> certificates,
            List<EndpointRow> endpointTests,
            String filter) {

        public PqcReadiness worst() {
            for (PqcReadiness readiness : PqcReadiness.values()) {
                if (byReadiness.getOrDefault(readiness.name(), 0L) > 0) {
                    return readiness;
                }
            }
            return null;
        }
    }

    public record CertificateRow(
            Long id,
            String subjectDn,
            Instant notAfter,
            String readiness,
            String readinessLabel,
            String readinessStyle,
            String key,
            String signature,
            LocalDate migrateBy,
            String reason) {

        static CertificateRow of(CachedCertificate certificate) {
            PqcReadiness readiness = certificate.getPqcReadiness();
            return new CertificateRow(
                    certificate.getId(),
                    certificate.getSubjectDn(),
                    certificate.getNotAfter(),
                    readiness == null ? null : readiness.name(),
                    readiness == null ? "Not yet classified" : readiness.label(),
                    readiness == null ? "badge bg-secondary-lt" : readiness.style(),
                    certificate.getPqcKey(),
                    certificate.getPqcSignature(),
                    certificate.getPqcMigrateBy(),
                    certificate.getPqcReason());
        }
    }

    // -------------------------------------------------------------------------------------
    // The whole report
    // -------------------------------------------------------------------------------------

    /**
     * The whole report, as worked out at most {@code cert-alert.pqc.report-for} ago - unless the
     * policy, the day or the newest endpoint test has changed since, which shows at once.
     * One request works it out while any others asking at the same time wait for it.
     */
    public Report report() {
        if (reportFor.isZero() || reportFor.isNegative()) {
            return reading.execute(status -> workOut(policies.current(), policies.today()));
        }
        Kept held = fresh(kept);
        if (held != null) {
            return held.report();
        }
        synchronized (working) {
            held = fresh(kept);
            if (held != null) {
                return held.report();
            }
            Instant at = Instant.now(clock);
            Kept made = reading.execute(status -> {
                PqcPolicy policy = policies.current();
                LocalDate today = policies.today();
                return new Kept(workOut(policy, today), policy, today, tests.lastId(), at);
            });
            kept = made;
            return made.report();
        }
    }

    /** {@code held} where it may still be shown, otherwise null. */
    private Kept fresh(Kept held) {
        if (held == null) {
            return null;
        }
        Instant now = Instant.now(clock);
        boolean recent = !now.isBefore(held.at()) && now.isBefore(held.at().plus(reportFor));
        return recent
                && held.policy().equals(policies.current())
                && held.today().equals(policies.today())
                && java.util.Objects.equals(held.lastTest(), tests.lastId())
                ? held
                : null;
    }

    private Report workOut(PqcPolicy policy, LocalDate today) {
        Map<String, Long> byReadiness = readinessMap(certificates.countByReadiness());
        long total = byReadiness.values().stream().mapToLong(Long::longValue).sum();
        long safe = byReadiness.getOrDefault(PqcReadiness.QUANTUM_SAFE.name(), 0L);
        long action = byReadiness.getOrDefault(PqcReadiness.NON_COMPLIANT.name(), 0L)
                + byReadiness.getOrDefault(PqcReadiness.VULNERABLE.name(), 0L);

        return new Report(
                Instant.now(clock),
                policyView(policy, today),
                total,
                classification.staleCount(),
                byReadiness,
                readinessMap(certificates.countServersByReadiness()),
                readinessMap(certificates.countUsersByReadiness()),
                total == 0 ? 0 : (double) safe / total,
                total == 0 ? 0 : (double) action / total,
                certificates.countByKey().stream()
                        .map(row -> new KeyCount(row.getName(), row.getReadiness() == null ? null : row.getReadiness().name(), row.getTotal()))
                        .toList(),
                certificates.countBySignature().stream().map(row -> new NameCount(row.getName(), row.getTotal())).toList(),
                milestones(policy, today),
                trend(policy, today),
                entities(),
                endpoints());
    }

    public PolicyView policyView(PqcPolicy policy, LocalDate today) {
        PqcStandards standards = policy.standards();
        PqcStandards.Framework framework = policy.framework();
        Optional<PqcStandards.Source> source = standards.source(framework.source());
        List<MilestoneView> milestones = new ArrayList<>();
        for (PqcStandards.Milestone milestone : framework.milestones()) {
            Optional<PqcStandards.Source> from = standards.source(milestone.source());
            LocalDate published = policy.published().milestone(milestone.id()).map(PqcStandards.Milestone::date).orElse(milestone.date());
            milestones.add(new MilestoneView(
                    milestone.id(), milestone.label(), milestone.date(), published, policy.overridden(milestone.id()),
                    milestone.action().name(), milestone.scope().name(), milestone.use().name(), milestone.status().label(),
                    milestone.quote(), from.map(PqcStandards.Source::title).orElse(milestone.source()),
                    from.map(PqcStandards.Source::url).orElse(null), milestone.checked(), milestone.date().isBefore(today)));
        }
        return new PolicyView(
                framework.id(),
                framework.name(),
                framework.description(),
                framework.status().label(),
                framework.note(),
                source.map(PqcStandards.Source::title).orElse(framework.source()),
                source.map(PqcStandards.Source::url).orElse(null),
                framework.checked(),
                framework.weakestStatus().label(),
                policy.fromConfiguration(),
                policy.updatedAt(),
                policy.updatedBy(),
                framework.minimumClassicalStrength(),
                framework.minimumClassical(),
                framework.approvedPq().stream().sorted().toList(),
                framework.tls().accepted(),
                framework.tls().status().label(),
                framework.tls().note(),
                milestones,
                standards.frameworks().stream()
                        .map(f -> new FrameworkOption(f.id(), f.name(), f.weakestStatus().label()))
                        .toList(),
                standards.revision(),
                standards.sources().stream()
                        .map(document -> new SourceView(document.id(), document.title(), document.url(), document.checked(),
                                document.status().label(), document.note()))
                        .toList());
    }

    private List<MilestoneRow> milestones(PqcPolicy policy, LocalDate today) {
        List<MilestoneRow> rows = new ArrayList<>();
        for (PqcStandards.Milestone milestone : policy.framework().milestones()) {
            boolean counted = milestone.binding() && milestone.scope().certificates();
            long due = counted ? certificates.countDueBy(milestone.date()) : 0;
            long validAfter = counted
                    ? certificates.countDueByAndValidAfter(milestone.date(),
                            milestone.date().plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant())
                    : 0;
            long nonCompliant = counted ? certificates.countNonCompliantUnder(milestone.id(), PqcReadiness.NON_COMPLIANT) : 0;
            rows.add(new MilestoneRow(milestone.id(), milestone.label(), milestone.date(), milestone.action().name(),
                    milestone.status().label(), milestone.date().isBefore(today), counted, due, validAfter, nonCompliant));
        }
        return rows;
    }

    private List<TrendPoint> trend(PqcPolicy policy, LocalDate today) {
        Map<LocalDate, Map<String, Long>> byDay = new LinkedHashMap<>();
        for (PqcSnapshot snapshot : snapshots.since(policy.framework().id(), today.minusDays(TREND_DAYS))) {
            byDay.computeIfAbsent(snapshot.getDay(), day -> emptyReadinessMap())
                    .put(snapshot.getReadiness().name(), snapshot.getTotal());
        }
        return byDay.entrySet().stream().map(entry -> new TrendPoint(entry.getKey(), entry.getValue())).toList();
    }

    private Map<String, List<EntityRow>> entities() {
        Map<String, List<EntityRow>> entities = new LinkedHashMap<>();
        PageRequest top = PageRequest.of(0, TOP);
        entities.put("servers", certificates.serverProfiles(top).stream()
                .map(p -> row("server", p, "/servers/" + p.getId(), "serverId=" + p.getId())).toList());
        entities.put("people", certificates.userProfiles(top).stream()
                .map(p -> row("person", p, "/users/" + p.getId(), "userId=" + p.getId())).toList());
        if (licensing.shows("projects")) {
            entities.put("projects", worstFirst(combine(
certificates.projectServerProfiles(), certificates.projectMemberProfiles(),
                    p -> String.valueOf(p.getId()),
                    p -> row("project", p, "/projects/" + p.getId(), "projectId=" + p.getId()))));
        }
        entities.put("organizations", worstFirst(combine(
certificates.serverOrganizationProfiles(), certificates.userOrganizationProfiles(),
                p -> p.getName() == null ? "" : p.getName(),
                p -> row("organization", p, null, null))));
        entities.put("subOrganizations", worstFirst(combine(
certificates.serverSubOrganizationProfiles(), certificates.userSubOrganizationProfiles(),
                p -> p.getName() == null ? "" : p.getName(),
                p -> row("sub-organization", p, null, null))));
        return entities;
    }

    /** The kinds of entity, in the order the listings and exports give them. */
    public static final List<String> KINDS = List.of("server", "person", "project", "organization", "sub-organization");

    /**
     * One page of one kind of entity, worst first: the {@code page}th {@code size} of them (PQX-5).
     * Servers and people are paged by the database; projects and organisations - each the sum
     * of a server profile and a people profile, and far fewer - are added up and then paged.
     * Projects answer nothing where projects are not licensed.
     *
     * @param kind one of {@link #KINDS}
     * @throws IllegalArgumentException for any other kind
     */
    @Transactional(readOnly = true)
    public List<EntityRow> entities(String kind, int page, int size) {
        int bounded = Math.max(1, size);
        PageRequest request = PageRequest.of(com.winllc.certalert.web.PageLimits.readable(page, bounded), bounded);
        return switch (kind) {
            case "server" -> certificates.serverProfiles(request).stream()
                    .map(p -> row("server", p, "/servers/" + p.getId(), "serverId=" + p.getId())).toList();
            case "person" -> certificates.userProfiles(request).stream()
                    .map(p -> row("person", p, "/users/" + p.getId(), "userId=" + p.getId())).toList();
            case "project" -> !licensing.shows("projects") ? List.of() : pageOf(combine(
                    certificates.projectServerProfiles(), certificates.projectMemberProfiles(),
                    p -> String.valueOf(p.getId()), p -> row("project", p, "/projects/" + p.getId(), "projectId=" + p.getId())),
                    request);
            case "organization" -> pageOf(combine(
                    certificates.serverOrganizationProfiles(), certificates.userOrganizationProfiles(),
                    p -> p.getName() == null ? "" : p.getName(), p -> row("organization", p, null, null)), request);
            case "sub-organization" -> pageOf(combine(
                    certificates.serverSubOrganizationProfiles(), certificates.userSubOrganizationProfiles(),
                    p -> p.getName() == null ? "" : p.getName(), p -> row("sub-organization", p, null, null)), request);
            default -> throw new IllegalArgumentException(
                    "No such kind of entity: " + kind + "; one of " + String.join(", ", KINDS));
        };
    }

    /**
     * Every kind's entities, worst first within each kind, in {@link #KINDS} order, at most
     * {@code limit} in all; {@code truncated} where there were more. What the entity export and
     * the PDF report list, read no further than they will write.
     */
    @Transactional(readOnly = true)
    public Listed entitiesUpTo(int limit, int perKind) {
        List<EntityRow> rows = new ArrayList<>();
        boolean truncated = false;
        for (String kind : KINDS) {
            int room = Math.min(perKind, limit - rows.size());
            if (room <= 0) {
                truncated = truncated || !entities(kind, 0, 1).isEmpty();
                continue;
            }
            // One more than there is room for, to know whether anything was left out.
            List<EntityRow> some = entities(kind, 0, room + 1);
            truncated = truncated || some.size() > room;
            rows.addAll(some.size() > room ? some.subList(0, room) : some);
        }
        return new Listed(List.copyOf(rows), truncated);
    }

    /** Entities as listed, and whether any were left out. */
    public record Listed(List<EntityRow> rows, boolean truncated) {}

    private static List<EntityRow> pageOf(List<EntityRow> rows, PageRequest request) {
        List<EntityRow> sorted = rows.stream().sorted(WORST_FIRST).toList();
        long from = request.getOffset();
        if (from >= sorted.size()) {
            return List.of();
        }
        return sorted.subList((int) from, (int) Math.min(sorted.size(), from + request.getPageSize()));
    }

    private static final Comparator<EntityRow> WORST_FIRST = Comparator
            .comparingLong(EntityRow::nonCompliant).reversed()
            .thenComparing(Comparator.comparingLong(EntityRow::vulnerable).reversed())
            .thenComparing(Comparator.comparingLong(EntityRow::unknown).reversed())
            .thenComparing(Comparator.comparingLong(EntityRow::total).reversed());

    private static List<EntityRow> worstFirst(List<EntityRow> rows) {
        return rows.stream().sorted(WORST_FIRST).limit(TOP).toList();
    }

    /** Two profiles of the same entities - its servers' and its people's - added together. */
    private static List<EntityRow> combine(
            List<PqcReportRepository.Profile> first,
            List<PqcReportRepository.Profile> second,
            Function<PqcReportRepository.Profile, String> key,
            Function<PqcReportRepository.Profile, EntityRow> toRow) {
        Map<String, EntityRow> combined = new LinkedHashMap<>();
        for (List<PqcReportRepository.Profile> profiles : List.of(first, second)) {
            for (PqcReportRepository.Profile profile : profiles) {
                EntityRow row = toRow.apply(profile);
                combined.compute(key.apply(profile), (k, sofar) -> sofar == null ? row : sum(sofar, row));
            }
        }
        return new ArrayList<>(combined.values());
    }

    private static EntityRow sum(EntityRow a, EntityRow b) {
        LocalDate migrateBy = a.migrateBy() == null ? b.migrateBy()
                : b.migrateBy() == null ? a.migrateBy() : a.migrateBy().isBefore(b.migrateBy()) ? a.migrateBy() : b.migrateBy();
        return new EntityRow(a.type(), a.id(), a.name(), a.href(), a.filter(),
                a.nonCompliant() + b.nonCompliant(), a.vulnerable() + b.vulnerable(), a.unknown() + b.unknown(),
                a.hybrid() + b.hybrid(), a.quantumSafe() + b.quantumSafe(), a.total() + b.total(), migrateBy);
    }

    private static EntityRow row(String type, PqcReportRepository.Profile profile, String href, String filter) {
        String name = profile.getName() == null || profile.getName().isBlank() ? "(none recorded)" : profile.getName();
        return new EntityRow(type, profile.getId(), name, href, filter,
                value(profile.getNonCompliant()), value(profile.getVulnerable()), value(profile.getUnknown()),
                value(profile.getHybrid()), value(profile.getQuantumSafe()), value(profile.getTotal()), profile.getMigrateBy());
    }

    private static long value(Long count) {
        return count == null ? 0 : count;
    }

    private EndpointSummary endpoints() {
        Map<String, Long> byOutcome = new LinkedHashMap<>();
        for (PqcEndpointTest.Outcome outcome : PqcEndpointTest.Outcome.values()) {
            byOutcome.put(outcome.name(), 0L);
        }
        // Counted in the database, over every tested server: counted from a page of tests read
        // here, a fleet larger than the page was reported short with nothing to say so.
        tests.countLatestPerServerByOutcome().forEach(row -> byOutcome.put(row.getOutcome().name(), row.getTotal()));
        List<EndpointRow> recent = tests.findLatestPerServer(PageRequest.of(0, 20)).stream().map(this::endpointRow).toList();
        return new EndpointSummary(byOutcome, recent);
    }

    // -------------------------------------------------------------------------------------
    // One entity
    // -------------------------------------------------------------------------------------

    @Transactional(readOnly = true)
    public Section server(Long serverId) {
        List<CachedCertificate> held = certificates.findForServer(serverId);
        return new Section(
                readinessMap(certificates.countForServer(serverId)),
                held.size(),
                held.stream().map(CertificateRow::of).toList(),
                tests.findForServer(serverId, PageRequest.of(0, 10)).stream().map(this::endpointRow).toList(),
                "serverId=" + serverId);
    }

    @Transactional(readOnly = true)
    public Section user(Long userId) {
        List<CachedCertificate> held = certificates.findForUser(userId);
        return new Section(
                readinessMap(certificates.countForUser(userId)),
                held.size(),
                held.stream().map(CertificateRow::of).toList(),
                List.of(),
                "userId=" + userId);
    }

    /** A project: its servers' certificates and its members', and its servers' latest endpoint tests. */
    @Transactional(readOnly = true)
    public Section project(Long projectId) {
        // This project's profiles only, grouped in the database (PQX-8): not every project's,
        // added up and then all but one thrown away.
        List<EntityRow> profile = combine(
                certificates.projectServerProfile(projectId), certificates.projectMemberProfile(projectId),
                p -> String.valueOf(p.getId()), p -> row("project", p, null, null));
        Map<String, Long> byReadiness = emptyReadinessMap();
        long total = 0;
        if (!profile.isEmpty()) {
            EntityRow row = profile.getFirst();
            byReadiness.put(PqcReadiness.NON_COMPLIANT.name(), row.nonCompliant());
            byReadiness.put(PqcReadiness.VULNERABLE.name(), row.vulnerable());
            byReadiness.put(PqcReadiness.UNKNOWN.name(), row.unknown());
            byReadiness.put(PqcReadiness.HYBRID.name(), row.hybrid());
            byReadiness.put(PqcReadiness.QUANTUM_SAFE.name(), row.quantumSafe());
            total = row.total();
        }
        return new Section(byReadiness, total, List.of(), List.of(), "projectId=" + projectId);
    }

    @Transactional(readOnly = true)
    public List<EndpointRow> endpointTests(Long serverId, int limit) {
        return tests.findForServer(serverId, PageRequest.of(0, Math.max(1, limit))).stream().map(this::endpointRow).toList();
    }

    @Transactional(readOnly = true)
    public List<EndpointRow> recentEndpointTests(int limit) {
        return tests.findRecent(PageRequest.of(0, Math.max(1, limit))).stream().map(this::endpointRow).toList();
    }

    public EndpointRow endpointRow(PqcEndpointTest test) {
        PqcStandards standards = policies.standards();
        String serverName = test.getServer().getCommonName() != null ? test.getServer().getCommonName()
                : test.getServer().getUid() != null ? test.getServer().getUid() : test.getServer().getDn();
        return new EndpointRow(
                test.getId(),
                test.getServer().getId(),
                serverName,
                test.getHost(),
                test.getPort(),
                test.getTestedAt(),
                test.getTestedBy(),
                test.getFramework(),
                test.getOutcome().name(),
                test.getOutcome().label(),
                test.getOutcome().style(),
                test.getSummary(),
                test.getTls13(),
                test.getClassicalAccepted(),
                test.getTls12Accepted(),
                test.getPreferredGroup() == null ? null : standards.group(test.getPreferredGroup())
                        .map(PqcStandards.TlsGroup::display).orElse("0x%04X".formatted(test.getPreferredGroup())),
                groupNames(standards, test.getGroupsSupported()),
                groupNames(standards, test.getGroupsRefused()),
                test.getCertificateKey(),
                test.getCertificateSignature(),
                test.getCertificateReadiness() == null ? null : test.getCertificateReadiness().label(),
                test.getChain() == null ? List.of() : List.of(test.getChain().split("\n")),
                checks(test.getChecks()));
    }

    private List<PqcEndpointEvaluator.Check> checks(String stored) {
        if (stored == null || stored.isBlank()) {
            return List.of();
        }
        try {
            return json.readValue(stored, new TypeReference<List<PqcEndpointEvaluator.Check>>() {});
        } catch (RuntimeException e) {
            // Shown as no checks, which is not what the test found: say so where it can be seen.
            log.warn("The stored checks of a post-quantum TLS test could not be read ({} characters): {}",
                    stored.length(), e.toString());
            return List.of();
        }
    }

    private static List<String> groupNames(PqcStandards standards, String codes) {
        if (codes == null || codes.isBlank()) {
            return List.of();
        }
        List<String> names = new ArrayList<>();
        for (String code : codes.split(",")) {
            try {
                int value = Integer.parseInt(code.trim());
                names.add(standards.group(value).map(PqcStandards.TlsGroup::display).orElse("0x%04X".formatted(value)));
            } catch (NumberFormatException e) {
                // A truncated list; what is there is still worth showing.
            }
        }
        return names;
    }

    // -------------------------------------------------------------------------------------

    private static Map<String, Long> emptyReadinessMap() {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (PqcReadiness readiness : PqcReadiness.values()) {
            counts.put(readiness.name(), 0L);
        }
        return counts;
    }

    /** Every class, worst first, with zeroes; what was never classified under its own key. */
    private static Map<String, Long> readinessMap(List<PqcReportRepository.ReadinessCount> rows) {
        Map<String, Long> counts = emptyReadinessMap();
        for (PqcReportRepository.ReadinessCount row : rows) {
            String key = row.getReadiness() == null ? "UNCLASSIFIED" : row.getReadiness().name();
            counts.merge(key, row.getTotal(), Long::sum);
        }
        if (!counts.containsKey("UNCLASSIFIED")) {
            counts.put("UNCLASSIFIED", 0L);
        }
        return counts;
    }

    /** The labels for the page, in report order. */
    public static Map<String, PqcReadiness> classes() {
        return java.util.Arrays.stream(PqcReadiness.values())
                .collect(Collectors.toMap(PqcReadiness::name, r -> r, (a, b) -> a, LinkedHashMap::new));
    }
}
