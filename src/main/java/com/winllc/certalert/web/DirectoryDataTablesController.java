package com.winllc.certalert.web;

import com.winllc.certalert.api.ApiProperties;
import com.winllc.certalert.domain.CertificateRisk;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryEntry;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.license.Licensing;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectorySpecifications;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ServerContactRepository;
import com.winllc.certalert.web.dto.DirectoryServerRow;
import com.winllc.certalert.web.dto.DirectoryUserRow;
import jakarta.validation.Valid;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.data.jpa.datatables.mapping.DataTablesInput;
import org.springframework.data.jpa.datatables.mapping.DataTablesOutput;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Serves the two search tables.
 *
 * <p>DataTables posts its own state - paging, ordering, global search and per-column
 * search - as the JSON body, which the library turns into the query. The extra filters
 * this application adds ride along as query parameters and become an additional
 * {@link Specification}, so the two concerns never have to know about each other.
 *
 * <p>Rows are converted to DTOs inside the repository call. That keeps lazy associations
 * out of the JSON and means the table never triggers a query per row.
 */
@RestController
@RequestMapping("/api/v1/datatables")
public class DirectoryDataTablesController {

    private final DirectoryUserRepository userRepository;
    private final DirectoryServerRepository serverRepository;
    private final ServerContactRepository contactRepository;
    private final Licensing licensing;
    private final ApiProperties apiProperties;
    private final Clock clock;
    private final DataTablesDraws draws;

    public DirectoryDataTablesController(
            DirectoryUserRepository userRepository,
            DirectoryServerRepository serverRepository,
            ServerContactRepository contactRepository,
            Licensing licensing,
            ApiProperties apiProperties,
            Clock clock,
            DataTablesDraws draws) {
        this.userRepository = userRepository;
        this.serverRepository = serverRepository;
        this.contactRepository = contactRepository;
        this.licensing = licensing;
        this.apiProperties = apiProperties;
        this.clock = clock;
        this.draws = draws;
    }

    @PostMapping("/users")
    @org.springframework.transaction.annotation.Transactional(
            readOnly = true, timeoutString = "${cert-alert.api.table-query-timeout-seconds:30}")
    public DataTablesOutput<DirectoryUserRow> users(
            @Valid @RequestBody DataTablesInput input,
            @RequestParam(required = false) List<CertificateStatus> certificateStatus,
            @RequestParam(required = false) Boolean expired,
            @RequestParam(required = false) boolean hideExpired,
            @RequestParam(required = false) Integer expiringWithinDays,
            @RequestParam(required = false) Boolean hasCertificates,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate latestExpiryFrom,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate latestExpiryTo,
            @RequestParam(required = false) String poc,
            @RequestParam(required = false) String risk,
            @RequestParam(required = false) Long projectId) {

        DataTablesRequests.bounded(input, apiProperties.getMaxPageSize(), DataTablesRequests.USERS);
        Specification<DirectoryUser> filter =
                certificateFilter(certificateStatus, expired, hideExpired, expiringWithinDays, hasCertificates);
        filter = filter.and(latestExpiryFilter(latestExpiryFrom, latestExpiryTo));
        // On this table a point of contact is what somebody is, not what they have: the
        // search is over the values a serverPOC could name them by.
        filter = filter.and(DirectorySpecifications.namedAsPointOfContactBy(poc));
        filter = filter.and(riskFilter(risk));
        filter = filter.and(DirectorySpecifications.inProject(projectFilter(projectId), "members"));
        return draws.draw("users", userRepository, userRepository::count, input, filter, DirectoryUserRow::from);
    }

    @PostMapping("/servers")
    @org.springframework.transaction.annotation.Transactional(
            readOnly = true, timeoutString = "${cert-alert.api.table-query-timeout-seconds:30}")
    public DataTablesOutput<DirectoryServerRow> servers(
            @Valid @RequestBody DataTablesInput input,
            @RequestParam(required = false) List<CertificateStatus> certificateStatus,
            @RequestParam(required = false) Boolean expired,
            @RequestParam(required = false) boolean hideExpired,
            @RequestParam(required = false) Integer expiringWithinDays,
            @RequestParam(required = false) Boolean hasCertificates,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate latestExpiryFrom,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate latestExpiryTo,
            @RequestParam(required = false) String poc,
            @RequestParam(required = false) String pocEmail,
            @RequestParam(required = false) Long pocUserId,
            @RequestParam(required = false) String risk,
            @RequestParam(required = false) Long projectId) {

        DataTablesRequests.bounded(input, apiProperties.getMaxPageSize(), DataTablesRequests.SERVERS);
        Specification<DirectoryServer> filter =
                certificateFilter(certificateStatus, expired, hideExpired, expiringWithinDays, hasCertificates);
        filter = filter.and(latestExpiryFilter(latestExpiryFrom, latestExpiryTo));
        filter = filter.and(pointOfContactFilter(poc != null ? poc : pocEmail, pocUserId));
        filter = filter.and(riskFilter(risk));
        filter = filter.and(DirectorySpecifications.inProject(projectFilter(projectId), "servers"));

        return withContactCounts(
                draws.draw("servers", serverRepository, serverRepository::count, input, filter, DirectoryServerRow::from));
    }

    /**
     * Fills in how many contacts each row on this page has.
     *
     * <p>One query for the page, rather than a count subquery mapped onto the entity: that
     * would be the same count, charged to every select of a server anywhere in the
     * application, the hourly sweep of a hundred thousand of them included.
     */
    private DataTablesOutput<DirectoryServerRow> withContactCounts(DataTablesOutput<DirectoryServerRow> output) {
        List<DirectoryServerRow> rows = output.getData();
        if (rows == null || rows.isEmpty()) {
            return output;
        }
        Map<Long, Integer> counts = ServerContactRepository.asMap(
                contactRepository.countByServerIdIn(rows.stream().map(DirectoryServerRow::id).toList()));
        output.setData(rows.stream()
                .map(row -> row.withManagedContactCount(counts.getOrDefault(row.id(), 0)))
                .toList());
        return output;
    }

    /**
     * Restricts to the servers a person is the contact for.
     *
     * <p>The table may name that person by a literal {@code serverPOC} value, or by id. An
     * id is resolved here into every value that could name them - their addresses and the
     * forms of their name - because the FSD schema says {@code serverPOC} carries a name
     * while directories in practice often carry an address. Resolving server-side also
     * means the browser never has to know what the join key is.
     */
    private Specification<DirectoryServer> pointOfContactFilter(String poc, Long pocUserId) {
        if (poc != null && !poc.isBlank()) {
            // Typed rather than followed: a partial match, because somebody searching a
            // table types "chase" or "@ops", not the whole value the directory holds.
            return DirectorySpecifications.pointOfContactLike(poc);
        }
        if (pocUserId == null) {
            return DirectorySpecifications.unfiltered();
        }
        // A person with no name or address of any kind can still be a contact: one added
        // here is linked to them by id, which is why the id goes to the specification too.
        Set<String> identifiers = userRepository.findIdentifiersById(pocUserId);
        return DirectorySpecifications.pointOfContactOf(pocUserId, identifiers);
    }

    /**
     * The day everything an entry publishes has run out by, as a range of whole days.
     *
     * <p>Both ends are inclusive of the day named, which is what somebody typing two dates
     * into a form means by them: the upper bound is the start of the following day, so a
     * certificate expiring at any hour of it is still inside the range.
     */
    /**
     * Entries holding a certificate whose names are worth a second look. {@code any} is
     * every flag; a flag's own name is that one.
     */
    private <T extends DirectoryEntry> Specification<T> riskFilter(String risk) {
        // Risk analysis is a licensed feature: without it there is nothing to filter on.
        if (risk == null || risk.isBlank() || !licensing.shows("risky-names")) {
            return DirectorySpecifications.unfiltered();
        }
        if (risk.equalsIgnoreCase("any")) {
            return DirectorySpecifications.hasRiskyCertificate(null);
        }
        try {
            return DirectorySpecifications.hasRiskyCertificate(
                    CertificateRisk.valueOf(risk.trim().toUpperCase(Locale.ROOT)));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("'%s' is not a kind of certificate risk".formatted(risk));
        }
    }

    /** A project to filter by, while projects are licensed; none otherwise. */
    private Long projectFilter(Long projectId) {
        return projectId != null && licensing.shows("projects") ? projectId : null;
    }

    private <T extends DirectoryEntry> Specification<T> latestExpiryFilter(LocalDate from, LocalDate to) {
        LocalDate first = com.winllc.certalert.inventory.FilterBounds.date(from);
        LocalDate last = com.winllc.certalert.inventory.FilterBounds.date(to);
        return DirectorySpecifications.latestExpiryBetween(
                first == null ? null : first.atStartOfDay(ZoneOffset.UTC).toInstant(),
                last == null ? null : last.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant());
    }

    private <T extends DirectoryEntry> Specification<T> certificateFilter(
            List<CertificateStatus> statuses,
            Boolean expired,
            boolean hideExpired,
            Integer expiringWithinDays,
            Boolean hasCertificates) {

        List<Specification<T>> parts = new ArrayList<>();
        if (statuses != null && !statuses.isEmpty()) {
            parts.add(DirectorySpecifications.certificateStatusIn(statuses));
        }
        if (expired != null) {
            parts.add(DirectorySpecifications.expired(expired));
        }
        if (hideExpired) {
            parts.add(DirectorySpecifications.withoutExpired());
        }
        if (expiringWithinDays != null && expiringWithinDays > 0) {
            parts.add(DirectorySpecifications.expiringWithinDays(
                    com.winllc.certalert.inventory.FilterBounds.days(expiringWithinDays), Instant.now(clock)));
        }
        if (hasCertificates != null) {
            parts.add(DirectorySpecifications.hasCertificates(hasCertificates));
        }

        Specification<T> combined = DirectorySpecifications.unfiltered();
        for (Specification<T> part : parts) {
            combined = combined.and(part);
        }
        return combined;
    }
}
