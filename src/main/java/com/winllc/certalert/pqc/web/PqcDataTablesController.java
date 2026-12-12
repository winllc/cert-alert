package com.winllc.certalert.pqc.web;

import com.winllc.certalert.api.ApiProperties;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.PqcReadiness;
import com.winllc.certalert.inventory.CertificateFilter;
import com.winllc.certalert.inventory.CertificateInventory;
import com.winllc.certalert.license.RequiresFeature;
import com.winllc.certalert.pqc.PqcReportRepository;
import jakarta.validation.Valid;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Map;
import org.springframework.data.jpa.datatables.mapping.DataTablesInput;
import org.springframework.data.jpa.datatables.mapping.DataTablesOutput;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * The Post-quantum page's drill-down: certificates in a DataTables table, paged, ordered and
 * searched by the database, narrowed by the inventory's own filters - so a click on "due by
 * 2030" or on one server's row is the same {@code pqc}, {@code pqcDueBy} or {@code serverId}
 * the inventory, its export and the API take.
 */
@RestController
@RequiresFeature("risky-names")
public class PqcDataTablesController {

    /** The drill-down table's columns (pqc.js); the holder and the reason are worked out, not stored. */
    static final Map<String, String> COLUMNS = Map.of(
            "subjectDn", "subjectDn",
            "pqcReadiness", "pqcReadiness",
            "pqcKey", "pqcKey",
            "pqcSignature", "pqcSignature",
            "pqcMigrateBy", "pqcMigrateBy",
            "notAfter", "notAfter");

    private final PqcReportRepository certificates;
    private final CertificateInventory inventory;
    private final ApiProperties apiProperties;
    private final com.winllc.certalert.web.DataTablesDraws draws;

    public PqcDataTablesController(
            PqcReportRepository certificates,
            CertificateInventory inventory,
            ApiProperties apiProperties,
            com.winllc.certalert.web.DataTablesDraws draws) {
        this.draws = draws;
        this.certificates = certificates;
        this.inventory = inventory;
        this.apiProperties = apiProperties;
    }

    /** One row of the table. */
    public record Row(
            Long id,
            String holderType,
            Long holderId,
            String holder,
            String subjectDn,
            Instant notAfter,
            String pqcReadiness,
            String readinessLabel,
            String readinessStyle,
            String pqcKey,
            String pqcSignature,
            LocalDate pqcMigrateBy,
            String pqcReason) {

        static Row of(CachedCertificate certificate) {
            DirectoryServer server = certificate.getServer();
            DirectoryUser user = certificate.getUser();
            PqcReadiness readiness = certificate.getPqcReadiness();
            return new Row(
                    certificate.getId(),
                    server != null ? "server" : "person",
                    server != null ? server.getId() : user != null ? user.getId() : null,
                    server != null ? firstOf(server.getCommonName(), server.getUid(), server.getDn())
                            : user != null ? firstOf(user.getDisplayName(), user.getCommonName(), user.getUid(), user.getDn()) : null,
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

        private static String firstOf(String... values) {
            for (String value : values) {
                if (value != null && !value.isBlank()) {
                    return value;
                }
            }
            return null;
        }
    }

    @PostMapping("/api/v1/datatables/pqc/certificates")
    @org.springframework.transaction.annotation.Transactional(
            readOnly = true, timeoutString = "${cert-alert.api.table-query-timeout-seconds:30}")
    public DataTablesOutput<Row> certificates(@Valid @RequestBody DataTablesInput input, CertificateFilter filter) {
        com.winllc.certalert.web.DataTablesRequests.bounded(input, apiProperties.getMaxPageSize(), COLUMNS);
        return draws.draw("pqc-certificates", certificates, certificates::count, input,
                inventory.specificationFor(filter), Row::of);
    }
}
