package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.export.CertificateExport;
import com.winllc.certalert.export.CsvTableWriter;
import com.winllc.certalert.export.TableWriter;
import com.winllc.certalert.export.XlsxTableWriter;
import com.winllc.certalert.inventory.CertificateFilter;
import com.winllc.certalert.inventory.CertificateInventory;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;

/**
 * The post-quantum report as files, in the formats the inventory export writes (CSV and
 * Excel):
 *
 * <ul>
 *   <li><b>The cryptographic inventory</b>, one row per certificate, modelled on the inventory
 *       OMB M-23-02 asks agencies for: where the certificate is (its holder and their
 *       organisation), what it protects (signing or key establishment), its algorithms with
 *       their identifiers and key size, its validity, and the post-quantum verdict with the date
 *       it must move by and why.
 *   <li><b>The entity summary</b>, one row per server, person, project, organisation and
 *       sub-organisation, worst first.
 * </ul>
 *
 * <p>Formula-looking text is neutralised as in every export ({@link TableWriter}).
 */
@Service
public class PqcExport {

    static final List<String> INVENTORY_COLUMNS = List.of(
            "Holder type", "Holder", "Holder DN", "Duty organization", "Duty sub-organization", "Points of contact",
            "Subject DN", "Issuer DN", "Serial number", "SHA-256 fingerprint", "Not before (UTC)", "Not after (UTC)",
            "Function", "Public key algorithm", "Key size", "Public key OID", "Signature algorithm", "Signature OID",
            "Hash algorithm", "Post-quantum readiness", "Post-quantum key", "Post-quantum signature", "Migrate by",
            "Milestone", "Reason", "Framework", "Classified (UTC)");

    static final List<String> ENTITY_COLUMNS = List.of(
            "Type", "Name", "Certificates", "Non-compliant", "Quantum-vulnerable", "Unknown", "Hybrid / transitional",
            "Quantum-safe", "Earliest migrate by", "Worst");

    private static final DateTimeFormatter FILE_STAMP =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC);

    private final CertificateInventory inventory;
    private final CertificateExport certificateExport;
    private final PqcReportService reports;
    private final PqcPolicyService policies;
    private final Clock clock;

    public PqcExport(
            CertificateInventory inventory,
            CertificateExport certificateExport,
            PqcReportService reports,
            PqcPolicyService policies,
            Clock clock) {
        this.inventory = inventory;
        this.certificateExport = certificateExport;
        this.reports = reports;
        this.policies = policies;
        this.clock = clock;
    }

    /** {@code certalert-pqc-inventory-20261203-142233.csv}. */
    public String fileName(String what, CertificateExport.Format format) {
        return "certalert-pqc-" + what + "-" + FILE_STAMP.format(Instant.now(clock)) + "." + format.extension();
    }

    /** Writes the certificate-level inventory, at most {@code limit} rows, and says how many. */
    public long writeInventory(CertificateFilter filter, CertificateExport.Format format, long limit, String by, OutputStream out)
            throws IOException {
        PqcPolicy policy = policies.current();
        Map<String, String> about = about(by, policy);
        Map<String, Object> described = filter == null ? Map.of() : filter.describe();
        about.put("Filters", described.isEmpty() ? "none"
                : described.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining("; ")));
        TableWriter writer = writer(format, out, about);
        writer.header(INVENTORY_COLUMNS);
        long written;
        try {
            written = inventory.forEachCertificate(filter, Sort.by(Sort.Order.asc("pqcMigrateBy"), Sort.Order.asc("id")),
                    limit, certificate -> inventoryRow(certificate, policy), cells -> {
                        try {
                            writer.row(cells);
                        } catch (IOException e) {
                            throw new UncheckedIOException(e);
                        }
                    });
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
        writer.close();
        return written;
    }

    /** Writes the entity-level summary, and says how many rows. */
    public long writeEntities(CertificateExport.Format format, String by, OutputStream out) throws IOException {
        Map<String, String> about = about(by, policies.current());
        TableWriter writer = writer(format, out, about);
        writer.header(ENTITY_COLUMNS);
        long written = 0;
        for (PqcReportService.EntityRow row : reports.allEntities()) {
            writer.row(Arrays.asList(
                    TableWriter.text(row.type()),
                    TableWriter.text(row.name()),
                    TableWriter.number(row.total()),
                    TableWriter.number(row.nonCompliant()),
                    TableWriter.number(row.vulnerable()),
                    TableWriter.number(row.unknown()),
                    TableWriter.number(row.hybrid()),
                    TableWriter.number(row.quantumSafe()),
                    TableWriter.text(row.migrateBy() == null ? null : row.migrateBy().toString()),
                    TableWriter.text(row.worst().label())));
            written++;
        }
        writer.close();
        return written;
    }

    private Map<String, String> about(String by, PqcPolicy policy) {
        Map<String, String> about = new LinkedHashMap<>();
        about.put("Exported", Instant.now(clock).toString());
        about.put("By", by == null ? "" : by);
        about.put("Framework", policy.framework().name() + " (" + policy.framework().weakestStatus().label().toLowerCase() + ")");
        about.put("Standards revision", policy.standards().revision());
        return about;
    }

    private TableWriter writer(CertificateExport.Format format, OutputStream out, Map<String, String> about) throws IOException {
        return format == CertificateExport.Format.XLSX
                ? new XlsxTableWriter(out, about, certificateExport.marking())
                : new CsvTableWriter(out);
    }

    static List<TableWriter.Cell> inventoryRow(CachedCertificate certificate, PqcPolicy policy) {
        DirectoryUser user = certificate.getUser();
        DirectoryServer server = certificate.getServer();
        String holder = server != null ? firstOf(server.getCommonName(), server.getUid(), server.getDn())
                : user != null ? firstOf(user.getDisplayName(), user.getCommonName(), user.getUid(), user.getDn()) : null;
        String function = switch (certificate.getUse()) {
            case SIGNING -> "Digital signature";
            case ENCRYPTION -> "Key establishment";
            case DUAL -> "Digital signature and key establishment";
            case OTHER -> "Certificate or CRL signing";
            case UNSPECIFIED -> "Unspecified";
        };
        return Arrays.asList(
                TableWriter.text(server != null ? "Server" : "Person"),
                TableWriter.text(holder),
                TableWriter.text(server != null ? server.getDn() : user != null ? user.getDn() : null),
                TableWriter.text(server != null ? server.getDutyOrganization() : user != null ? user.getDutyOrganization() : null),
                TableWriter.text(server != null ? server.getDutySubOrganization() : user != null ? user.getDutySubOrganization() : null),
                TableWriter.text(server != null ? server.getServerPocDisplay() : null),
                TableWriter.text(certificate.getSubjectDn()),
                TableWriter.text(certificate.getIssuerDn()),
                TableWriter.text(certificate.getSerialNumber()),
                TableWriter.text(certificate.getSha256Fingerprint()),
                TableWriter.time(certificate.getNotBefore()),
                TableWriter.time(certificate.getNotAfter()),
                TableWriter.text(function),
                TableWriter.text(certificate.getKeyAlgorithm()),
                TableWriter.number(certificate.getKeySize()),
                TableWriter.text(certificate.getKeyAlgorithmOid()),
                TableWriter.text(certificate.getSignatureAlgorithm()),
                TableWriter.text(certificate.getSignatureAlgorithmOid()),
                TableWriter.text(certificate.getHashAlgorithm()),
                TableWriter.text(certificate.getPqcReadiness() == null ? "Not yet classified" : certificate.getPqcReadiness().label()),
                TableWriter.text(certificate.getPqcKey()),
                TableWriter.text(certificate.getPqcSignature()),
                TableWriter.text(certificate.getPqcMigrateBy() == null ? null : certificate.getPqcMigrateBy().toString()),
                TableWriter.text(certificate.getPqcMilestone() == null ? null
                        : policy.framework().milestone(certificate.getPqcMilestone()).map(PqcStandards.Milestone::label)
                                .orElse(certificate.getPqcMilestone())),
                TableWriter.text(certificate.getPqcReason()),
                TableWriter.text(policy.framework().name()),
                TableWriter.time(certificate.getPqcClassifiedAt()));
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
