package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.export.CertificateExport;
import com.winllc.certalert.domain.PqcReadiness;
import com.winllc.certalert.export.CsvTableWriter;
import com.winllc.certalert.export.PdfReportWriter;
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
import java.util.Locale;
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
 *
 * <p>And the whole report as one PDF ({@link #writeReport}): what it is and who asked, the
 * page's headline counts, by class and by milestone, the entity summary, and the inventory's
 * certificates in a readable subset of its columns - for somebody who has to hand the report
 * on rather than work in it.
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

    /** The PDF report's title, on its first page, in its properties and in every page's footer. */
    static final String REPORT_TITLE = "Post-quantum readiness report";

    /**
     * The PDF report's certificate columns: eight of the inventory's twenty-seven, the ones the
     * Post-quantum page's own table shows, so a landscape page holds them at a size that can be
     * read. Who holds it and what it is (holder, subject); what a quantum computer breaks (the
     * public key, with its size, and the issuer's signature); the verdict and when it falls due
     * (class, migrate-by date, the milestone that sets it); and when it expires anyway - which
     * says whether renewal will do or it has to be replaced early. Left to the CSV and Excel
     * inventory: the holder's DN and organisation, contacts, issuer, serial, fingerprint, OIDs,
     * hash, the separate key and signature verdicts (the class already combines them), the
     * framework (in the title block) and the reason, a sentence per row that would triple the
     * report's length.
     */
    static final List<String> REPORT_CERTIFICATE_COLUMNS = List.of(
            "Holder", "Subject DN", "Public key", "Signature algorithm", "Post-quantum readiness", "Migrate by",
            "Milestone", "Not after (UTC)");

    private static final List<PdfReportWriter.Column> REPORT_CERTIFICATE_LAYOUT = List.of(
            PdfReportWriter.Column.text("Holder", 1.0f),
            PdfReportWriter.Column.text("Subject DN", 2.4f),
            PdfReportWriter.Column.text("Public key", 1.0f),
            PdfReportWriter.Column.text("Signature algorithm", 1.15f),
            PdfReportWriter.Column.text("Post-quantum readiness", 1.1f),
            PdfReportWriter.Column.text("Migrate by", 0.8f),
            PdfReportWriter.Column.text("Milestone", 1.75f),
            PdfReportWriter.Column.text("Not after (UTC)", 0.95f));

    private static final List<PdfReportWriter.Column> REPORT_ENTITY_LAYOUT = List.of(
            PdfReportWriter.Column.text("Type", 1.1f),
            PdfReportWriter.Column.text("Name", 2.8f),
            PdfReportWriter.Column.number("Certificates", 0.95f),
            PdfReportWriter.Column.number("Non-compliant", 0.95f),
            PdfReportWriter.Column.number("Quantum-vulnerable", 0.95f),
            PdfReportWriter.Column.number("Unknown", 0.95f),
            PdfReportWriter.Column.number("Hybrid / transitional", 0.95f),
            PdfReportWriter.Column.number("Quantum-safe", 0.95f),
            PdfReportWriter.Column.text("Earliest migrate by", 1.0f),
            PdfReportWriter.Column.text("Worst", 1.3f));

    private static final DateTimeFormatter REPORT_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);

    private static final DateTimeFormatter REPORT_EXPORTED =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneOffset.UTC);

    /** Soonest migrate-by date first: the inventory export's order, and the report's. */
    private static final Sort INVENTORY_ORDER = Sort.by(Sort.Order.asc("pqcMigrateBy"), Sort.Order.asc("id"));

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
        return fileName(what, format.extension());
    }

    /** {@code certalert-pqc-report-20261203-142233.pdf}. */
    public String fileName(String what, String extension) {
        return "certalert-pqc-" + what + "-" + FILE_STAMP.format(Instant.now(clock)) + "." + extension;
    }

    /** Writes the certificate-level inventory, at most {@code limit} rows, and says how many. */
    public long writeInventory(CertificateFilter filter, CertificateExport.Format format, long limit, String by, OutputStream out)
            throws IOException {
        PqcPolicy policy = policies.current();
        Map<String, String> about = about(by, policy);
        about.put("Filters", filters(filter));
        TableWriter writer = writer(format, out, about);
        writer.header(INVENTORY_COLUMNS);
        long written;
        try {
            written = inventory.forEachCertificate(filter, INVENTORY_ORDER,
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

    /**
     * Writes the entity-level summary, at most {@code limit} rows (the export cap), and says how
     * many. The rows come from {@link #entitiesFor(int)}, read before the response starts so
     * whether any were left out can go in its headers.
     */
    public long writeEntities(CertificateExport.Format format, String by, List<PqcReportService.EntityRow> rows,
            OutputStream out) throws IOException {
        Map<String, String> about = about(by, policies.current());
        TableWriter writer = writer(format, out, about);
        writer.header(ENTITY_COLUMNS);
        long written = 0;
        for (PqcReportService.EntityRow row : rows) {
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

    /**
     * Writes the whole report as a PDF: the title block, the headline counts by class and by
     * milestone, the entity summary worst first, and the certificates - the inventory's filters,
     * its order and at most {@code limit} of them - in {@link #REPORT_CERTIFICATE_COLUMNS}. Says
     * how many certificates it wrote.
     *
     * @param matching how many certificates match the filters, for the note when it is cut
     * @param by who asked
     */
    public long writeReport(CertificateFilter filter, long limit, long matching, String by, OutputStream out)
            throws IOException {
        PqcPolicy policy = policies.current();
        PqcReportService.Report report = reports.report();
        Instant now = Instant.now(clock);
        // Closed only once it is whole: a report cut short by an error must not end in a trailer
        // that makes what was written look like the whole of it.
        PdfReportWriter pdf = new PdfReportWriter(out, REPORT_TITLE, certificateExport.marking(), now);
        pdf.title(REPORT_TITLE);
        Map<String, String> details = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : about(by, policy).entrySet()) {
            if (entry.getKey().equals("Exported")) {
                details.put("Exported (UTC)", REPORT_EXPORTED.format(now));
            } else {
                details.put(entry.getKey(), entry.getValue());
            }
        }
        details.put("Filters", filters(filter));
        details.put("Certificates listed", matching > limit
                ? "Truncated: the first " + count(limit) + " of " + count(matching) + " matching certificates, the most one"
                        + " export holds (cert-alert.exports.max-rows)"
                : count(matching) + " matching the filters");
        pdf.details(details);
        String weakest = report.policy().weakestStatus();
        if (weakest != null && !"Verified".equals(weakest)) {
            pdf.note(report.policy().name() + ": some of this framework's dates or algorithms are marked "
                    + weakest.toLowerCase(Locale.ROOT) + " in the standards file."
                    + (report.policy().note() == null ? "" : " " + report.policy().note()));
        }

        summary(pdf, report);
        entities(pdf);
        long written = certificates(pdf, filter, limit, policy);
        pdf.close();
        return written;
    }

    /** The page's headline counts, by class and by milestone, over every certificate. */
    private static void summary(PdfReportWriter pdf, PqcReportService.Report report) throws IOException {
        pdf.heading("Summary");
        pdf.note("Every certificate, as of " + REPORT_TIME.format(report.asOf()) + " UTC; the filters apply to the"
                + " certificate table only.");
        Map<String, Long> counts = report.byReadiness();
        Map<String, String> headline = new LinkedHashMap<>();
        headline.put("Certificates", count(report.total()));
        headline.put("Quantum-safe", percent(report.quantumSafeShare()));
        headline.put("Need migrating", percent(report.needsActionShare()));
        headline.put("Non-compliant now", count(counts.getOrDefault(PqcReadiness.NON_COMPLIANT.name(), 0L)));
        pdf.details(headline);
        if (report.notYetClassified() > 0) {
            pdf.note(count(report.notYetClassified()) + " certificate(s) have not yet been classified under the policy in"
                    + " force; until they are, they count as they were last classified.");
        }

        pdf.heading("By readiness");
        pdf.startTable(List.of(
                PdfReportWriter.Column.text("Class", 1.3f),
                PdfReportWriter.Column.text("What it means", 4.5f),
                PdfReportWriter.Column.number("People", 0.8f),
                PdfReportWriter.Column.number("Servers", 0.8f),
                PdfReportWriter.Column.number("All", 0.8f)));
        for (PqcReadiness readiness : PqcReadiness.values()) {
            pdf.row(List.of(
                    readiness.label(),
                    readiness.description(),
                    count(report.peopleByReadiness().getOrDefault(readiness.name(), 0L)),
                    count(report.serversByReadiness().getOrDefault(readiness.name(), 0L)),
                    count(counts.getOrDefault(readiness.name(), 0L))));
        }
        pdf.endTable();

        if (!report.milestones().isEmpty()) {
            pdf.heading("Due by milestone");
            pdf.startTable(List.of(
                    PdfReportWriter.Column.text("Milestone", 4.2f),
                    PdfReportWriter.Column.text("Date", 1.1f),
                    PdfReportWriter.Column.number("Must migrate", 1.1f),
                    PdfReportWriter.Column.number("Still valid after", 1.1f)));
            for (PqcReportService.MilestoneRow milestone : report.milestones()) {
                String label = milestone.label()
                        + (milestone.status() == null || "Verified".equals(milestone.status()) ? ""
                                : " (" + milestone.status().toLowerCase(Locale.ROOT) + ")")
                        + (milestone.passed() ? " (passed)" : "");
                pdf.row(Arrays.asList(
                        label,
                        milestone.date() == null ? null : milestone.date().toString(),
                        milestone.counted() ? count(milestone.due()) : "REQUIRED".equals(milestone.action()) ? "TLS" : "Note",
                        milestone.counted() ? count(milestone.validAfter()) : null));
            }
            pdf.endTable();
            pdf.note("Must migrate: certificates whose next deadline falls on or before the date. Still valid after:"
                    + " those of them that will not have expired by then, so must be replaced early rather than at renewal.");
        }
    }

    /**
     * The entities the entity export lists, every kind, worst first within each, at most
     * {@code limit} in all (PQX-5: never every server and person at once, unbounded).
     */
    public PqcReportService.Listed entitiesFor(int limit) {
        return reports.entitiesUpTo(limit, limit);
    }

    /** How many of each kind of entity the PDF report lists; the entity export has the rest. */
    public static final int REPORT_ENTITIES_PER_KIND = 50;

    /** The worst of each kind of entity, as the entity export has them, at most {@value #REPORT_ENTITIES_PER_KIND} a kind. */
    private void entities(PdfReportWriter pdf) throws IOException {
        pdf.heading("Entities, worst first");
        PqcReportService.Listed listed = reports.entitiesUpTo(
                REPORT_ENTITIES_PER_KIND * PqcReportService.KINDS.size(), REPORT_ENTITIES_PER_KIND);
        List<PqcReportService.EntityRow> rows = listed.rows();
        if (rows.isEmpty()) {
            pdf.paragraph("No server, person, project or organisation holds a certificate.");
            return;
        }
        if (listed.truncated()) {
            pdf.note("The worst " + REPORT_ENTITIES_PER_KIND + " of each kind. The entity export lists every one.");
        }
        pdf.startTable(REPORT_ENTITY_LAYOUT);
        for (PqcReportService.EntityRow row : rows) {
            pdf.row(Arrays.asList(
                    row.type() == null || row.type().isEmpty() ? row.type()
                            : row.type().substring(0, 1).toUpperCase(Locale.ROOT) + row.type().substring(1),
                    row.name(),
                    count(row.total()),
                    count(row.nonCompliant()),
                    count(row.vulnerable()),
                    count(row.unknown()),
                    count(row.hybrid()),
                    count(row.quantumSafe()),
                    row.migrateBy() == null ? null : row.migrateBy().toString(),
                    row.worst().label()));
        }
        pdf.endTable();
    }

    /** The inventory's certificates: its filters, its order, at most {@code limit}. */
    private long certificates(PdfReportWriter pdf, CertificateFilter filter, long limit, PqcPolicy policy)
            throws IOException {
        pdf.heading("Certificates");
        pdf.note("The certificates matching the filters, soonest migrate-by date first, as the inventory export orders"
                + " them. The CSV and Excel inventory has every column, the reason for each verdict among them.");
        boolean[] started = {false};
        long written;
        try {
            written = inventory.forEachCertificate(filter, INVENTORY_ORDER, limit,
                    certificate -> reportRow(certificate, policy), cells -> {
                        try {
                            if (!started[0]) {
                                pdf.startTable(REPORT_CERTIFICATE_LAYOUT);
                                started[0] = true;
                            }
                            pdf.row(cells);
                        } catch (IOException e) {
                            throw new UncheckedIOException(e);
                        }
                    });
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
        if (written == 0) {
            pdf.paragraph("No certificate matches these filters.");
        }
        pdf.endTable();
        return written;
    }

    /** One certificate's report row: the inventory export's values, in {@link #REPORT_CERTIFICATE_COLUMNS}. */
    static List<String> reportRow(CachedCertificate certificate, PqcPolicy policy) {
        List<TableWriter.Cell> cells = inventoryRow(certificate, policy);
        String algorithm = value(cells, "Public key algorithm");
        String size = value(cells, "Key size");
        String key = algorithm == null ? size : size == null ? algorithm : algorithm + " " + size;
        return Arrays.asList(
                value(cells, "Holder"),
                value(cells, "Subject DN"),
                key,
                value(cells, "Signature algorithm"),
                value(cells, "Post-quantum readiness"),
                value(cells, "Migrate by"),
                value(cells, "Milestone"),
                value(cells, "Not after (UTC)"));
    }

    private static String value(List<TableWriter.Cell> cells, String column) {
        TableWriter.Cell cell = cells.get(INVENTORY_COLUMNS.indexOf(column));
        return switch (cell) {
            case null -> null;
            case TableWriter.Text text -> text.value();
            case TableWriter.Number number -> number.value().toString();
            case TableWriter.Time time -> REPORT_TIME.format(time.value());
        };
    }

    private static String count(long value) {
        return String.format(Locale.ROOT, "%,d", value);
    }

    private static String percent(double share) {
        return String.format(Locale.ROOT, "%.1f%%", share * 100);
    }

    private static String filters(CertificateFilter filter) {
        Map<String, Object> described = filter == null ? Map.of() : filter.describe();
        return described.isEmpty() ? "none"
                : described.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining("; "));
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
