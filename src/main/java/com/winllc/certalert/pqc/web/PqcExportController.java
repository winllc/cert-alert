package com.winllc.certalert.pqc.web;

import com.winllc.certalert.audit.AuditContext;
import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.audit.AuditRecord;
import com.winllc.certalert.export.CertificateExport;
import com.winllc.certalert.export.ExportProperties;
import com.winllc.certalert.export.ExportSlots;
import com.winllc.certalert.export.PdfReportWriter;
import com.winllc.certalert.inventory.CertificateFilter;
import com.winllc.certalert.inventory.CertificateInventory;
import com.winllc.certalert.license.RequiresFeature;
import com.winllc.certalert.pqc.PqcExport;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The post-quantum report as a download: the certificate-level cryptographic inventory (the
 * inventory's filters apply) and the entity-level summary, as CSV or Excel, and the whole
 * report as one PDF (the inventory's filters apply to its certificate table). POSTs, audited
 * as {@code inventory.exported} before a byte is sent, for the reasons the inventory export is
 * (see {@code CertificateExportController}); with a token, {@code certificates:read}. They share
 * the inventory export's limit on how many are written at once ({@link ExportSlots}).
 */
@RestController
@RequiresFeature("risky-names")
public class PqcExportController {

    public static final String INVENTORY = "/api/v1/pqc/export/certificates";
    public static final String ENTITIES = "/api/v1/pqc/export/entities";
    public static final String REPORT = "/api/v1/pqc/export/report";

    private final PqcExport export;
    private final CertificateInventory inventory;
    private final ExportProperties properties;
    private final ExportSlots slots;
    private final AuditLog audit;

    public PqcExportController(
            PqcExport export,
            CertificateInventory inventory,
            ExportProperties properties,
            ExportSlots slots,
            AuditLog audit) {
        this.export = export;
        this.inventory = inventory;
        this.properties = properties;
        this.slots = slots;
        this.audit = audit;
    }

    @PostMapping(INVENTORY)
    public void certificates(
            CertificateFilter filter,
            @RequestParam(defaultValue = "csv") String format,
            Authentication authentication,
            HttpServletResponse response) throws IOException {
        CertificateExport.Format chosen = CertificateExport.Format.of(format);
        slots.write(() -> writeCertificates(filter, chosen, authentication, response));
    }

    private void writeCertificates(
            CertificateFilter filter,
            CertificateExport.Format chosen,
            Authentication authentication,
            HttpServletResponse response) throws IOException {
        long matching = inventory.count(filter);
        long limit = Math.min(matching, properties.getMaxRows());
        audit.record(AuditRecord.of(AuditRecord.Category.DATA, "inventory.exported")
                .detail("report", "post-quantum inventory")
                .detail("format", chosen.extension())
                .detail("filter", filter.describe().toString())
                .detail("count", limit)
                .detail("matching", matching));
        start(response, chosen, export.fileName("inventory", chosen));
        if (matching > limit) {
            response.setHeader("X-CertAlert-Truncated", "true");
        }
        export.writeInventory(filter, chosen, Math.max(limit, 0), AuditContext.actorOf(authentication).id(),
                response.getOutputStream());
        response.flushBuffer();
    }

    @PostMapping(ENTITIES)
    public void entities(
            @RequestParam(defaultValue = "csv") String format,
            Authentication authentication,
            HttpServletResponse response) throws IOException {
        CertificateExport.Format chosen = CertificateExport.Format.of(format);
        slots.write(() -> writeEntities(chosen, authentication, response));
    }

    private void writeEntities(
            CertificateExport.Format chosen, Authentication authentication, HttpServletResponse response)
            throws IOException {
        // Capped as the inventory export is (PQX-5), and read before the response starts so a
        // cut can be said in its headers.
        com.winllc.certalert.pqc.PqcReportService.Listed listed =
                export.entitiesFor((int) Math.min(Integer.MAX_VALUE, Math.max(properties.getMaxRows(), 0)));
        audit.record(AuditRecord.of(AuditRecord.Category.DATA, "inventory.exported")
                .detail("report", "post-quantum entity summary")
                .detail("format", chosen.extension())
                .detail("count", listed.rows().size())
                .detail("truncated", listed.truncated()));
        start(response, chosen, export.fileName("entities", chosen));
        if (listed.truncated()) {
            response.setHeader("X-CertAlert-Truncated", "true");
        }
        export.writeEntities(chosen, AuditContext.actorOf(authentication).id(), listed.rows(), response.getOutputStream());
        response.flushBuffer();
    }

    /**
     * The report as a PDF: its summary and entities over every certificate, and its certificate
     * table under the inventory's filters, capped as the inventory export is.
     */
    @PostMapping(REPORT)
    public void report(CertificateFilter filter, Authentication authentication, HttpServletResponse response)
            throws IOException {
        slots.write(() -> writeReport(filter, authentication, response));
    }

    private void writeReport(CertificateFilter filter, Authentication authentication, HttpServletResponse response)
            throws IOException {
        long matching = inventory.count(filter);
        long limit = Math.min(matching, properties.getMaxRows());
        audit.record(AuditRecord.of(AuditRecord.Category.DATA, "inventory.exported")
                .detail("report", "post-quantum report")
                .detail("format", "pdf")
                .detail("filter", filter.describe().toString())
                .detail("count", limit)
                .detail("matching", matching));
        response.setStatus(HttpStatus.OK.value());
        response.setContentType(PdfReportWriter.CONTENT_TYPE);
        headers(response, export.fileName("report", "pdf"));
        if (matching > limit) {
            response.setHeader("X-CertAlert-Truncated", "true");
        }
        export.writeReport(filter, Math.max(limit, 0), matching, AuditContext.actorOf(authentication).id(),
                response.getOutputStream());
        response.flushBuffer();
    }

    private static void start(HttpServletResponse response, CertificateExport.Format format, String fileName) {
        response.setStatus(HttpStatus.OK.value());
        // Named outright, as the certificate export does, so the type is plainly never HTML.
        if (format == CertificateExport.Format.XLSX) {
            response.setContentType(CertificateExport.XLSX_CONTENT_TYPE);
        } else {
            response.setContentType(CertificateExport.CSV_CONTENT_TYPE);
        }
        headers(response, fileName);
    }

    private static void headers(HttpServletResponse response, String fileName) {
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("Content-Disposition", "attachment; filename=\"" + fileName + "\"");
        response.setHeader("Cache-Control", "no-store");
    }
}
