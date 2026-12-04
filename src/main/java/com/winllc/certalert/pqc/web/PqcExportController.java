package com.winllc.certalert.pqc.web;

import com.winllc.certalert.audit.AuditContext;
import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.audit.AuditRecord;
import com.winllc.certalert.export.CertificateExport;
import com.winllc.certalert.export.ExportProperties;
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
 * inventory's filters apply) and the entity-level summary, as CSV or Excel. POSTs, audited as
 * {@code inventory.exported} before a byte is sent, for the reasons the inventory export is
 * (see {@code CertificateExportController}); with a token, {@code certificates:read}.
 */
@RestController
@RequiresFeature("risky-names")
public class PqcExportController {

    public static final String INVENTORY = "/api/v1/pqc/export/certificates";
    public static final String ENTITIES = "/api/v1/pqc/export/entities";

    private final PqcExport export;
    private final CertificateInventory inventory;
    private final ExportProperties properties;
    private final AuditLog audit;

    public PqcExportController(PqcExport export, CertificateInventory inventory, ExportProperties properties, AuditLog audit) {
        this.export = export;
        this.inventory = inventory;
        this.properties = properties;
        this.audit = audit;
    }

    @PostMapping(INVENTORY)
    public void certificates(
            CertificateFilter filter,
            @RequestParam(defaultValue = "csv") String format,
            Authentication authentication,
            HttpServletResponse response) throws IOException {
        CertificateExport.Format chosen = CertificateExport.Format.of(format);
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
        audit.record(AuditRecord.of(AuditRecord.Category.DATA, "inventory.exported")
                .detail("report", "post-quantum entity summary")
                .detail("format", chosen.extension()));
        start(response, chosen, export.fileName("entities", chosen));
        export.writeEntities(chosen, AuditContext.actorOf(authentication).id(), response.getOutputStream());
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
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("Content-Disposition", "attachment; filename=\"" + fileName + "\"");
        response.setHeader("Cache-Control", "no-store");
    }
}
