package com.winllc.certalert.web;

import com.winllc.certalert.mailtemplate.web.EmailTemplateAdminController;
import com.winllc.certalert.pqc.web.PqcExportController;

import java.util.List;

/**
 * The POSTs that only read the data: those a read-only licence and a read-only role both let
 * through (WEB-3). One list, so the two cannot drift apart again: the licence check used to
 * know only the first two, and refused the post-quantum exports and the template preview that
 * the role already treated as reads.
 *
 * <p>Saved views are not here. They change nothing in the data, so an auditor may keep them,
 * but they are written, and a read-only licence refuses writes.
 */
public final class ReadingPosts {

    public static final List<String> PATHS = List.of(
            // DataTables sends its paging, ordering and search as a POST.
            "/api/v1/datatables/**",
            // The inventory as a file: a POST only to carry the CSRF token and be audited; it
            // returns what may already be read row by row.
            "/api/v1/certificates/export",
            // The post-quantum inventory, entity summary and PDF report as files, for the same reason.
            PqcExportController.INVENTORY,
            PqcExportController.ENTITIES,
            PqcExportController.REPORT,
            // An email template rendered, as saved or as drafted: nothing is saved or sent.
            EmailTemplateAdminController.PREVIEW);

    private ReadingPosts() {
    }
}
