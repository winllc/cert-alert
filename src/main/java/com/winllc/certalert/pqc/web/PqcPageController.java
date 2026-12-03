package com.winllc.certalert.pqc.web;

import com.winllc.certalert.domain.PqcReadiness;
import com.winllc.certalert.license.RequiresFeature;
import com.winllc.certalert.pqc.PqcReportService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * The Post-quantum page: how ready the directory's certificates are, by class, algorithm,
 * milestone and entity, with the endpoint tests and the policy they are judged by.
 *
 * <p>Risk analysis ({@code risky-names}), which post-quantum readiness is part of. Anyone
 * signed in reads it, as they read the metrics; only an administrator changes the policy.
 */
@Controller
public class PqcPageController {

    private final PqcReportService reports;

    public PqcPageController(PqcReportService reports) {
        this.reports = reports;
    }

    @GetMapping("/pqc")
    @RequiresFeature("risky-names")
    public String page(Model model) {
        model.addAttribute("report", reports.report());
        model.addAttribute("classes", PqcReadiness.values());
        return "pqc";
    }
}
