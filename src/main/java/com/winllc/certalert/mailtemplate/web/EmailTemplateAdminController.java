package com.winllc.certalert.mailtemplate.web;

import com.winllc.certalert.license.RequiresFeature;
import com.winllc.certalert.mailtemplate.EmailTemplate;
import com.winllc.certalert.mailtemplate.EmailTemplateService;
import com.winllc.certalert.mailtemplate.EmailTemplateService.PreviewRequest;
import com.winllc.certalert.mailtemplate.TemplateRejectedException;
import com.winllc.certalert.security.DirectoryPrincipal;
import com.winllc.certalert.service.ResourceNotFoundException;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * The round-up's email templates: read them, edit them, preview them, put them back.
 *
 * <p>Administrators change them; auditors read them and preview them, which writes nothing
 * (the {@code /api/v1/admin/**} rules in SecurityConfig, and the preview named among the
 * reads that arrive by POST in ReadOnlyRoleFilter and the demo's chain). A save or a revert
 * the sandbox will not render is refused with a 400 whose {@code problems} lists why.
 */
@RestController
@RequestMapping(EmailTemplateAdminController.PATH)
@RequiresFeature("notifications")
public class EmailTemplateAdminController {

    public static final String PATH = "/api/v1/admin/email-templates";

    /** Rendering a draft writes nothing, so an auditor, and a demo, may ask for it. */
    public static final String PREVIEW = PATH + "/*/preview";

    private final EmailTemplateService templates;

    public EmailTemplateAdminController(EmailTemplateService templates) {
        this.templates = templates;
    }

    /**
     * @param note why, for the history; optional
     * @param baseVersion the template's {@code latestVersion} when it was loaded into the
     *     editor (0 for none): where another version has been saved since, nothing is saved and
     *     the answer is 409. Optional; left out, nothing is checked.
     */
    public record SaveRequest(String html, String text, String note, Integer baseVersion) {}

    public record TestSent(String to) {}

    @GetMapping
    public List<EmailTemplateService.TemplateView> list() {
        return templates.list();
    }

    @GetMapping("/{id}")
    public EmailTemplateService.TemplateView get(@PathVariable String id) {
        return templates.get(template(id));
    }

    @PutMapping("/{id}")
    public EmailTemplateService.TemplateView save(
            @PathVariable String id, @RequestBody SaveRequest request, Authentication authentication) {
        if (request == null || request.html() == null) {
            throw new IllegalArgumentException("Send the template's html, and its text where it has a plain-text half");
        }
        return templates.save(template(id), request.html(), request.text(), request.note(), nameOf(authentication),
                request.baseVersion());
    }

    /** Back to the template directory's, or the packaged one. */
    @DeleteMapping("/{id}")
    public EmailTemplateService.TemplateView reset(@PathVariable String id, Authentication authentication) {
        return templates.reset(template(id), nameOf(authentication));
    }

    @GetMapping("/{id}/versions")
    public List<EmailTemplateService.VersionView> versions(@PathVariable String id) {
        return templates.versions(template(id));
    }

    @GetMapping("/{id}/versions/{version}")
    public EmailTemplateService.VersionDetail version(@PathVariable String id, @PathVariable int version) {
        return templates.version(template(id), version);
    }

    @PostMapping("/{id}/versions/{version}/revert")
    public EmailTemplateService.TemplateView revert(
            @PathVariable String id, @PathVariable int version, Authentication authentication) {
        return templates.revert(template(id), version, nameOf(authentication));
    }

    @PostMapping("/{id}/preview")
    public EmailTemplateService.Preview preview(@PathVariable String id, @RequestBody(required = false) PreviewRequest request) {
        return templates.preview(template(id), request == null ? new PreviewRequest(null, null, null, null, null) : request);
    }

    /** The preview, sent to the administrator asking and nobody else. */
    @PostMapping("/{id}/test")
    public TestSent test(
            @PathVariable String id, @RequestBody(required = false) PreviewRequest request, Authentication authentication) {
        if (!templates.canSendTest()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "No mail server is configured (spring.mail.host), so there is nothing to send a test with");
        }
        Long directoryUserId = authentication != null && authentication.getPrincipal() instanceof DirectoryPrincipal principal
                ? principal.getDirectoryUserId()
                : null;
        return new TestSent(templates.sendTest(template(id),
                request == null ? new PreviewRequest(null, null, null, null, null) : request,
                directoryUserId, nameOf(authentication)));
    }

    @ExceptionHandler(EmailTemplateService.StaleVersionException.class)
    public ResponseEntity<ProblemDetail> stale(EmailTemplateService.StaleVersionException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.CONFLICT, e.getMessage());
        problem.setTitle("Saved since you loaded it");
        return ResponseEntity.status(HttpStatus.CONFLICT).body(problem);
    }

    @ExceptionHandler(TemplateRejectedException.class)
    public ResponseEntity<ProblemDetail> rejected(TemplateRejectedException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, e.getMessage());
        problem.setTitle("Template refused");
        problem.setProperties(Map.of("problems", e.problems()));
        return ResponseEntity.badRequest().body(problem);
    }

    private static EmailTemplate template(String id) {
        return EmailTemplate.byId(id).orElseThrow(() -> new ResourceNotFoundException("No email template " + id));
    }

    private static String nameOf(Authentication authentication) {
        if (authentication == null) {
            return null;
        }
        if (authentication.getPrincipal() instanceof DirectoryPrincipal principal) {
            return principal.getUsername();
        }
        return authentication.getName();
    }
}
