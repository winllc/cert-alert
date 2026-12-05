package com.winllc.certalert.web;

import com.winllc.certalert.config.CredentialProperties;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.license.Licensing;
import com.winllc.certalert.license.RequiresFeature;
import com.winllc.certalert.mailtemplate.EmailTemplateService;
import com.winllc.certalert.mailtemplate.SandboxPolicy;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.security.ServerAccessPolicy;
import com.winllc.certalert.security.SignedInDirectoryUser;
import com.winllc.certalert.security.sso.SsoSignIn;
import com.winllc.certalert.service.AllowedBaseDnService;
import com.winllc.certalert.service.CertificateIssuance;
import com.winllc.certalert.service.EndpointAddress;
import com.winllc.certalert.service.ProjectService;
import com.winllc.certalert.service.ServerProbeService;
import com.winllc.certalert.service.ResourceNotFoundException;
import java.time.Clock;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;

/**
 * The pages.
 *
 * <p>The two search pages fetch everything through the DataTables endpoints, because what
 * they show depends on paging and filters the browser owns. The details pages are the other
 * way round: one entry, known at request time, so its attributes and certificates are
 * rendered with the page. Only the two things that change while it is open - the points of
 * contact and the audit table - are fetched.
 */
@Controller
public class ViewController {

    private final DirectoryUserRepository userRepository;
    private final DirectoryServerRepository serverRepository;
    private final ProjectService projectService;
    private final CredentialProperties credentials;
    private final ServerProbeService probeService;
    private final ServerAccessPolicy accessPolicy;
    private final ProbeProperties probeProperties;
    private final SignedInDirectoryUser signedIn;
    private final Licensing licensing;
    private final EmailTemplateService emailTemplates;
    private final AllowedBaseDnService allowedBaseDns;
    private final Clock clock;

    public ViewController(
            DirectoryUserRepository userRepository,
            DirectoryServerRepository serverRepository,
            ProjectService projectService,
            CredentialProperties credentials,
            ServerProbeService probeService,
            ServerAccessPolicy accessPolicy,
            ProbeProperties probeProperties,
            SignedInDirectoryUser signedIn,
            Licensing licensing,
            EmailTemplateService emailTemplates,
            AllowedBaseDnService allowedBaseDns,
            Clock clock) {
        this.userRepository = userRepository;
        this.serverRepository = serverRepository;
        this.projectService = projectService;
        this.credentials = credentials;
        this.probeService = probeService;
        this.accessPolicy = accessPolicy;
        this.probeProperties = probeProperties;
        this.signedIn = signedIn;
        this.licensing = licensing;
        this.emailTemplates = emailTemplates;
        this.allowedBaseDns = allowedBaseDns;
        this.clock = clock;
    }

    @GetMapping("/")
    public String index() {
        return "redirect:/users";
    }

    @GetMapping("/users")
    public String users() {
        return "users";
    }

    /**
     * @param model carries the signed-in person's directory entry, where the directory
     *     knows them, so the page can offer to show only the servers they are a point of
     *     contact for. Null for an account with no entry of its own - a service account, or
     *     a name the directory holds twice - and the switch is left off the page rather
     *     than offered as something that would filter to nothing.
     */
    @GetMapping("/servers")
    public String servers(Model model, Authentication authentication) {
        model.addAttribute("myDirectoryUserId", signedIn.idOf(authentication));
        return "servers";
    }

    @GetMapping("/users/{id}")
    @Transactional(readOnly = true)
    public String user(@PathVariable Long id, Model model) {
        DirectoryUser user =
                userRepository.findWithCertificatesById(id).orElseThrow(() -> ResourceNotFoundException.user(id));
        model.addAttribute("user", user);
        model.addAttribute("certificates", byExpiry(user.getCertificates()));
        // The pair rather than the newest one: a person holds a signing certificate and an
        // encryption certificate, and half a renewal is only visible with both in view.
        model.addAttribute(
                "credentials",
                CertificateIssuance.current(
                        user.getCertificates(), credentials.getPairWindow(), Instant.now(clock)));
        // Every value a server's serverPOC could name them by, which is what the join uses.
        model.addAttribute("identifiers", userRepository.findIdentifiersById(id));
        model.addAttribute("projects", projectService.forUser(id));
        model.addAttribute("administers", projectService.administeredBy(id));
        model.addAttribute("actions", AuditAction.values());
        return "user-detail";
    }

    @GetMapping("/servers/{id}")
    @Transactional(readOnly = true)
    public String server(@PathVariable Long id, Model model, Authentication authentication) {
        DirectoryServer server =
                serverRepository.findWithCertificatesById(id).orElseThrow(() -> ResourceNotFoundException.server(id));
        model.addAttribute("server", server);
        model.addAttribute("certificates", byExpiry(server.getCertificates()));
        model.addAttribute("projects", projectService.forServer(id));
        model.addAttribute("actions", AuditAction.values());
        // The probe opens a connection to somewhere else, so the card is offered only to
        // the people who may run it - and only where there is somewhere to run it against,
        // and a license that covers it.
        model.addAttribute(
                "mayProbe",
                probeProperties.isEnabled()
                        && licensing.isEnabled("endpoint-checks")
                        && EndpointAddress.of(server, null, probeProperties.getDefaultPort()).isPresent()
                        && accessPolicy.mayManageContacts(id, authentication));
        model.addAttribute("probePort", probeService.defaultPortFor(server));
        return "server-detail";
    }

    @GetMapping("/projects")
    @RequiresFeature("projects")
    public String projects() {
        return "projects";
    }

    @GetMapping("/projects/{id}")
    @RequiresFeature("projects")
    @Transactional(readOnly = true)
    public String project(@PathVariable Long id, Model model) {
        ProjectService.Detail detail = projectService.detail(id);
        model.addAttribute("project", detail.project());
        model.addAttribute("members", detail.members());
        model.addAttribute("servers", detail.servers());
        // Ids rather than entities: the page asks "is this member one of them" per badge.
        model.addAttribute("adminIds", detail.adminIds());
        return "project-detail";
    }

    @GetMapping("/metrics")
    @RequiresFeature("metrics")
    public String metrics() {
        return "metrics";
    }

    /**
     * Administration: the audit trail across every entry, which the filter chain keeps to
     * administrators. The kinds of event come from the enum rather than a list in the
     * template, so a new one appears in the filter the day it is added.
     */
    @GetMapping("/admin")
    public String admin(Model model) {
        model.addAttribute("actions", AuditAction.values());
        return "admin";
    }

    /** The certificate inventory: every certificate, filtered, saved and exported. */
    @GetMapping("/certificates")
    public String certificates() {
        return "certificates";
    }

    /** API tokens and webhooks: administrators manage them, auditors read them (SecurityConfig). */
    @GetMapping("/admin/integrations")
    public String integrations() {
        return "integrations";
    }

    /**
     * The round-up's email templates: administrators edit them, auditors read and preview
     * them (SecurityConfig). Whether a test can be sent is a question of whether there is
     * a mail server to send it with.
     */
    @GetMapping("/admin/email-templates")
    @RequiresFeature("notifications")
    public String emailTemplates(Model model) {
        model.addAttribute("canSendTest", emailTemplates.canSendTest());
        model.addAttribute("maxTemplateChars", SandboxPolicy.MAX_TEMPLATE_CHARS);
        return "email-templates";
    }

    /**
     * @param model says whether the allowed base DN list is empty, so the warning that
     *     nothing is being sent is on the page as it arrives rather than once a script has
     *     asked
     */
    @GetMapping("/notifications")
    public String notifications(Model model) {
        model.addAttribute("allowedDnsEmpty", allowedBaseDns.isEmpty());
        return "notifications";
    }

    /**
     * The password fallback, for a browser that presented no client certificate - and a
     * button for each single sign-on provider configured, where there are any.
     */
    @GetMapping("/login")
    public String login(Model model) {
        SsoSignIn sso = singleSignOn.getIfAvailable();
        model.addAttribute("ssoOptions", sso == null ? List.of() : sso.options());
        return "login";
    }

    @org.springframework.beans.factory.annotation.Autowired
    private org.springframework.beans.factory.ObjectProvider<SsoSignIn> singleSignOn;

    /** Soonest to expire first: on a page about one entry, that is the one being looked for. */
    private List<CachedCertificate> byExpiry(List<CachedCertificate> certificates) {
        return certificates.stream()
                .sorted(Comparator.comparing(
                        CachedCertificate::getNotAfter, Comparator.nullsLast(Comparator.naturalOrder())))
                .toList();
    }
}
