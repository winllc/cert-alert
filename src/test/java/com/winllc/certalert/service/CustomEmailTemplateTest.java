package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.CertificateStatus;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.mailtemplate.EmailTemplate;
import com.winllc.certalert.mailtemplate.EmailTemplateService;
import com.winllc.certalert.mailtemplate.EmailTemplateSources;
import com.winllc.certalert.mailtemplate.EmailTemplateVersionRepository;
import com.winllc.certalert.security.DirectoryPrincipal;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.NotificationRepository;
import com.winllc.certalert.repository.OutboundEmailRepository;
import com.winllc.certalert.support.AllowedBaseDns;
import jakarta.mail.Part;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.internet.MimeMultipart;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.http.MediaType;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Email templates read from a directory rather than out of the jar.
 *
 * <p>What these messages say is a deployment's own - who signs them, what the internal
 * renewal process is called, what somebody is meant to do next - and none of that belongs
 * in an image everybody shares. The alternative to this is rebuilding the image to change
 * a sentence.
 *
 * <p>The case that matters is the partial one. A directory holding one file overrides one
 * template; everything else still comes from the jar, so changing the wording of a
 * plain-text message does not mean taking ownership of all four and keeping them in step
 * with the packaged ones for ever.
 */
@SpringBootTest(
        properties = {
            "cert-alert.notifications.email.enabled=true",
            "cert-alert.notifications.email.from=cert-alert@example.gov"
        })
@ActiveProfiles("test")
class CustomEmailTemplateTest {

    private static final String OWN_WORDING = "Renew it through the Service Desk, reference PKI-RENEW.";

    private static Path templateDirectory;

    @BeforeAll
    static void writeTheOverride() throws IOException {
        // Only the plain-text half of one of the two messages, which is the point: the
        // HTML half and the server message have to keep coming from the jar.
        templateDirectory = Files.createTempDirectory("cert-alert-templates");
        Path email = Files.createDirectories(templateDirectory.resolve("email"));
        Files.writeString(email.resolve("expiring-user.txt"),
                "[(${greeting})]\n\n" + OWN_WORDING + "\n");
    }

    @DynamicPropertySource
    static void templates(DynamicPropertyRegistry registry) {
        registry.add("cert-alert.notifications.email.template-directory", () -> templateDirectory.toString());
    }

    @TestConfiguration
    static class MailConfiguration {

        @Bean
        CapturingMailSender mailSender() {
            return new CapturingMailSender();
        }
    }

    static class CapturingMailSender extends JavaMailSenderImpl {

        private final List<MimeMessage> sent = new ArrayList<>();

        @Override
        protected void doSend(MimeMessage[] messages, Object[] originalMessages) {
            for (MimeMessage message : messages) {
                try {
                    message.saveChanges();
                } catch (jakarta.mail.MessagingException e) {
                    throw new IllegalStateException(e);
                }
                sent.add(message);
            }
        }
    }

    @Autowired
    private NotificationService notificationService;

    @Autowired
    private CapturingMailSender mailSender;

    @Autowired
    private NotificationRepository notifications;

    @Autowired
    private DirectoryUserRepository users;

    @Autowired
    private DirectoryServerRepository servers;

    @Autowired
    private EmailTemplateService templates;

    @Autowired
    private EmailTemplateVersionRepository versions;

    @Autowired
    private EmailTemplateSources sources;

    @Autowired
    private MailOutbox outbox;

    @Autowired
    private OutboundEmailRepository outboundEmails;

    @Autowired
    private WebApplicationContext context;

    private Long aliceId;

    @AfterEach
    void forgetEdits() {
        versions.deleteAll();
        sources.refresh();
    }

    @BeforeEach
    void seed() {
        versions.deleteAll();
        sources.refresh();
        mailSender.sent.clear();
        // The database is shared with other test classes: what they queued and never sent
        // would go out with this class's test message.
        outboundEmails.deleteAll();
        notifications.deleteAll();
        servers.deleteAll();
        users.deleteAll();

        Instant now = Instant.now();
        DirectoryUser alice = new DirectoryUser("uid=alice,ou=people");
        alice.setUid("alice");
        alice.setDisplayName("Alice Archer");
        alice.refreshIdentifiers("alice@example.gov");
        alice.addCertificate(certificate(
                "CN=alice@example.gov", now.plus(Duration.ofHours(132)), CertificateStatus.EXPIRING_SOON, now));
        alice.markSynced(now);
        alice.refreshCertificateSummary();
        aliceId = users.save(alice).getId();
    }

    @Test
    void theTemplateInTheDirectoryIsUsedInPlaceOfThePackagedOne() {
        notificationService.digest();

        assertThat(mailSender.sent).hasSize(1);
        assertThat(text(mailSender.sent.getFirst())).contains(OWN_WORDING);
    }

    /**
     * And the halves it does not hold still come from the jar. Without this the feature is
     * all-or-nothing: overriding a sentence would mean owning every template.
     */
    @Test
    void andTheOnesItDoesNotHoldStillComeFromTheJar() {
        notificationService.digest();

        String html = html(mailSender.sent.getFirst());
        assertThat(html).isNotNull();
        assertThat(html).doesNotContain(OWN_WORDING);
        // The packaged HTML, which the directory says nothing about.
        assertThat(html).contains("<html").contains("Alice Archer");
    }

    /**
     * The order the three are asked in: an edit made in the browser, then the directory,
     * then the jar - per half, so an edit to the plain text leaves the HTML where it was -
     * and a reset hands the half back to the directory, not the jar.
     */
    @Test
    void anEditMadeHereWinsOverTheDirectoryAndAResetHandsItBack() {
        assertThat(sources.current(EmailTemplate.EXPIRING_USER, EmailTemplate.Part.TEXT).source())
                .isEqualTo(EmailTemplateSources.Source.DIRECTORY);
        assertThat(sources.current(EmailTemplate.EXPIRING_USER, EmailTemplate.Part.HTML).source())
                .isEqualTo(EmailTemplateSources.Source.PACKAGED);

        String edited = "Edited in the browser for [(${digest.recipientName})].";
        templates.save(EmailTemplate.EXPIRING_USER, null, edited, null, "ada");

        assertThat(sources.current(EmailTemplate.EXPIRING_USER, EmailTemplate.Part.TEXT).source())
                .isEqualTo(EmailTemplateSources.Source.UI);
        // The HTML half was sent unchanged, so it goes on following the jar.
        assertThat(sources.current(EmailTemplate.EXPIRING_USER, EmailTemplate.Part.HTML).source())
                .isEqualTo(EmailTemplateSources.Source.PACKAGED);
        notificationService.digest();
        assertThat(text(mailSender.sent.getFirst())).contains("Edited in the browser for Alice Archer.")
                .doesNotContain(OWN_WORDING);

        templates.reset(EmailTemplate.EXPIRING_USER, "ada");
        mailSender.sent.clear();
        notifications.deleteAll();
        assertThat(sources.current(EmailTemplate.EXPIRING_USER, EmailTemplate.Part.TEXT).source())
                .isEqualTo(EmailTemplateSources.Source.DIRECTORY);
        notificationService.digest();
        assertThat(text(mailSender.sent.getFirst())).contains(OWN_WORDING);
    }

    /** A test goes to the administrator asking, at their own address, through the outbox. */
    @Test
    void aTestGoesToTheAdministratorAskingAndToNobodyElse() throws Exception {
        MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        List<SimpleGrantedAuthority> roles = List.of(new SimpleGrantedAuthority("ROLE_USER"),
                new SimpleGrantedAuthority("ROLE_ADMIN"));
        DirectoryPrincipal alice = new DirectoryPrincipal("alice", "Alice Archer", aliceId, "uid=alice,ou=people",
                DirectoryPrincipal.AuthenticationMethod.LDAP, roles);

        mockMvc.perform(post("/api/v1/admin/email-templates/expiring-server/test")
                        .with(authentication(new UsernamePasswordAuthenticationToken(alice, null, roles)))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"named\": false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.to").value("alice@example.gov"));
        outbox.deliverDue();

        assertThat(mailSender.sent).hasSize(1);
        MimeMessage sent = mailSender.sent.getFirst();
        assertThat(sent.getAllRecipients()).extracting(Object::toString).containsExactly("alice@example.gov");
        assertThat(sent.getSubject()).startsWith("[Test] ");
        assertThat(html(sent)).contains("Servers you are a contact for", "www.example.gov");
        assertThat(notifications.count()).isZero();
    }

    /**
     * And whatever the allowed base DNs say: a test is not about an entry, so the list - empty
     * here, as it is while the templates are being got ready after an upgrade - does not
     * stop it.
     */
    @Test
    void aTestGoesToTheAdministratorEvenWithNoBaseDnAllowed() throws Exception {
        AllowedBaseDns.in(context).only();
        try {
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                    .apply(SecurityMockMvcConfigurers.springSecurity())
                    .build();
            List<SimpleGrantedAuthority> roles = List.of(new SimpleGrantedAuthority("ROLE_USER"),
                    new SimpleGrantedAuthority("ROLE_ADMIN"));
            DirectoryPrincipal alice = new DirectoryPrincipal("alice", "Alice Archer", aliceId, "uid=alice,ou=people",
                    DirectoryPrincipal.AuthenticationMethod.LDAP, roles);

            mockMvc.perform(post("/api/v1/admin/email-templates/expiring-user/test")
                            .with(authentication(new UsernamePasswordAuthenticationToken(alice, null, roles)))
                            .with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.to").value("alice@example.gov"));
            outbox.deliverDue();

            assertThat(mailSender.sent).singleElement().satisfies(sent -> assertThat(sent.getAllRecipients())
                    .extracting(Object::toString).containsExactly("alice@example.gov"));
        } finally {
            AllowedBaseDns.in(context).restore();
        }
    }

    private String html(MimeMessage message) {
        return part(message, "text/html");
    }

    private String text(MimeMessage message) {
        return part(message, "text/plain");
    }

    private String part(Part part, String contentType) {
        try {
            if (part.isMimeType(contentType)) {
                return part.getContent().toString();
            }
            if (part.getContent() instanceof MimeMultipart multipart) {
                for (int i = 0; i < multipart.getCount(); i++) {
                    String found = part(multipart.getBodyPart(i), contentType);
                    if (found != null) {
                        return found;
                    }
                }
            }
            return null;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private CachedCertificate certificate(
            String subject, Instant notAfter, CertificateStatus status, Instant now) {
        CachedCertificate certificate = new CachedCertificate(
                String.format("%064x", Math.abs((long) subject.hashCode())), "01", subject, "CN=Example CA",
                now.minus(Duration.ofDays(365)), notAfter, "SHA256withRSA", "SHA-256", "RSA", 2048, null, now);
        certificate.updateStatus(status, now);
        return certificate;
    }
}
