package com.winllc.certalert.config;

import com.winllc.certalert.mailtemplate.EmailTemplateSources;
import com.winllc.certalert.mailtemplate.EmailTemplateVersionRepository;
import java.nio.file.Path;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Where the notification emails are rendered from.
 *
 * <p>Every email goes out as both HTML and text, so a client that will not render HTML - or
 * a person who has turned it off - still gets something readable. Each half of each
 * template comes from the first of these that has it, and what is first decides what wins:
 *
 * <ol>
 *   <li>an edit made on Administration &gt; Email templates, kept in the database with its
 *       history;
 *   <li>a deployment's own file, from a directory outside the jar, when
 *       {@code cert-alert.notifications.email.template-directory} names one. A directory
 *       holding one override overrides one template, and the rest come from below;
 *   <li>the template packaged in the jar.
 * </ol>
 *
 * <p>Resetting an edit in the browser hands the template back to the directory, or the jar.
 *
 * <p>None of them is rendered by the engine Spring configures for the pages. They are all
 * rendered in a sandbox of their own ({@code mailtemplate.EmailRenderer}): an engine that
 * resolves these five templates and nothing else, evaluates expressions against the round-up
 * and nothing behind it, and refuses a template that tries for more when it is saved and
 * again when it is loaded. A file in the directory is held to that as much as an edit is -
 * an edited {@code email/fragments} is inserted into it, so it could hardly be otherwise.
 */
@Configuration
public class EmailTemplateConfig {

    private static final Logger log = LoggerFactory.getLogger(EmailTemplateConfig.class);

    @Bean
    EmailTemplateSources emailTemplateSources(
            NotificationProperties properties, EmailTemplateVersionRepository versions) {
        return new EmailTemplateSources(directory(properties), versions);
    }

    /** The deployment's own templates, or null where it has none. */
    private static Path directory(NotificationProperties properties) {
        String configured = properties.getEmail().getTemplateDirectory();
        if (configured == null) {
            return null;
        }
        if (configured.isBlank()) {
            // Reachable only by setting the property to nothing, which is not a way of
            // turning it off - leaving it unset is. Said plainly at startup, because the
            // alternative is quietly reading templates from whatever directory the process
            // started in.
            throw new IllegalStateException(
                    "cert-alert.notifications.email.template-directory is set to an empty value. "
                            + "Remove it to use the packaged templates, or name a directory.");
        }
        // Absolute, so what is logged is what was looked at rather than something relative
        // to whatever directory the process happens to have started in.
        Path directory = Path.of(configured.trim()).toAbsolutePath();
        // Once, and at info: a directory that is not there is otherwise silent - every
        // template falls back and the deployment looks as though it is ignoring the setting.
        log.info("Email templates will be read from {} before the packaged ones", directory);
        return directory;
    }
}
