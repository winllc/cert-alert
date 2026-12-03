package com.winllc.certalert.mailtemplate;

import com.winllc.certalert.mailtemplate.EmailTemplate.Part;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;

/**
 * Where each email template's text comes from, in the order that decides it.
 *
 * <ol>
 *   <li>An edit made in the browser, which is the newest row of
 *       {@code email_template_version} unless that row is a reset;
 *   <li>a file in {@code cert-alert.notifications.email.template-directory}, where one is set
 *       and holds that template;
 *   <li>the template packaged in the jar.
 * </ol>
 *
 * <p>Per half: an edit, or a directory, that has only the HTML of a message leaves its plain
 * text to the next one down. Whatever wins is checked by {@link SandboxPolicy} when it is
 * loaded and rendered in the sandbox - a file in the directory as much as an edit - so the
 * order decides only what is said, never what a template may do.
 *
 * <p>Read once and held, then read again by {@link #refresh()}, which every round-up calls
 * as it starts: an edit saved on another replica, or a file changed in the directory, is
 * picked up by the next run anywhere without a restart. {@link #generation()} moves on when
 * anything did change, and the rendering engine's cache goes with it.
 */
public class EmailTemplateSources {

    private static final Logger log = LoggerFactory.getLogger(EmailTemplateSources.class);

    /** Which of the three a template's text came from. */
    public enum Source {
        UI("Edited here"),
        DIRECTORY("Override directory"),
        PACKAGED("Packaged");

        private final String label;

        Source(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** One half of one template as it stands, and where it came from. */
    public record Resolved(String content, Source source) {}

    private final Path directory;
    private final EmailTemplateVersionRepository versions;
    private final Map<EmailTemplate, Map<Part, String>> packaged = new EnumMap<>(EmailTemplate.class);

    private volatile Snapshot snapshot;

    /**
     * @param directory a deployment's own templates, already checked; null for none
     */
    public EmailTemplateSources(Path directory, EmailTemplateVersionRepository versions) {
        this.directory = directory;
        this.versions = versions;
        for (EmailTemplate template : EmailTemplate.values()) {
            Map<Part, String> parts = new EnumMap<>(Part.class);
            for (Part part : parts(template)) {
                parts.put(part, readPackaged(template.fileName(part)));
            }
            packaged.put(template, parts);
        }
    }

    /** The half a message is sent from, as it stands. */
    public Resolved current(EmailTemplate template, Part part) {
        Snapshot now = loaded();
        String edited = now.edited.get(key(template, part));
        if (edited != null) {
            return new Resolved(edited, Source.UI);
        }
        return belowEdit(now, template, part);
    }

    /** What the template would be without the edit: what a reset gives back. */
    public Resolved belowEdit(EmailTemplate template, Part part) {
        return belowEdit(loaded(), template, part);
    }

    private Resolved belowEdit(Snapshot now, EmailTemplate template, Part part) {
        String file = now.files.get(key(template, part));
        if (file != null) {
            return new Resolved(file, Source.DIRECTORY);
        }
        return new Resolved(packaged(template, part), Source.PACKAGED);
    }

    /** The jar's own text, which is always there. */
    public String packaged(EmailTemplate template, Part part) {
        String text = packaged.get(template).get(part);
        if (text == null) {
            throw new IllegalArgumentException(template.id() + " has no " + part + " half");
        }
        return text;
    }

    /** Whether a template directory is configured at all. */
    public boolean hasDirectory() {
        return directory != null;
    }

    public Optional<Path> directory() {
        return Optional.ofNullable(directory);
    }

    /** Moves on whenever what any template says has changed; the engine's cache follows it. */
    public long generation() {
        return loaded().generation;
    }

    /**
     * Reads the edits and the directory again, and moves the generation on if anything is
     * different. Cheap: one query for a handful of rows, and five small files at most.
     */
    public synchronized void refresh() {
        Map<String, String> edited = new HashMap<>();
        for (EmailTemplateVersion version : versions.findCurrent()) {
            if (!version.isEdit()) {
                continue;
            }
            EmailTemplate.byId(version.getTemplate()).ifPresent(template -> {
                for (Part part : parts(template)) {
                    String body = version.body(part);
                    if (body != null) {
                        edited.put(key(template, part), body);
                    }
                }
            });
        }
        Map<String, String> files = readDirectory();
        Snapshot previous = snapshot;
        if (previous != null && previous.edited.equals(edited) && previous.files.equals(files)) {
            return;
        }
        snapshot = new Snapshot(previous == null ? 1 : previous.generation + 1, Map.copyOf(edited), Map.copyOf(files));
    }

    private Snapshot loaded() {
        Snapshot now = snapshot;
        if (now == null) {
            refresh();
            now = snapshot;
        }
        return now;
    }

    private Map<String, String> readDirectory() {
        Map<String, String> files = new HashMap<>();
        if (directory == null) {
            return files;
        }
        for (EmailTemplate template : EmailTemplate.values()) {
            for (Part part : parts(template)) {
                Path file = directory.resolve(template.fileName(part));
                if (!Files.isRegularFile(file)) {
                    continue;
                }
                try {
                    files.put(key(template, part), Files.readString(file, StandardCharsets.UTF_8));
                } catch (IOException | UncheckedIOException e) {
                    // Said, and the next one down used: a file that cannot be read is not one
                    // to fail every round-up over.
                    log.warn("Could not read the email template {}; using the next one down", file, e);
                }
            }
        }
        return files;
    }

    static Part[] parts(EmailTemplate template) {
        return template.hasText() ? Part.values() : new Part[] {Part.HTML};
    }

    private static String key(EmailTemplate template, Part part) {
        return template.id() + ":" + part;
    }

    private static String readPackaged(String fileName) {
        try (InputStream in = new ClassPathResource("templates/" + fileName).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("The packaged email template " + fileName + " is missing", e);
        }
    }

    /** What every template said when last read. */
    private record Snapshot(long generation, Map<String, String> edited, Map<String, String> files) {}
}
