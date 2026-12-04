package com.winllc.certalert.mailtemplate;

import com.winllc.certalert.domain.OwnerType;
import java.util.Arrays;
import java.util.Optional;

/**
 * The templates the round-up is written from, and what each of them is for.
 *
 * <p>A fixed list rather than whatever a directory or the database happens to hold: the
 * round-up asks for these by name, and a template nothing asks for is a template nobody
 * would notice was broken. The names are the ones the files have always had, under
 * {@code templates/email} in the jar and under {@code email/} in a template directory.
 */
public enum EmailTemplate {

    /** To a person, about the certificates issued to them. */
    EXPIRING_USER(
            "expiring-user",
            "Your certificates",
            "To a person, about the certificates issued to them, which are theirs to renew.",
            true),

    /** To a point of contact, about the servers they look after. */
    EXPIRING_SERVER(
            "expiring-server",
            "Servers you are a contact for",
            "To a point of contact, about certificates on the servers they look after, which somebody else may "
                    + "already be chasing.",
            true),

    /** What both are built from: the coloured header, the table of certificates and the footer. */
    FRAGMENTS(
            "fragments",
            "Shared parts",
            "The header, the table of certificates and the footer both messages are built from. HTML only: the "
                    + "plain-text messages are written out in full.",
            false);

    /** Where every one of them lives, in the jar and in a template directory alike. */
    public static final String FOLDER = "email/";

    private final String id;
    private final String label;
    private final String description;
    private final boolean hasText;

    EmailTemplate(String id, String label, String description, boolean hasText) {
        this.id = id;
        this.label = label;
        this.description = description;
        this.hasText = hasText;
    }

    public String id() {
        return id;
    }

    public String label() {
        return label;
    }

    public String description() {
        return description;
    }

    /** Whether it has a plain-text half; the shared parts are HTML alone. */
    public boolean hasText() {
        return hasText;
    }

    /** Whether the round-up sends it as a message, rather than building messages from it. */
    public boolean isMessage() {
        return this != FRAGMENTS;
    }

    /** The name Thymeleaf asks for: the HTML half has no extension, as it never has. */
    public String name(Part part) {
        return part == Part.HTML ? FOLDER + id : FOLDER + id + ".txt";
    }

    /** The file it is read from, in the jar or in a template directory. */
    public String fileName(Part part) {
        return FOLDER + id + (part == Part.HTML ? ".html" : ".txt");
    }

    /** Which message the round-up writes about entries of this kind. */
    public static EmailTemplate forOwner(OwnerType type) {
        return type == OwnerType.USER ? EXPIRING_USER : EXPIRING_SERVER;
    }

    public static Optional<EmailTemplate> byId(String id) {
        return Arrays.stream(values()).filter(template -> template.id.equals(id)).findFirst();
    }

    /** The template a name Thymeleaf asked for belongs to, and which half of it. */
    static Optional<Named> byName(String name) {
        for (EmailTemplate template : values()) {
            if (template.name(Part.HTML).equals(name)) {
                return Optional.of(new Named(template, Part.HTML));
            }
            if (template.hasText && template.name(Part.TEXT).equals(name)) {
                return Optional.of(new Named(template, Part.TEXT));
            }
        }
        return Optional.empty();
    }

    /** One half of one template. */
    record Named(EmailTemplate template, Part part) {}

    /** The two halves a message goes out as. */
    public enum Part {
        HTML,
        TEXT
    }
}
