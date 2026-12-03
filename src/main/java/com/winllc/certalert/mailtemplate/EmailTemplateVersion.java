package com.winllc.certalert.mailtemplate;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.SequenceGenerator;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * One saved state of an email template edited in the browser.
 *
 * <p>Never changed once written: a save, a revert and a reset each add a row, and a
 * template's current text is its newest one. A reset row carries no text - it says the
 * template is back to whatever the override directory or the jar has.
 */
@Entity
@Table(name = "email_template_version")
public class EmailTemplateVersion {

    /** What a version did. */
    public enum Action {
        /** Somebody saved new text. */
        EDITED("Edited"),
        /** An earlier version's text put back, as a version of its own. */
        REVERTED("Reverted"),
        /** The edit taken away: the directory's or the packaged template applies again. */
        RESET("Reset to default");

        private final String label;

        Action(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "email_template_version_seq")
    @SequenceGenerator(
            name = "email_template_version_seq", sequenceName = "email_template_version_seq", allocationSize = 50)
    private Long id;

    @Column(nullable = false, length = 64)
    private String template;

    @Column(nullable = false)
    private int version;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Action action;

    @Column(name = "html_body", length = 100_000)
    private String htmlBody;

    @Column(name = "text_body", length = 100_000)
    private String textBody;

    @Column(name = "reverted_from")
    private Integer revertedFrom;

    @Column(length = 500)
    private String note;

    @Column(name = "created_by", length = 320)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected EmailTemplateVersion() {
        // for JPA
    }

    EmailTemplateVersion(
            EmailTemplate template,
            int version,
            Action action,
            String htmlBody,
            String textBody,
            Integer revertedFrom,
            String note,
            String createdBy,
            Instant createdAt) {
        this.template = template.id();
        this.version = version;
        this.action = action;
        this.htmlBody = htmlBody;
        this.textBody = textBody;
        this.revertedFrom = revertedFrom;
        this.note = note;
        this.createdBy = createdBy;
        this.createdAt = createdAt;
    }

    public Long getId() {
        return id;
    }

    public String getTemplate() {
        return template;
    }

    public int getVersion() {
        return version;
    }

    public Action getAction() {
        return action;
    }

    /** Null on a reset. */
    public String getHtmlBody() {
        return htmlBody;
    }

    /** Null on a reset, and for a template with no plain-text half. */
    public String getTextBody() {
        return textBody;
    }

    public Integer getRevertedFrom() {
        return revertedFrom;
    }

    public String getNote() {
        return note;
    }

    public String getCreatedBy() {
        return createdBy;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    /** Whether this version holds text of its own, rather than handing back to the default. */
    public boolean isEdit() {
        return action != Action.RESET;
    }

    /** The half asked for. */
    public String body(EmailTemplate.Part part) {
        return part == EmailTemplate.Part.HTML ? htmlBody : textBody;
    }
}
