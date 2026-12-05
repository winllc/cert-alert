package com.winllc.certalert.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.SequenceGenerator;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * A directory subtree whose entries' points of contact are told about their certificates.
 *
 * <p>Notifications go out only about a person or a server whose DN is one of these or is
 * under one; an entry anywhere else has nobody told about it. See
 * {@link com.winllc.certalert.service.AllowedBaseDnService}.
 *
 * <p>Kept as it was typed, which is what the page shows, and in the canonical spelling that
 * makes two ways of writing the same base one row.
 */
@Entity
@Table(name = "allowed_base_dn")
public class AllowedBaseDn {

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "allowed_base_dn_seq")
    @SequenceGenerator(name = "allowed_base_dn_seq", sequenceName = "allowed_base_dn_seq", allocationSize = 50)
    private Long id;

    @Column(nullable = false, length = 512)
    private String dn;

    @Column(name = "normalised_dn", nullable = false, length = 1024)
    private String normalisedDn;

    /** Who added it, as the directory names them; the configuration, where it was seeded from there. */
    @Column(name = "added_by", length = 320)
    private String addedBy;

    @Column(name = "added_at", nullable = false)
    private Instant addedAt;

    protected AllowedBaseDn() {
        // for JPA
    }

    public AllowedBaseDn(String dn, String normalisedDn, String addedBy, Instant addedAt) {
        this.dn = dn;
        this.normalisedDn = normalisedDn;
        this.addedBy = addedBy;
        this.addedAt = addedAt;
    }

    public Long getId() {
        return id;
    }

    public String getDn() {
        return dn;
    }

    public String getNormalisedDn() {
        return normalisedDn;
    }

    public String getAddedBy() {
        return addedBy;
    }

    public Instant getAddedAt() {
        return addedAt;
    }
}
