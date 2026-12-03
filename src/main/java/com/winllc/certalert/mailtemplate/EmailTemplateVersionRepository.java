package com.winllc.certalert.mailtemplate;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface EmailTemplateVersionRepository extends JpaRepository<EmailTemplateVersion, Long> {

    /** A template's history, newest first. */
    List<EmailTemplateVersion> findByTemplateOrderByVersionDesc(String template);

    Optional<EmailTemplateVersion> findByTemplateAndVersion(String template, int version);

    Optional<EmailTemplateVersion> findFirstByTemplateOrderByVersionDesc(String template);

    /** The newest version of every template that has one: what each currently says. */
    @Query("""
            select v from EmailTemplateVersion v
            where v.version = (select max(w.version) from EmailTemplateVersion w where w.template = v.template)
            """)
    List<EmailTemplateVersion> findCurrent();
}
