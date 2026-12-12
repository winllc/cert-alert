package com.winllc.certalert.repository;

import com.winllc.certalert.audit.AuditApiToken;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

public interface AuditApiTokenRepository extends JpaRepository<AuditApiToken, Long> {

    Optional<AuditApiToken> findByTokenHash(String tokenHash);

    List<AuditApiToken> findAllByOrderByCreatedAtDesc();

    /**
     * Records a use. Touches only the last-used time, and nothing at all once the token is
     * revoked, so a pull racing a revocation cannot write the revocation back out (AUD-3).
     */
    @Transactional
    @Modifying
    @Query("update AuditApiToken t set t.lastUsedAt = :at where t.id = :id and t.revokedAt is null")
    int markUsed(@Param("id") Long id, @Param("at") Instant at);
}
