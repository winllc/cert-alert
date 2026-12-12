package com.winllc.certalert.repository;

import com.winllc.certalert.domain.ServerAttributeDefinition;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ServerAttributeDefinitionRepository extends JpaRepository<ServerAttributeDefinition, Long> {

    /** In the order somebody arranged them, then by name so ties are stable. */
    List<ServerAttributeDefinition> findAllByOrderByDisplayOrderAscNameAsc();

    /** By label, whatever its case, through the lowercased key, which is unique (WEB-7, DB-9). */
    default Optional<ServerAttributeDefinition> findByNameIgnoreCase(String name) {
        return findByNameKey(ServerAttributeDefinition.keyOf(name));
    }

    /**
     * An attribute is managed once: two definitions of it would disagree about its shape.
     * Through the lowercased key, which is unique.
     */
    default Optional<ServerAttributeDefinition> findByLdapAttributeIgnoreCase(String ldapAttribute) {
        return findByLdapAttributeKey(ServerAttributeDefinition.keyOf(ldapAttribute));
    }

    Optional<ServerAttributeDefinition> findByNameKey(String nameKey);

    Optional<ServerAttributeDefinition> findByLdapAttributeKey(String ldapAttributeKey);
}
