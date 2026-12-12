package com.winllc.certalert.repository;

import com.winllc.certalert.domain.DirectoryServer;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.datatables.repository.DataTablesRepository;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/**
 * IC Non-Person Entities, exposed to the search tables through {@link DataTablesRepository}.
 *
 * <p>The two collections are fetched by separate methods on purpose. Joining both in one
 * query multiplies the rows together, and a {@code List} of certificates would come back
 * holding duplicates.
 */
public interface DirectoryServerRepository extends DataTablesRepository<DirectoryServer, Long> {

    Optional<DirectoryServer> findByDn(String dn);

    @EntityGraph(attributePaths = "certificates")
    List<DirectoryServer> findAllByDnIn(Collection<String> dns);

    @EntityGraph(attributePaths = "certificates")
    Optional<DirectoryServer> findWithCertificatesById(Long id);

    @EntityGraph(attributePaths = "serverPocs")
    Optional<DirectoryServer> findWithPocsById(Long id);

    /**
     * The {@code serverPOC} values of these servers, as {@code [serverId, value]}, without
     * loading the servers: what the round-up needs to work out who to tell.
     */
    @Query("select s.id, p from DirectoryServer s join s.serverPocs p where s.id in :ids")
    List<Object[]> findPocsByServerIdIn(@Param("ids") Collection<Long> ids);

    /**
     * These servers' DNs, as {@code [serverId, dn]}, without loading the servers: what
     * deciding whether anybody is told about them needs.
     */
    @Query("select s.id, s.dn from DirectoryServer s where s.id in :ids")
    List<Object[]> findDnsByIdIn(@Param("ids") Collection<Long> ids);

    /**
     * What the next prune would delete, named well enough to audit. Read before the bulk
     * delete, because afterwards there is nothing left to name.
     */
    @Query("select s.id as id, s.dn as dn, coalesce(s.commonName, s.uid) as name from DirectoryServer s "
            + "where s.lastSyncedAt < :cutoff")
    List<PrunableEntry> findPrunableBefore(@Param("cutoff") Instant cutoff);

    /**
     * Servers whose name or URL contains this text, for a picker. Bounded by the page size
     * and by how much somebody types, like the one for people.
     */
    @Query("select s from DirectoryServer s where lower(s.commonName) like concat('%', :term, '%') "
            + "or lower(s.serverUrl) like concat('%', :term, '%') order by s.commonName")
    List<DirectoryServer> searchByName(@Param("term") String term, Pageable pageable);

    long countByCertificateCount(int certificateCount);

    long countByLastSyncedAtBefore(Instant cutoff);

    /** When the most recently seen of those the prune would remove was last seen. */
    @Query("select max(s.lastSyncedAt) from DirectoryServer s where s.lastSyncedAt < :cutoff")
    Instant findNewestSyncedBefore(@Param("cutoff") Instant cutoff);

    /**
     * The prune's delete, of the entries it has just named and only those still unseen: one
     * seen again since it was named is left where it is. The cascade takes the certificates and contacts
     * with it.
     */
    @Modifying
    @Query("delete from DirectoryServer s where s.id in :ids and s.lastSyncedAt < :cutoff")
    int deleteUnseenIn(@Param("ids") Collection<Long> ids, @Param("cutoff") Instant cutoff);

    /** Which of these are still here: after the prune's delete, those it left. */
    @Query("select s.id from DirectoryServer s where s.id in :ids")
    List<Long> findIdsIn(@Param("ids") Collection<Long> ids);

    /**
     * The certificate roll-up across every entry, as one grouped query rather than a count
     * per state.
     */
    @Query("select s.certificateStatus as status, count(s) as total from DirectoryServer s "
            + "group by s.certificateStatus")
    List<CertificateStatusCount> countByCertificateStatus();

    /**
     * Removes one entry by name. The foreign keys cascade, so its certificates and its
     * identifiers or contacts go with it.
     */
    @Modifying
    @Query("delete from DirectoryServer s where s.dn = :dn")
    int deleteByDn(@Param("dn") String dn);

    /** The entry at this name, named well enough to audit its removal. */
    @Query("select s.id as id, s.dn as dn, coalesce(s.commonName, s.uid) as name from DirectoryServer s "
            + "where s.dn = :dn")
    List<PrunableEntry> findPrunableByDn(@Param("dn") String dn);
}
