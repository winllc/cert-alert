package com.winllc.certalert.repository;

import com.winllc.certalert.domain.DirectoryUser;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.data.jpa.datatables.repository.DataTablesRepository;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/**
 * IC Persons, exposed to the search tables through {@link DataTablesRepository} so
 * DataTables paging, ordering, global search and per-column search map straight onto the
 * query.
 */
public interface DirectoryUserRepository extends DataTablesRepository<DirectoryUser, Long> {

    Optional<DirectoryUser> findByDn(String dn);

    /**
     * The entry at this distinguished name, however its letters are cased.
     *
     * <p>A DN is compared case-insensitively by the directory, so binding as
     * {@code uid=ALICE,ou=people} is binding as the entry a sweep cached as
     * {@code uid=alice,ou=people}. Only asked after the exact lookup misses: the function on
     * the column cannot use the unique index, and the exact form is what nearly every
     * sign-in presents.
     *
     * @param dn the name, already lowercased
     */
    @Query("select u from DirectoryUser u where lower(u.dn) = :dn")
    List<DirectoryUser> findByLowercaseDn(@Param("dn") String dn);

    /**
     * Loads a whole sync batch in one query. Certificates come along because reconciliation
     * always needs them; identifiers are left lazy and batch-fetched.
     */
    @EntityGraph(attributePaths = "certificates")
    List<DirectoryUser> findAllByDnIn(Collection<String> dns);

    @EntityGraph(attributePaths = "certificates")
    Optional<DirectoryUser> findWithCertificatesById(Long id);

    @Query("select i from DirectoryUser u join u.identifiers i where u.id = :id")
    Set<String> findIdentifiersById(@Param("id") Long id);

    /** The addresses read from the deployment's own attributes - directory data, unlike an alias. */
    @Query("select a from DirectoryUser u join u.additionalEmails a where u.id = :id")
    Set<String> findAdditionalEmailsById(@Param("id") Long id);

    /**
     * Finds the person the directory knows by this value - an address, a uid, a name.
     * Returns a list because nothing stops two entries sharing a common name.
     */
    @Query("select distinct u from DirectoryUser u join u.identifiers i where i = :identifier")
    List<DirectoryUser> findByIdentifier(@Param("identifier") String identifier);

    /**
     * {@link #findByIdentifier} for many values at once: each value with a person it names,
     * as {@code [identifier, DirectoryUser]}, in id order. For the round-up, which resolves
     * the points of contact of a thousand servers in the queries one server used to take.
     */
    @Query("select i, u from DirectoryUser u join u.identifiers i where i in :identifiers order by u.id")
    List<Object[]> findByIdentifierIn(@Param("identifiers") Collection<String> identifiers);

    /**
     * People whose name, uid or any of their addresses contains this text, for the contact
     * picker. Identifiers are already lowercased, so the caller lowercases the term and the
     * match needs no function on the column.
     *
     * <p>A contains match cannot use the index on identifier. It is bounded by the page
     * size and by how much somebody types, which is enough at the scale this is asked at -
     * a directory of a few hundred thousand people that wants it faster wants a trigram
     * index on {@code directory_user_identifier.identifier}.
     */
    @Query("select distinct u from DirectoryUser u join u.identifiers i "
            + "where i like concat('%', :term, '%') order by u.displayName, u.uid")
    List<DirectoryUser> searchByIdentifier(@Param("term") String term, Pageable pageable);

    /**
     * What the next prune would delete, named well enough to audit. Read before the bulk
     * delete, because afterwards there is nothing left to name.
     */
    @Query("select u.id as id, u.dn as dn, coalesce(u.displayName, u.commonName, u.uid) as name from DirectoryUser u "
            + "where u.lastSyncedAt < :cutoff")
    List<PrunableEntry> findPrunableBefore(@Param("cutoff") Instant cutoff);

    long countByCertificateCount(int certificateCount);

    long countByLastSyncedAtBefore(Instant cutoff);

    /** When the most recently seen of those the prune would remove was last seen. */
    @Query("select max(u.lastSyncedAt) from DirectoryUser u where u.lastSyncedAt < :cutoff")
    Instant findNewestSyncedBefore(@Param("cutoff") Instant cutoff);

    /**
     * The prune's delete, of the entries it has just named and only those still unseen: one
     * seen again since it was named is left where it is. The cascade takes the certificates and identifiers
     * with it.
     */
    @Modifying
    @Query("delete from DirectoryUser u where u.id in :ids and u.lastSyncedAt < :cutoff")
    int deleteUnseenIn(@Param("ids") Collection<Long> ids, @Param("cutoff") Instant cutoff);

    /** Which of these are still here: after the prune's delete, those it left. */
    @Query("select u.id from DirectoryUser u where u.id in :ids")
    List<Long> findIdsIn(@Param("ids") Collection<Long> ids);

    /**
     * The certificate roll-up across every entry, as one grouped query rather than a count
     * per state.
     */
    @Query("select u.certificateStatus as status, count(u) as total from DirectoryUser u "
            + "group by u.certificateStatus")
    List<CertificateStatusCount> countByCertificateStatus();

    /**
     * Removes one entry by name. The foreign keys cascade, so its certificates and its
     * identifiers or contacts go with it.
     */
    @Modifying
    @Query("delete from DirectoryUser u where u.dn = :dn")
    int deleteByDn(@Param("dn") String dn);

    /** The entry at this name, named well enough to audit its removal. */
    @Query("select u.id as id, u.dn as dn, coalesce(u.displayName, u.commonName, u.uid) as name from DirectoryUser u "
            + "where u.dn = :dn")
    List<PrunableEntry> findPrunableByDn(@Param("dn") String dn);
}
