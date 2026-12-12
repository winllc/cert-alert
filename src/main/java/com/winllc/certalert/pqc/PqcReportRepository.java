package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.CachedCertificate;
import com.winllc.certalert.domain.PqcReadiness;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.datatables.repository.DataTablesRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/**
 * The post-quantum report's queries, and the drill-down table's.
 *
 * <p>Every number is a grouped count done by the database, as the metrics page's are: the
 * report has to answer for a directory of a hundred thousand certificates.
 *
 * <p>The entity breakdowns sum one CASE per class, so a single grouped pass gives each entry's
 * whole profile, and order by the worst classes first.
 */
public interface PqcReportRepository extends DataTablesRepository<CachedCertificate, Long> {

    /** One page of certificates classified under another policy than {@code key}, or never. */
    @Query("""
            select c from CachedCertificate c
            where (c.pqcPolicy is null or c.pqcPolicy <> :key)
              and c.id > :afterId
            order by c.id
            """)
    List<CachedCertificate> findClassifiedOtherwise(
            @Param("key") String key, @Param("afterId") long afterId, Pageable pageable);

    @Query("select count(c) from CachedCertificate c where c.pqcPolicy is null or c.pqcPolicy <> :key")
    long countClassifiedOtherwise(@Param("key") String key);

    @Query("select c.pqcReadiness as readiness, count(c) as total from CachedCertificate c group by c.pqcReadiness")
    List<ReadinessCount> countByReadiness();

    @Query("""
            select c.pqcReadiness as readiness, count(c) as total from CachedCertificate c
            where c.user is not null group by c.pqcReadiness
            """)
    List<ReadinessCount> countUsersByReadiness();

    @Query("""
            select c.pqcReadiness as readiness, count(c) as total from CachedCertificate c
            where c.server is not null group by c.pqcReadiness
            """)
    List<ReadinessCount> countServersByReadiness();

    /** By key, as the report groups keys, with the class each key is in. */
    @Query("""
            select c.pqcKey as name, c.pqcReadiness as readiness, count(c) as total
            from CachedCertificate c
            where c.pqcReadiness is not null
            group by c.pqcKey, c.pqcReadiness
            order by count(c) desc
            """)
    List<AlgorithmCount> countByKey();

    /** By the signature their issuers put on them. */
    @Query("""
            select c.pqcSignature as name, count(c) as total
            from CachedCertificate c
            where c.pqcReadiness is not null
            group by c.pqcSignature
            order by count(c) desc
            """)
    List<NameTotal> countBySignature();

    /** Due to move by this day: their next deadline falls on or before it. */
    @Query("select count(c) from CachedCertificate c where c.pqcMigrateBy is not null and c.pqcMigrateBy <= :day")
    long countDueBy(@Param("day") LocalDate day);

    /** Of those, the ones still valid after it, which are the ones that will be caught out. */
    @Query("""
            select count(c) from CachedCertificate c
            where c.pqcMigrateBy is not null and c.pqcMigrateBy <= :day and c.notAfter > :after
            """)
    long countDueByAndValidAfter(@Param("day") LocalDate day, @Param("after") Instant after);

    @Query("select count(c) from CachedCertificate c where c.pqcMilestone = :milestone and c.pqcReadiness = :readiness")
    long countNonCompliantUnder(@Param("milestone") String milestone, @Param("readiness") PqcReadiness readiness);

    String PROFILE = """
            sum(case when c.pqcReadiness = com.winllc.certalert.domain.PqcReadiness.NON_COMPLIANT then 1 else 0 end) as nonCompliant,
            sum(case when c.pqcReadiness = com.winllc.certalert.domain.PqcReadiness.VULNERABLE then 1 else 0 end) as vulnerable,
            sum(case when c.pqcReadiness = com.winllc.certalert.domain.PqcReadiness.UNKNOWN then 1 else 0 end) as unknown,
            sum(case when c.pqcReadiness = com.winllc.certalert.domain.PqcReadiness.HYBRID then 1 else 0 end) as hybrid,
            sum(case when c.pqcReadiness = com.winllc.certalert.domain.PqcReadiness.QUANTUM_SAFE then 1 else 0 end) as quantumSafe,
            count(c) as total,
            min(c.pqcMigrateBy) as migrateBy
            """;

    String WORST_FIRST = """
            order by sum(case when c.pqcReadiness = com.winllc.certalert.domain.PqcReadiness.NON_COMPLIANT then 1 else 0 end) desc,
                     sum(case when c.pqcReadiness = com.winllc.certalert.domain.PqcReadiness.VULNERABLE then 1 else 0 end) desc,
                     sum(case when c.pqcReadiness = com.winllc.certalert.domain.PqcReadiness.UNKNOWN then 1 else 0 end) desc,
                     count(c) desc
            """;

    @Query("select s.id as id, coalesce(s.commonName, s.uid, s.dn) as name, " + PROFILE + """
            from CachedCertificate c join c.server s
            group by s.id, s.commonName, s.uid, s.dn
            """ + WORST_FIRST)
    List<Profile> serverProfiles(Pageable pageable);

    @Query("select u.id as id, coalesce(u.displayName, u.commonName, u.uid, u.dn) as name, " + PROFILE + """
            from CachedCertificate c join c.user u
            group by u.id, u.displayName, u.commonName, u.uid, u.dn
            """ + WORST_FIRST)
    List<Profile> userProfiles(Pageable pageable);

    @Query("select p.id as id, p.name as name, " + PROFILE + """
            from Project p join p.servers s join s.certificates c
            group by p.id, p.name
            """)
    List<Profile> projectServerProfiles();

    @Query("select p.id as id, p.name as name, " + PROFILE + """
            from Project p join p.members u join u.certificates c
            group by p.id, p.name
            """)
    List<Profile> projectMemberProfiles();

    /** One project's servers' certificates: {@link #projectServerProfiles()} for that project alone. */
    @Query("select p.id as id, p.name as name, " + PROFILE + """
            from Project p join p.servers s join s.certificates c
            where p.id = :projectId
            group by p.id, p.name
            """)
    List<Profile> projectServerProfile(@Param("projectId") Long projectId);

    /** One project's members' certificates. */
    @Query("select p.id as id, p.name as name, " + PROFILE + """
            from Project p join p.members u join u.certificates c
            where p.id = :projectId
            group by p.id, p.name
            """)
    List<Profile> projectMemberProfile(@Param("projectId") Long projectId);

    @Query("select 0L as id, s.dutyOrganization as name, " + PROFILE + """
            from CachedCertificate c join c.server s
            group by s.dutyOrganization
            """)
    List<Profile> serverOrganizationProfiles();

    @Query("select 0L as id, u.dutyOrganization as name, " + PROFILE + """
            from CachedCertificate c join c.user u
            group by u.dutyOrganization
            """)
    List<Profile> userOrganizationProfiles();

    @Query("select 0L as id, concat(coalesce(s.dutyOrganization, ''), ' / ', coalesce(s.dutySubOrganization, '')) as name, "
            + PROFILE + """
            from CachedCertificate c join c.server s
            where s.dutySubOrganization is not null
            group by s.dutyOrganization, s.dutySubOrganization
            """)
    List<Profile> serverSubOrganizationProfiles();

    @Query("select 0L as id, concat(coalesce(u.dutyOrganization, ''), ' / ', coalesce(u.dutySubOrganization, '')) as name, "
            + PROFILE + """
            from CachedCertificate c join c.user u
            where u.dutySubOrganization is not null
            group by u.dutyOrganization, u.dutySubOrganization
            """)
    List<Profile> userSubOrganizationProfiles();

    /** One entry's certificates by class. */
    @Query("""
            select c.pqcReadiness as readiness, count(c) as total from CachedCertificate c
            where c.server.id = :serverId group by c.pqcReadiness
            """)
    List<ReadinessCount> countForServer(@Param("serverId") Long serverId);

    @Query("""
            select c.pqcReadiness as readiness, count(c) as total from CachedCertificate c
            where c.user.id = :userId group by c.pqcReadiness
            """)
    List<ReadinessCount> countForUser(@Param("userId") Long userId);

    @Query("select c from CachedCertificate c where c.server.id = :serverId order by c.notAfter desc")
    List<CachedCertificate> findForServer(@Param("serverId") Long serverId);

    @Query("select c from CachedCertificate c where c.user.id = :userId order by c.notAfter desc")
    List<CachedCertificate> findForUser(@Param("userId") Long userId);

    interface ReadinessCount {
        PqcReadiness getReadiness();

        long getTotal();
    }

    interface AlgorithmCount {
        String getName();

        PqcReadiness getReadiness();

        long getTotal();
    }

    interface NameTotal {
        String getName();

        long getTotal();
    }

    /** One entity's certificates, by class. */
    interface Profile {
        Long getId();

        String getName();

        Long getNonCompliant();

        Long getVulnerable();

        Long getUnknown();

        Long getHybrid();

        Long getQuantumSafe();

        Long getTotal();

        LocalDate getMigrateBy();
    }
}
