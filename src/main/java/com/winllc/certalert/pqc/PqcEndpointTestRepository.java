package com.winllc.certalert.pqc;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface PqcEndpointTestRepository extends JpaRepository<PqcEndpointTest, Long> {

    /** A server's tests, newest first. */
    @Query("select t from PqcEndpointTest t where t.server.id = :serverId order by t.testedAt desc, t.id desc")
    List<PqcEndpointTest> findForServer(@Param("serverId") Long serverId, Pageable pageable);

    Optional<PqcEndpointTest> findFirstByServerIdOrderByTestedAtDescIdDesc(Long serverId);

    /** The newest test's id, or null with none: a cheap way to tell that a test has been made. */
    @Query("select max(t.id) from PqcEndpointTest t")
    Long lastId();

    /** The newest test of each server that has been tested, server attached. */
    @Query("""
            select t from PqcEndpointTest t join fetch t.server s
            where t.testedAt = (select max(u.testedAt) from PqcEndpointTest u where u.server = t.server)
            order by t.testedAt desc
            """)
    List<PqcEndpointTest> findLatestPerServer(Pageable pageable);

    /** How each tested server's newest test came out, counted over every one of them. */
    @Query("""
            select t.outcome as outcome, count(t) as total from PqcEndpointTest t
            where t.testedAt = (select max(u.testedAt) from PqcEndpointTest u where u.server = t.server)
            group by t.outcome
            """)
    List<OutcomeCount> countLatestPerServerByOutcome();

    /** Every test, newest first, server attached. */
    @Query(value = "select t from PqcEndpointTest t join fetch t.server order by t.testedAt desc, t.id desc",
            countQuery = "select count(t) from PqcEndpointTest t")
    List<PqcEndpointTest> findRecent(Pageable pageable);

    @Modifying
    @Query("delete from PqcEndpointTest t where t.server.id = :serverId and t.testedAt < :before")
    int deleteForServerBefore(@Param("serverId") Long serverId, @Param("before") Instant before);

    interface OutcomeCount {
        PqcEndpointTest.Outcome getOutcome();

        long getTotal();
    }
}
