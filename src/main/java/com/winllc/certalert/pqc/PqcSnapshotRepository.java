package com.winllc.certalert.pqc;

import java.time.LocalDate;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface PqcSnapshotRepository extends JpaRepository<PqcSnapshot, PqcSnapshot.Key> {

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("delete from PqcSnapshot s where s.id.day = :day and s.id.framework = :framework")
    int deleteDay(@Param("day") LocalDate day, @Param("framework") String framework);

    /** The framework's history from a day on, oldest first. */
    @Query("select s from PqcSnapshot s where s.id.framework = :framework and s.id.day >= :from order by s.id.day")
    List<PqcSnapshot> since(@Param("framework") String framework, @Param("from") LocalDate from);
}
