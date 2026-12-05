package com.winllc.certalert.repository;

import com.winllc.certalert.domain.AllowedBaseDn;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface AllowedBaseDnRepository extends JpaRepository<AllowedBaseDn, Long> {

    List<AllowedBaseDn> findAllByOrderByNormalisedDnAsc();

    boolean existsByNormalisedDn(String normalisedDn);

    /** The canonical spellings alone: all a round-up needs to know. */
    @Query("select b.normalisedDn from AllowedBaseDn b")
    List<String> findAllNormalised();
}
