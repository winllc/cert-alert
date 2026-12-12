package com.winllc.certalert.repository;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.Project;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ProjectRepository extends JpaRepository<Project, Long> {

    /**
     * By name, whatever its case. Through the lowercased key, which is unique: lower(name)
     * matched two rows when two projects differed only in case, and this threw (WEB-7).
     */
    default Optional<Project> findByNameIgnoreCase(String name) {
        return findByNameKey(Project.keyOf(name));
    }

    default boolean existsByNameIgnoreCase(String name) {
        return existsByNameKey(Project.keyOf(name));
    }

    Optional<Project> findByNameKey(String nameKey);

    boolean existsByNameKey(String nameKey);

    List<Project> findAllByOrderByNameAsc();

    /*
     * The sides of one project are each read on their own. Fetched together - one entity graph
     * over members, admins and servers - they came back as one row per member, administrator
     * and server combined: 300 people, 10 administrators and 1,000 servers is three million
     * rows, for a page or for adding one person.
     */

    /** The people in a project, for its page. */
    @Query("select m from Project p join p.members m where p.id = :projectId")
    List<DirectoryUser> findMembersOf(@Param("projectId") Long projectId);

    /** The ids of the people who run a project, for its page. */
    @Query("select a.id from Project p join p.admins a where p.id = :projectId")
    List<Long> findAdminIdsOf(@Param("projectId") Long projectId);

    /** The servers in a project, for its page. */
    @Query("select s from Project p join p.servers s where p.id = :projectId")
    List<DirectoryServer> findServersOf(@Param("projectId") Long projectId);

    /** How many people and servers each project holds, for the list. */
    @Query("select p.id as projectId, size(p.members) as members, size(p.admins) as admins, "
            + "size(p.servers) as servers from Project p")
    List<ProjectSize> countMembership();

    /** {@link #countMembership()} for one project, for the answer to changing it. */
    @Query("select p.id as projectId, size(p.members) as members, size(p.admins) as admins, "
            + "size(p.servers) as servers from Project p where p.id = :projectId")
    ProjectSize countMembershipOf(@Param("projectId") Long projectId);

    /** The projects an entry belongs to, for its details page. */
    @Query("select p from Project p join p.members m where m.id = :userId order by p.name")
    List<Project> findByMemberId(@Param("userId") Long userId);

    @Query("select p from Project p join p.servers s where s.id = :serverId order by p.name")
    List<Project> findByServerId(@Param("serverId") Long serverId);

    /** The projects somebody runs, as distinct from the ones they are merely in. */
    @Query("select p from Project p join p.admins a where a.id = :userId order by p.name")
    List<Project> findByAdminId(@Param("userId") Long userId);

    /**
     * Whether this person runs a project this server belongs to - which is what lets them
     * manage that server's points of contact. See {@code ServerAccessPolicy}. Being in the
     * project is not enough: membership is a grouping, and running it is a role.
     */
    @Query("select count(p) > 0 from Project p join p.admins a join p.servers s "
            + "where a.id = :userId and s.id = :serverId")
    boolean existsAdminOfServer(@Param("userId") Long userId, @Param("serverId") Long serverId);

    /**
     * Everybody who runs a project this server belongs to. They hear about its certificates
     * expiring, which is the other half of what the role carries.
     */
    @Query("select distinct a.id from Project p join p.admins a join p.servers s where s.id = :serverId")
    List<Long> findAdminIdsByServerId(@Param("serverId") Long serverId);

    /** {@link #findAdminIdsByServerId} for many servers at once, as {@code [serverId, adminId]}. */
    @Query("select distinct s.id, a.id from Project p join p.admins a join p.servers s "
            + "where s.id in :serverIds order by s.id, a.id")
    List<Object[]> findAdminIdsByServerIdIn(@Param("serverIds") java.util.Collection<Long> serverIds);

    /** Projection for {@link #countMembership()}. */
    interface ProjectSize {
        Long getProjectId();

        int getMembers();

        int getAdmins();

        int getServers();
    }
}
