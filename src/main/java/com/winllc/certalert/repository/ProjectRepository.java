package com.winllc.certalert.repository;

import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.Project;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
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

    /*
     * Joining and leaving, one row of a join table at a time. Through the entity, adding or
     * removing one person or server loaded the whole side of the project first - every member,
     * to add one - so the work grew with the project. Each of these touches the one row, and
     * answers how many it changed, which is how the caller knows whether anything happened and
     * is worth recording. "Insert if absent" in plain SQL that PostgreSQL and H2 both take; the
     * primary key still refuses a row two requests at once might both add.
     */

    @Modifying
    @Query(value = """
            insert into project_user (project_id, user_id)
            select p.id, :userId from project p
            where p.id = :projectId
              and not exists (select 1 from project_user m where m.project_id = :projectId and m.user_id = :userId)
            """, nativeQuery = true)
    int addMember(@Param("projectId") long projectId, @Param("userId") long userId);

    @Modifying
    @Query(value = "delete from project_user where project_id = :projectId and user_id = :userId", nativeQuery = true)
    int removeMember(@Param("projectId") long projectId, @Param("userId") long userId);

    @Modifying
    @Query(value = """
            insert into project_admin (project_id, user_id)
            select p.id, :userId from project p
            where p.id = :projectId
              and not exists (select 1 from project_admin a where a.project_id = :projectId and a.user_id = :userId)
            """, nativeQuery = true)
    int addAdmin(@Param("projectId") long projectId, @Param("userId") long userId);

    @Modifying
    @Query(value = "delete from project_admin where project_id = :projectId and user_id = :userId", nativeQuery = true)
    int removeAdmin(@Param("projectId") long projectId, @Param("userId") long userId);

    @Modifying
    @Query(value = """
            insert into project_server (project_id, server_id)
            select p.id, :serverId from project p
            where p.id = :projectId
              and not exists (select 1 from project_server s where s.project_id = :projectId and s.server_id = :serverId)
            """, nativeQuery = true)
    int addServer(@Param("projectId") long projectId, @Param("serverId") long serverId);

    @Modifying
    @Query(value = "delete from project_server where project_id = :projectId and server_id = :serverId",
            nativeQuery = true)
    int removeServer(@Param("projectId") long projectId, @Param("serverId") long serverId);

    /** Projection for {@link #countMembership()}. */
    interface ProjectSize {
        Long getProjectId();

        int getMembers();

        int getAdmins();

        int getServers();
    }
}
