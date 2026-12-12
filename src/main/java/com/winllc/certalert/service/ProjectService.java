package com.winllc.certalert.service;

import com.winllc.certalert.audit.AuditRecord;
import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.Project;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ProjectRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Projects, and who and what is in them.
 *
 * <p>Joining and leaving are recorded against the entry rather than the project: the
 * question somebody asks later is "why is this server in the payroll project", and they ask
 * it while looking at the server.
 */
@Service
public class ProjectService {

    private final AuditLog auditLog;

    private static final Logger log = LoggerFactory.getLogger(ProjectService.class);

    private final ProjectRepository projects;
    private final DirectoryUserRepository users;
    private final DirectoryServerRepository servers;
    private final AuditService auditService;
    private final Clock clock;

    public ProjectService(
            ProjectRepository projects,
            DirectoryUserRepository users,
            DirectoryServerRepository servers,
            AuditService auditService,
            Clock clock,
            AuditLog auditLog) {
        this.auditLog = auditLog;
        this.projects = projects;
        this.users = users;
        this.servers = servers;
        this.auditService = auditService;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<Project> list() {
        return projects.findAllByOrderByNameAsc();
    }

    /** The project alone; its sides load when they are first asked for. */
    @Transactional(readOnly = true)
    public Project get(Long id) {
        return projects.findById(id).orElseThrow(() -> notFound(id));
    }

    /**
     * A project with the people and servers in it, sorted by name, and the ids of the people
     * who run it: what its page shows. Each side is one query of its own.
     */
    @Transactional(readOnly = true)
    public Detail detail(Long id) {
        Project project = get(id);
        List<DirectoryUser> members = new ArrayList<>(projects.findMembersOf(id));
        members.sort(Comparator.comparing(DirectoryUser::getDisplayName, Comparator.nullsLast(Comparator.naturalOrder())));
        List<DirectoryServer> inProject = new ArrayList<>(projects.findServersOf(id));
        inProject.sort(Comparator.comparing(DirectoryServer::getCommonName, Comparator.nullsLast(Comparator.naturalOrder())));
        return new Detail(project, members, inProject, Set.copyOf(projects.findAdminIdsOf(id)));
    }

    /** What {@link #detail} returns. */
    public record Detail(Project project, List<DirectoryUser> members, List<DirectoryServer> servers, Set<Long> adminIds) {}

    @Transactional
    public Project create(String name, String description, String createdBy) {
        String trimmed = requireName(name);
        if (projects.existsByNameIgnoreCase(trimmed)) {
            throw new AlreadyExistsException(
                    "Project already exists", "A project called '%s' already exists".formatted(trimmed));
        }
        Project project = projects.save(new Project(trimmed, description, createdBy, Instant.now(clock)));
        log.info("Created project '{}', by {}", trimmed, createdBy);
        auditLog.record(AuditRecord.of(AuditRecord.Category.DATA, "project.created")
                .target("project", String.valueOf(project.getId()), trimmed)
                .detail("description", description));
        return project;
    }

    @Transactional
    public Project rename(Long id, String name, String description) {
        Project project = projects.findById(id).orElseThrow(() -> notFound(id));
        String trimmed = requireName(name);
        projects.findByNameIgnoreCase(trimmed).ifPresent(other -> {
            if (!other.getId().equals(id)) {
                throw new AlreadyExistsException(
                    "Project already exists", "A project called '%s' already exists".formatted(trimmed));
            }
        });
        String oldName = project.getName();
        String oldDescription = project.getDescription();
        project.rename(trimmed, description);
        auditLog.record(AuditRecord.of(AuditRecord.Category.DATA, "project.updated")
                .target("project", String.valueOf(id), trimmed)
                .change("name", oldName, trimmed)
                .change("description", oldDescription, project.getDescription()));
        return project;
    }

    /**
     * Deletes the project. The entries in it are the directory's and are untouched; only
     * the grouping goes.
     */
    @Transactional
    public void delete(Long id) {
        Project project = projects.findById(id).orElseThrow(() -> notFound(id));
        projects.delete(project);
        log.info("Deleted project '{}'", project.getName());
        auditLog.record(AuditRecord.of(AuditRecord.Category.DATA, "project.deleted")
                .severity(AuditRecord.Severity.NOTICE)
                .target("project", String.valueOf(id), project.getName()));
    }

    /*
     * Joining and leaving write the one row of the join table (ProjectRepository), rather than
     * changing the project's sets, which loaded the whole side of the project to add or remove
     * one entry. The project and the entry are still read: a missing one is a 404, and the
     * audit record names both. A change is recorded only when a row was written or removed.
     */

    @Transactional
    public void addMember(Long projectId, Long userId) {
        Project project = get(projectId);
        DirectoryUser user = users.findById(userId).orElseThrow(() -> ResourceNotFoundException.user(userId));
        if (projects.addMember(projectId, userId) > 0) {
            record(AuditEvent.SubjectRef.of(user), AuditAction.PROJECT_JOINED, project);
        }
    }

    /** Leaving the project gives up running it: a non-member cannot administer it. */
    @Transactional
    public void removeMember(Long projectId, Long userId) {
        Project project = get(projectId);
        DirectoryUser user = users.findById(userId).orElseThrow(() -> ResourceNotFoundException.user(userId));
        projects.removeAdmin(projectId, userId);
        if (projects.removeMember(projectId, userId) > 0) {
            record(AuditEvent.SubjectRef.of(user), AuditAction.PROJECT_LEFT, project);
        }
    }

    /**
     * Gives somebody the running of a project: the contacts on its servers, and the notices
     * about their certificates. They are made a member too if they were not one - there is
     * no administering a project from outside it.
     */
    @Transactional
    public void addAdmin(Long projectId, Long userId) {
        Project project = get(projectId);
        DirectoryUser user = users.findById(userId).orElseThrow(() -> ResourceNotFoundException.user(userId));
        projects.addMember(projectId, userId);
        if (projects.addAdmin(projectId, userId) > 0) {
            record(AuditEvent.SubjectRef.of(user), AuditAction.PROJECT_ADMIN_ADDED, project);
            log.info("{} now runs the project '{}'", user.getDn(), project.getName());
        }
    }

    /** Takes the role away. They stay in the project; it was a role, not a membership. */
    @Transactional
    public void removeAdmin(Long projectId, Long userId) {
        Project project = get(projectId);
        DirectoryUser user = users.findById(userId).orElseThrow(() -> ResourceNotFoundException.user(userId));
        if (projects.removeAdmin(projectId, userId) > 0) {
            record(AuditEvent.SubjectRef.of(user), AuditAction.PROJECT_ADMIN_REMOVED, project);
        }
    }

    @Transactional
    public void addServer(Long projectId, Long serverId) {
        Project project = get(projectId);
        DirectoryServer server =
                servers.findById(serverId).orElseThrow(() -> ResourceNotFoundException.server(serverId));
        if (projects.addServer(projectId, serverId) > 0) {
            record(AuditEvent.SubjectRef.of(server), AuditAction.PROJECT_JOINED, project);
        }
    }

    @Transactional
    public void removeServer(Long projectId, Long serverId) {
        Project project = get(projectId);
        DirectoryServer server =
                servers.findById(serverId).orElseThrow(() -> ResourceNotFoundException.server(serverId));
        if (projects.removeServer(projectId, serverId) > 0) {
            record(AuditEvent.SubjectRef.of(server), AuditAction.PROJECT_LEFT, project);
        }
    }

    @Transactional(readOnly = true)
    public List<Project> forUser(Long userId) {
        return projects.findByMemberId(userId);
    }

    /** The projects somebody runs, as distinct from the ones they are merely in. */
    @Transactional(readOnly = true)
    public List<Project> administeredBy(Long userId) {
        return projects.findByAdminId(userId);
    }

    @Transactional(readOnly = true)
    public List<Project> forServer(Long serverId) {
        return projects.findByServerId(serverId);
    }

    private void record(AuditEvent.SubjectRef subject, AuditAction action, Project project) {
        auditService.record(AuditEvent.about(subject, action, summaryOf(action, project), Instant.now(clock))
                .by(AuditActors.current(AuditActors.SYSTEM))
                .to(project.getName()));
    }

    private String summaryOf(AuditAction action, Project project) {
        return switch (action) {
            case PROJECT_JOINED -> "Added to the project '%s'".formatted(project.getName());
            case PROJECT_LEFT -> "Removed from the project '%s'".formatted(project.getName());
            case PROJECT_ADMIN_ADDED -> "Now runs the project '%s': its servers' contacts and their expiry notices"
                    .formatted(project.getName());
            case PROJECT_ADMIN_REMOVED -> "No longer runs the project '%s'".formatted(project.getName());
            default -> "The project '%s'".formatted(project.getName());
        };
    }

    private String requireName(String name) {
        String trimmed = name == null ? "" : name.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("A project needs a name");
        }
        return trimmed;
    }

    private ResourceNotFoundException notFound(Long id) {
        return new ResourceNotFoundException("No project with id " + id);
    }
}
