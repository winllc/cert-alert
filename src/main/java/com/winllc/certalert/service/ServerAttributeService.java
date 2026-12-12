package com.winllc.certalert.service;

import com.winllc.certalert.audit.AuditRecord;
import com.winllc.certalert.audit.AuditLog;
import com.winllc.certalert.domain.AuditAction;
import com.winllc.certalert.domain.AuditEvent;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.domain.ServerAttributeDefinition;
import com.winllc.certalert.domain.ServerAttributeType;
import com.winllc.certalert.ldap.LdapServerAttributes;
import com.winllc.certalert.ldap.LdapServerEntry;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.ServerAttributeDefinitionRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The directory attributes this deployment lets people edit from here, and the editing
 * itself.
 *
 * <p>Two halves, deliberately apart. Which attributes are editable is the deployment's
 * shape and an administrator's: naming one adds a field to every server at once. Filling
 * one in is ordinary editing of one server - except that the server is the directory's, so
 * the value is read from the entry when a page asks and written back to it when somebody
 * changes it. Nothing is kept here in between: a copy of an attribute that can be edited in
 * two places is a copy that will disagree with itself.
 *
 * <p>What this application knows that the directory does not is the shape a value should
 * take: that {@code ATOStatus} is one of four words rather than free text, that a flag is a
 * flag. That is what a definition records, and what is checked before anything is written.
 * The directory's own schema still has the last word, and what it refuses comes back as it
 * was refused.
 */
@Service
public class ServerAttributeService {

    private final java.util.Set<String> reserved;
    private final AuditLog auditLog;

    private static final Logger log = LoggerFactory.getLogger(ServerAttributeService.class);

    private static final int MAX_VALUE_LENGTH = 1000;

    /** The widths of the definition's columns (V10): a label and an attribute name, a description, an option. */
    private static final int MAX_LABEL = 120;
    private static final int MAX_DESCRIPTION = 500;
    private static final int MAX_OPTION = 200;

    /** What a directory holds for a boolean: RFC 4517 says these, in upper case. */
    private static final String TRUE = "TRUE";

    private final ServerAttributeDefinitionRepository definitions;
    private final DirectoryServerRepository servers;
    private final LdapServerAttributes directory;
    private final DirectoryPersistenceService persistence;
    private final AuditService auditService;
    private final Clock clock;

    public ServerAttributeService(
            ServerAttributeDefinitionRepository definitions,
            DirectoryServerRepository servers,
            LdapServerAttributes directory,
            DirectoryPersistenceService persistence,
            AuditService auditService,
            Clock clock,
            AuditLog auditLog,
            com.winllc.certalert.ldap.LdapProperties ldap) {
        this.auditLog = auditLog;
        this.reserved = reserved(ldap);
        this.definitions = definitions;
        this.servers = servers;
        this.directory = directory;
        this.persistence = persistence;
        this.auditService = auditService;
        this.clock = clock;
    }

    // -------------------------------------------------------------------------------------
    // Which attributes are editable: an administrator's
    // -------------------------------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<ServerAttributeDefinition> list() {
        return definitions.findAllByOrderByDisplayOrderAscNameAsc();
    }

    @Transactional(readOnly = true)
    public ServerAttributeDefinition get(Long id) {
        return definitions.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("No managed attribute with id " + id));
    }

    @Transactional
    public ServerAttributeDefinition create(
            String ldapAttribute,
            String name,
            String description,
            ServerAttributeType type,
            boolean multiValued,
            List<String> options,
            Integer displayOrder,
            String actor) {

        String attribute = requireAttribute(ldapAttribute);
        String label = name == null || name.isBlank() ? attribute : name.trim();
        requireShape(type, label, description);
        requireUnused(attribute, label, null);

        List<String> cleaned = cleanOptions(type, options);
        boolean several = multiValued && type.allowsMultipleValues();

        Instant now = Instant.now(clock);
        ServerAttributeDefinition definition = definitions.save(new ServerAttributeDefinition(
                attribute,
                label,
                blankToNull(description),
                type,
                several,
                cleaned,
                displayOrder == null ? nextOrder() : displayOrder,
                actor,
                now));
        log.info("The directory attribute {} is now editable here as '{}' ({}, {}), by {}",
                attribute, label, type, several ? "several values" : "one value", actor);
        auditLog.record(describe(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "server-attribute.defined")
                .target("server-attribute", attribute, label), definition));
        return definition;
    }

    @Transactional
    public ServerAttributeDefinition update(
            Long id,
            String ldapAttribute,
            String name,
            String description,
            ServerAttributeType type,
            boolean multiValued,
            List<String> options,
            Integer displayOrder,
            String actor) {

        ServerAttributeDefinition definition = get(id);
        String attribute = requireAttribute(ldapAttribute);
        String label = name == null || name.isBlank() ? attribute : name.trim();
        requireShape(type, label, description);
        requireUnused(attribute, label, id);
        AuditRecord changed = AuditRecord.of(AuditRecord.Category.CONFIGURATION, "server-attribute.changed");
        Snapshot before = Snapshot.of(definition);

        definition.update(
                attribute,
                label,
                blankToNull(description),
                type,
                multiValued && type.allowsMultipleValues(),
                cleanOptions(type, options),
                displayOrder == null ? definition.getDisplayOrder() : displayOrder,
                actor,
                Instant.now(clock));
        log.info("Changed the managed attribute '{}' ({}), by {}", label, attribute, actor);
        before.compare(Snapshot.of(definition), changed.target("server-attribute", attribute, label));
        auditLog.record(changed);
        return definition;
    }

    /**
     * Stops offering an attribute for editing. Nothing is deleted from the directory: the
     * values were never this application's to remove, and a server goes on holding whatever
     * it held.
     */
    @Transactional
    public void delete(Long id, String actor) {
        ServerAttributeDefinition definition = get(id);
        definitions.delete(definition);
        log.info("{} is no longer editable here; what servers hold for it is untouched, by {}",
                definition.getLdapAttribute(), actor);
        auditLog.record(AuditRecord.of(AuditRecord.Category.CONFIGURATION, "server-attribute.retired")
                .target("server-attribute", definition.getLdapAttribute(), definition.getName()));
    }

    // -------------------------------------------------------------------------------------
    // What one server holds: the directory's
    // -------------------------------------------------------------------------------------

    /**
     * What this server's entry holds for each managed attribute, read from the directory
     * rather than from here.
     *
     * <p>Not one transaction: the server and the definitions are read in short ones of their
     * own, and the directory with none open. A directory that is slow to answer (up to the
     * read timeout, a minute) would otherwise hold a pooled database connection for each
     * server page being looked at, and a handful of them would leave nothing for anybody.
     *
     * @return values by definition id, in the order the directory returned them
     */
    public Map<Long, List<String>> valuesFor(Long serverId) {
        DirectoryServer server = requireServer(serverId);
        List<ServerAttributeDefinition> managed = list();
        if (managed.isEmpty()) {
            return Map.of();
        }
        Map<String, List<String>> held = directory.read(
                server.getDn(),
                LdapServerAttributes.namesOf(managed.stream()
                        .map(ServerAttributeDefinition::getLdapAttribute)
                        .toList()));

        Map<Long, List<String>> byDefinition = new LinkedHashMap<>();
        for (ServerAttributeDefinition definition : managed) {
            List<String> values = held.entrySet().stream()
                    .filter(entry -> entry.getKey().equalsIgnoreCase(definition.getLdapAttribute()))
                    .map(Map.Entry::getValue)
                    .findFirst()
                    .orElse(List.of());
            byDefinition.put(definition.getId(), fromDirectory(definition, values));
        }
        return byDefinition;
    }

    /**
     * Writes what this server should hold for one attribute, and brings the cached copy of
     * the entry back in step with what the directory now says.
     *
     * <p>The whole attribute at once, because that is what the page edits and because a
     * replace is one operation where a sequence of adds and removes is several - and a
     * half-applied change to who is responsible for a server is worse than a refused one.
     *
     * <p>Not one transaction either, for the reason {@link #valuesFor} gives: the directory
     * is read, written and read back with no database transaction open, and the cached copy
     * and the audit record are each written in a short one of their own afterwards. The
     * write to the directory could never be rolled back with the database anyway.
     */
    public List<String> setValues(Long serverId, Long definitionId, List<String> wanted, String actor) {
        DirectoryServer server = requireServer(serverId);
        ServerAttributeDefinition definition = get(definitionId);

        List<String> cleaned = clean(definition, wanted);
        List<String> before = valuesFor(serverId).getOrDefault(definitionId, List.of());
        if (cleaned.equals(before)) {
            return before;
        }

        directory.replace(server.getDn(), definition.getLdapAttribute(), toDirectory(definition, cleaned));
        refreshCachedEntry(server, actor);
        record(server, definition, before, cleaned, actor);
        return cleaned;
    }

    /** Whether this application binds as anybody, and so could write at all. */
    public boolean canWrite() {
        return directory.canWrite();
    }

    // -------------------------------------------------------------------------------------

    /**
     * A managed attribute may be one the sweep also caches - {@code ATOStatus} is a column
     * on the row as well as an attribute on the entry - so the entry is read back and put
     * through the same path a sweep uses. A failure here is logged and no more: the write
     * landed, and the next sweep will catch the copy up regardless.
     */
    private void refreshCachedEntry(DirectoryServer server, String actor) {
        try {
            LdapServerEntry entry = directory.reread(server.getDn());
            if (entry != null) {
                // Under the name the row already has. The re-read comes back with the
                // directory's own spelling of the base, and cached under that the same
                // server became a second row whenever the two differed (SYNC-8).
                LdapServerEntry named = new LdapServerEntry(
                        server.getDn(), entry.values(), entry.serverPocs(), entry.certificates());
                persistence.upsertServers(List.of(named), Instant.now(clock), actor);
            }
        } catch (RuntimeException e) {
            log.warn("Wrote to {} but could not refresh the cached copy; the next sweep will",
                    server.getDn(), e);
        }
    }

    private void record(
            DirectoryServer server,
            ServerAttributeDefinition definition,
            List<String> before,
            List<String> after,
            String actor) {

        boolean cleared = after.isEmpty();
        String summary = cleared
                ? "Cleared %s (%s) in the directory, was %s"
                        .formatted(definition.getName(), definition.getLdapAttribute(), String.join(", ", before))
                : "Set %s (%s) in the directory to %s"
                        .formatted(definition.getName(), definition.getLdapAttribute(), String.join(", ", after));
        auditService.record(AuditEvent.about(
                        AuditEvent.SubjectRef.of(server),
                        cleared ? AuditAction.ATTRIBUTE_CLEARED : AuditAction.ATTRIBUTE_SET,
                        summary,
                        Instant.now(clock))
                .by(actor != null ? actor : AuditActors.current(AuditActors.SYSTEM))
                .to(definition.getLdapAttribute()));
    }

    /** What the page should show for what the directory holds. */
    private List<String> fromDirectory(ServerAttributeDefinition definition, List<String> values) {
        if (definition.getType() != ServerAttributeType.BOOLEAN) {
            return values;
        }
        // A directory writes TRUE and FALSE; the page has a switch, which is on or absent.
        return values.stream().anyMatch(value -> TRUE.equalsIgnoreCase(value)) ? List.of("true") : List.of();
    }

    /** And what the directory should hold for what the page says. */
    private List<String> toDirectory(ServerAttributeDefinition definition, List<String> values) {
        if (definition.getType() != ServerAttributeType.BOOLEAN) {
            return values;
        }
        return values.contains("true") ? List.of(TRUE) : List.of();
    }

    /** What will actually be written: in order, without repeats, and within the definition. */
    private List<String> clean(ServerAttributeDefinition definition, List<String> wanted) {
        List<String> cleaned = new ArrayList<>(new LinkedHashSet<>(wanted == null
                ? List.of()
                : wanted.stream()
                        .filter(value -> value != null && !value.isBlank())
                        .map(String::trim)
                        .toList()));

        if (!definition.isMultiValued() && cleaned.size() > 1) {
            throw new IllegalArgumentException(
                    "%s holds one value, not %d".formatted(definition.getName(), cleaned.size()));
        }
        for (String value : cleaned) {
            if (value.length() > MAX_VALUE_LENGTH) {
                throw new IllegalArgumentException(
                        "A value for %s is longer than %d characters".formatted(definition.getName(), MAX_VALUE_LENGTH));
            }
            if (!definition.permits(value)) {
                throw new IllegalArgumentException(switch (definition.getType()) {
                    case CHOICE -> "'%s' is not one of the values %s may hold".formatted(value, definition.getName());
                    case BOOLEAN -> "%s is yes or no, not '%s'".formatted(definition.getName(), value);
                    case TEXT -> "'%s' is not a value %s may hold".formatted(value, definition.getName());
                });
            }
        }
        // "No" is the absence of the attribute: a directory has no such thing as an
        // attribute that is present and empty.
        if (definition.getType() == ServerAttributeType.BOOLEAN && cleaned.equals(List.of("false"))) {
            return List.of();
        }
        return cleaned;
    }

    private List<String> cleanOptions(ServerAttributeType type, List<String> options) {
        if (type != ServerAttributeType.CHOICE) {
            return List.of();
        }
        List<String> cleaned = new ArrayList<>(new LinkedHashSet<>(options == null
                ? List.of()
                : options.stream()
                        .filter(option -> option != null && !option.isBlank())
                        .map(String::trim)
                        .toList()));
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException("A drop-down needs at least one value to choose from");
        }
        if (cleaned.stream().anyMatch(option -> option.length() > MAX_OPTION)) {
            throw new IllegalArgumentException("Keep each value to choose from to " + MAX_OPTION + " characters");
        }
        return cleaned;
    }

    private void requireUnused(String attribute, String label, Long self) {
        definitions.findByLdapAttributeIgnoreCase(attribute).ifPresent(existing -> {
            if (!existing.getId().equals(self)) {
                throw new AlreadyExistsException(
                        "Attribute already managed",
                        "%s is already managed here, as '%s'"
                                .formatted(existing.getLdapAttribute(), existing.getName()));
            }
        });
        definitions.findByNameIgnoreCase(label).ifPresent(existing -> {
            if (!existing.getId().equals(self)) {
                throw new AlreadyExistsException(
                        "Attribute already managed",
                        "There is already an attribute called " + existing.getName());
            }
        });
    }

    /**
     * Attributes no managed attribute may name, whatever the directory's access control lets
     * the service account write (WEB-5). Writing one is a replace of every value: managing
     * {@code userCertificate} and saving it empty deleted a server's certificates with the
     * certificate cleanup switched off, which is meant to be the only way this application
     * removes one; {@code objectClass}, {@code aci} or a group's members would change what the
     * entry is or who may do what. Compared ignoring case, as the directory compares them.
     */
    static final java.util.Set<String> RESERVED = java.util.Set.of(
            "objectclass", "usercertificate", "cacertificate", "crosscertificatepair",
            "certificaterevocationlist", "authorityrevocationlist", "deltarevocationlist",
            "cn", "uid", "member", "uniquemember", "memberof", "aci", "userpassword",
            "entrydn", "entryuuid", "nsuniqueid", "nsaccountlock", "serverpoc",
            "createtimestamp", "modifytimestamp", "creatorsname", "modifiersname");

    /** The reserved names, and the ones this deployment maps a certificate or a contact from. */
    private static java.util.Set<String> reserved(com.winllc.certalert.ldap.LdapProperties ldap) {
        java.util.Set<String> names = new java.util.HashSet<>(RESERVED);
        for (String mapped : new String[] {
            ldap.getUser().getCertificate(), ldap.getServer().getCertificate(), ldap.getServer().getServerPoc(),
            ldap.getServer().getUid(), ldap.getServer().getCommonName()
        }) {
            if (mapped != null && !mapped.isBlank()) {
                names.add(mapped.trim().toLowerCase(java.util.Locale.ROOT));
            }
        }
        return java.util.Set.copyOf(names);
    }

    /**
     * An LDAP attribute type name, near enough: letters, digits and hyphens, starting with a
     * letter, and not one of {@link #RESERVED}. What the directory will actually accept is the
     * directory's to say.
     */
    /**
     * What the columns hold, said as a refusal (WEB-8): a kind left out, or a label or
     * description longer than its column, used to fail as a 500 - a null kind at the first
     * use of it, or the database refusing the row.
     */
    private static void requireShape(ServerAttributeType type, String label, String description) {
        if (type == null) {
            throw new IllegalArgumentException("Say what kind of attribute it is: TEXT, CHOICE or BOOLEAN");
        }
        if (label.length() > MAX_LABEL) {
            throw new IllegalArgumentException("Give it a name of up to " + MAX_LABEL + " characters");
        }
        if (description != null && description.trim().length() > MAX_DESCRIPTION) {
            throw new IllegalArgumentException("Keep the description to " + MAX_DESCRIPTION + " characters");
        }
    }

    private String requireAttribute(String ldapAttribute) {
        String trimmed = ldapAttribute == null ? "" : ldapAttribute.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Name the directory attribute this manages");
        }
        if (trimmed.length() > MAX_LABEL) {
            throw new IllegalArgumentException("A directory attribute name is up to " + MAX_LABEL + " characters");
        }
        if (!trimmed.matches("^[a-zA-Z][a-zA-Z0-9-]*$")) {
            throw new IllegalArgumentException(
                    "'%s' is not an attribute name; letters, digits and hyphens, starting with a letter"
                            .formatted(trimmed));
        }
        if (reserved.contains(trimmed.toLowerCase(java.util.Locale.ROOT))) {
            throw new IllegalArgumentException(
                    "'%s' cannot be managed here: it holds certificates, contacts, identity or access control"
                            .formatted(trimmed));
        }
        return trimmed;
    }

    private DirectoryServer requireServer(Long serverId) {
        return servers.findById(serverId).orElseThrow(() -> ResourceNotFoundException.server(serverId));
    }

    private String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private int nextOrder() {
        return definitions.findAll().stream()
                .map(ServerAttributeDefinition::getDisplayOrder)
                .max(Integer::compareTo)
                .map(highest -> highest + 1)
                .orElse(0);
    }

    /** Lowercased attribute names, for matching what a directory returned. */
    static String key(String attribute) {
        return attribute == null ? "" : attribute.toLowerCase(Locale.ROOT);
    }

    /** What an administrator can change about a managed attribute, for settings audit records. */
    private record Snapshot(String ldapAttribute, String name, String description, String type, boolean multiValued,
            String options, int displayOrder) {

        static Snapshot of(ServerAttributeDefinition definition) {
            return new Snapshot(definition.getLdapAttribute(), definition.getName(), definition.getDescription(),
                    definition.getType() == null ? null : definition.getType().name(), definition.isMultiValued(),
                    String.join("|", definition.getOptions()), definition.getDisplayOrder());
        }

        /** Records each field that changed as {@code <field>.old} and {@code <field>.new}. */
        void compare(Snapshot after, AuditRecord record) {
            java.util.List<String> keys = new java.util.ArrayList<>();
            change(record, keys, "ldapAttribute", ldapAttribute, after.ldapAttribute);
            change(record, keys, "name", name, after.name);
            change(record, keys, "description", description, after.description);
            change(record, keys, "type", type, after.type);
            change(record, keys, "multiValued", multiValued, after.multiValued);
            change(record, keys, "options", options, after.options);
            change(record, keys, "displayOrder", displayOrder, after.displayOrder);
            record.detail("keys", String.join(",", keys));
        }

        private static void change(AuditRecord record, java.util.List<String> keys, String field, Object old,
                Object now) {
            if (!java.util.Objects.equals(old, now)) {
                keys.add(field);
                record.change(field, old, now);
            }
        }
    }

    private static AuditRecord describe(AuditRecord record, ServerAttributeDefinition definition) {
        return record.detail("ldapAttribute", definition.getLdapAttribute())
                .detail("name", definition.getName())
                .detail("type", definition.getType() == null ? null : definition.getType().name())
                .detail("multiValued", definition.isMultiValued())
                .detail("options", String.join("|", definition.getOptions()));
    }
}
