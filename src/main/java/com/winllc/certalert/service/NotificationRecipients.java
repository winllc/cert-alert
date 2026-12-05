package com.winllc.certalert.service;

import com.winllc.certalert.domain.DirectoryUser;
import com.winllc.certalert.domain.ServerContact;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import com.winllc.certalert.repository.ProjectRepository;
import com.winllc.certalert.repository.ServerContactRepository;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Works out who to tell about a certificate.
 *
 * <p>A person's own certificate is their business. A server's is its points of contact's,
 * from both places those come from: what the directory publishes in {@code serverPOC} and
 * what was added here. A published value is matched against the people the directory knows
 * by it - which now includes the addresses added to a person, so a list resolves to
 * everybody on it.
 *
 * <p>The people who run a project the server belongs to hear about it as well. They are not
 * points of contact - the directory has never heard of them - but they are answerable for
 * the thing the server is part of, which is the whole of what the role is for.
 *
 * <p>What cannot be resolved to a person is still a recipient, as an address. A server
 * whose only contact is a distribution list nobody has claimed can be written to; it just
 * has nobody to show a notification to when they sign in.
 *
 * <p>All of that applies only to an entry under one of the allowed base DNs (see
 * {@link AllowedBaseDnService}). The question is asked of the entry the certificate belongs
 * to, never of the people being told: an allowed server's contacts are all told, wherever
 * their own entries are and whether they have one at all, and nobody is told about a server
 * or a person outside the list. With nothing on the list nobody is told about anything. This
 * is the one place every notification - the round-up, an alert, a revocation, a preview -
 * asks who to tell, which is why the rule is kept here and nowhere else.
 */
@Component
public class NotificationRecipients {

    /** Servers resolved per set of queries; well inside any database's limit on parameters. */
    private static final int CHUNK = 500;

    private final DirectoryUserRepository userRepository;
    private final DirectoryServerRepository serverRepository;
    private final ServerContactRepository contactRepository;
    private final ProjectRepository projectRepository;
    private final AllowedBaseDnService allowed;

    public NotificationRecipients(
            DirectoryUserRepository userRepository,
            DirectoryServerRepository serverRepository,
            ServerContactRepository contactRepository,
            ProjectRepository projectRepository,
            AllowedBaseDnService allowed) {
        this.userRepository = userRepository;
        this.serverRepository = serverRepository;
        this.contactRepository = contactRepository;
        this.projectRepository = projectRepository;
        this.allowed = allowed;
    }

    /**
     * Somebody to tell.
     *
     * @param userId the person in the directory, or null for an address with nobody behind it
     * @param address where to write, or null where the directory publishes none for them
     * @param name what to call them
     */
    public record Recipient(Long userId, String address, String name) {}

    /**
     * The allowed base DNs as they stand now, for a caller about to ask about many entries:
     * a round-up reads the list once and passes it to every question it asks.
     */
    public AllowedBaseDnService.Scope scope() {
        return allowed.scope();
    }

    /** Who to tell about a person's own certificate: the person, where they are allowed. */
    @Transactional(readOnly = true)
    public List<Recipient> forUser(Long userId) {
        return forUser(userId, allowed.scope());
    }

    /** {@link #forUser(Long)} against a list already read. */
    @Transactional(readOnly = true)
    public List<Recipient> forUser(Long userId, AllowedBaseDnService.Scope scope) {
        if (scope.isEmpty()) {
            return List.of();
        }
        return userRepository
                .findById(userId)
                .filter(user -> scope.allows(user.getDn()))
                .map(user -> List.of(asRecipient(user)))
                .orElseGet(List::of);
    }

    /**
     * A person as somebody to write to, wherever they are in the directory.
     *
     * <p>Not a question about a certificate, so the allowed base DNs do not come into it. It
     * is for writing to the person asking - a test of an email template goes to whoever
     * pressed the button - and must never be used to decide who hears about an entry.
     */
    @Transactional(readOnly = true)
    public Optional<Recipient> person(Long userId) {
        return userId == null ? Optional.empty() : userRepository.findById(userId).map(this::asRecipient);
    }

    @Transactional(readOnly = true)
    public List<Recipient> forServer(Long serverId) {
        return forServers(List.of(serverId)).getOrDefault(serverId, List.of());
    }

    /**
     * {@link #forServer} for many servers at once, in a handful of queries for each
     * {@value #CHUNK} servers rather than several for each one: the round-up asks this of
     * every server with something expiring, and one server at a time that was most of its
     * queries. The answer for each server is the one {@code forServer} gives - it is the
     * same code - so a round-up and a single alert tell the same people.
     *
     * @return each server's recipients, in the order they are told; a server with none, or
     *     outside the allowed base DNs, is absent
     */
    @Transactional(readOnly = true)
    public Map<Long, List<Recipient>> forServers(Collection<Long> serverIds) {
        return forServers(serverIds, allowed.scope());
    }

    /** {@link #forServers(Collection)} against a list already read. */
    @Transactional(readOnly = true)
    public Map<Long, List<Recipient>> forServers(Collection<Long> serverIds, AllowedBaseDnService.Scope scope) {
        Map<Long, List<Recipient>> answer = new HashMap<>();
        if (scope.isEmpty()) {
            return answer;
        }
        List<Long> ids = serverIds.stream().filter(java.util.Objects::nonNull).distinct().toList();
        for (int from = 0; from < ids.size(); from += CHUNK) {
            List<Long> allowedIds = allowedOf(ids.subList(from, Math.min(ids.size(), from + CHUNK)), scope);
            if (!allowedIds.isEmpty()) {
                resolveChunk(allowedIds, answer);
            }
        }
        return answer;
    }

    /** Which of these servers are under an allowed base DN, their DNs read in one query. */
    private List<Long> allowedOf(List<Long> serverIds, AllowedBaseDnService.Scope scope) {
        List<Long> allowedIds = new ArrayList<>();
        for (Object[] row : serverRepository.findDnsByIdIn(serverIds)) {
            if (scope.allows((String) row[1])) {
                allowedIds.add((Long) row[0]);
            }
        }
        return allowedIds;
    }

    private void resolveChunk(List<Long> serverIds, Map<Long, List<Recipient>> answer) {
        Map<Long, Map<String, Recipient>> byServer = new LinkedHashMap<>();

        // The contacts added here first, oldest first, as a server's page lists them.
        for (Object[] row : contactRepository.findByServerIdIn(serverIds)) {
            ServerContact contact = (ServerContact) row[1];
            DirectoryUser user = contact.getUser();
            add(byServer.computeIfAbsent((Long) row[0], id -> new LinkedHashMap<>()), user == null
                    ? new Recipient(null, contact.address(), contact.label())
                    : new Recipient(user.getId(), contact.address(), displayNameOf(user)));
        }

        // Then what the directory publishes, each value matched against the people it names.
        Map<Long, List<String>> pocs = new LinkedHashMap<>();
        for (Object[] row : serverRepository.findPocsByServerIdIn(serverIds)) {
            pocs.computeIfAbsent((Long) row[0], id -> new ArrayList<>()).add((String) row[1]);
        }
        Map<String, List<DirectoryUser>> named = new HashMap<>();
        List<String> values = pocs.values().stream().flatMap(List::stream).distinct().toList();
        for (int from = 0; from < values.size(); from += CHUNK) {
            for (Object[] row : userRepository.findByIdentifierIn(values.subList(from, Math.min(values.size(), from + CHUNK)))) {
                List<DirectoryUser> people = named.computeIfAbsent((String) row[0], value -> new ArrayList<>());
                DirectoryUser user = (DirectoryUser) row[1];
                if (!people.contains(user)) {
                    people.add(user);
                }
            }
        }
        pocs.forEach((serverId, published) -> {
            Map<String, Recipient> recipients = byServer.computeIfAbsent(serverId, id -> new LinkedHashMap<>());
            for (String poc : published) {
                List<DirectoryUser> people = named.getOrDefault(poc, List.of());
                if (people.isEmpty()) {
                    // Nobody the directory knows by this. Written to anyway if it is an
                    // address: a role mailbox that nobody has claimed is still a mailbox.
                    add(recipients, new Recipient(null, poc.contains("@") ? poc : null, poc));
                    continue;
                }
                // Several is the list case: the value is an address a team answers, and
                // every one of them is a contact for this server.
                people.forEach(user -> add(recipients, new Recipient(user.getId(), user.getEmail(), displayNameOf(user))));
            }
        });

        // Whoever runs a project this server is in. Keyed like everybody else, so somebody
        // who is both a contact and a project administrator is told once.
        Map<Long, List<Long>> admins = new LinkedHashMap<>();
        for (Object[] row : projectRepository.findAdminIdsByServerIdIn(serverIds)) {
            admins.computeIfAbsent((Long) row[0], id -> new ArrayList<>()).add((Long) row[1]);
        }
        if (!admins.isEmpty()) {
            Map<Long, DirectoryUser> people = new HashMap<>();
            userRepository.findAllById(admins.values().stream().flatMap(List::stream).distinct().toList())
                    .forEach(user -> people.put(user.getId(), user));
            admins.forEach((serverId, adminIds) -> {
                Map<String, Recipient> recipients = byServer.computeIfAbsent(serverId, id -> new LinkedHashMap<>());
                for (Long adminId : adminIds) {
                    DirectoryUser user = people.get(adminId);
                    if (user != null) {
                        add(recipients, new Recipient(user.getId(), user.getEmail(), displayNameOf(user)));
                    }
                }
            });
        }

        byServer.forEach((serverId, recipients) -> {
            if (!recipients.isEmpty()) {
                answer.put(serverId, List.copyOf(recipients.values()));
            }
        });
    }

    /** Keyed so the same person named twice - once by the directory, once here - is told once. */
    private void add(Map<String, Recipient> byKey, Recipient recipient) {
        if (recipient.userId() == null && recipient.address() == null) {
            return;
        }
        String key = recipient.userId() != null ? "user:" + recipient.userId() : "address:" + recipient.address();
        byKey.putIfAbsent(key, recipient);
    }

    private Recipient asRecipient(DirectoryUser user) {
        return new Recipient(user.getId(), user.getEmail(), displayNameOf(user));
    }

    private String displayNameOf(DirectoryUser user) {
        if (user.getDisplayName() != null && !user.getDisplayName().isBlank()) {
            return user.getDisplayName();
        }
        if (user.getCommonName() != null && !user.getCommonName().isBlank()) {
            return user.getCommonName();
        }
        return user.getUid() != null ? user.getUid() : user.getDn();
    }
}
