package com.winllc.certalert.service;

import com.winllc.certalert.ldap.ChangelogEntry;
import com.winllc.certalert.ldap.LdapEntryReader;
import com.winllc.certalert.ldap.LdapServerEntry;
import com.winllc.certalert.ldap.LdapUserEntry;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.repository.DirectoryUserRepository;
import jakarta.persistence.EntityManager;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.ldap.autoconfigure.LdapConnectionDetails;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Applies one changelog entry to the cache.
 *
 * <p>The changelog says <em>what</em> changed, and this deliberately ignores its account of
 * <em>how</em>. A {@code changeLogEntry} carries the modifications as an LDIF fragment, and
 * replaying those would mean re-implementing LDAP modify semantics - add, delete and replace
 * of individual attribute values, binary or not - against a format directories spell
 * differently. Instead the named entry is re-read and pushed through exactly the path a full
 * sweep uses.
 *
 * <p>That costs one read per changed entry, which is nothing beside a sweep of the whole
 * tree, and buys three things: applying a change is idempotent, so a change replayed after a
 * crash is harmless; the result cannot drift from what a sweep would have written; and the
 * certificate reconciliation, roll-ups and alert transitions all come along for free.
 *
 * <p>The entry is cached under the name a sweep would give it, not the changelog's. A sweep
 * names an entry by {@code spring.ldap.base} exactly as configured, followed by the
 * directory's own spelling of the rest; the changelog names it however the client that made
 * the change spelled it ({@code UID=Alice, OU=People}), and a re-read by that name comes
 * back with the directory's spelling of the base too. Cached under either, the same person
 * had two rows - two sets of alerts - and a delete matched neither. The stored names are
 * compared exactly, as the unique key does, so the changelog's is rewritten to the sweep's
 * form first, and a delete that still finds nothing is matched ignoring case.
 *
 * <p>No transaction is held while the directory is read: a slow directory would otherwise
 * hold a database connection for as long as it took to answer. The writes are each their
 * own transaction, as the sweep's batches are.
 */
@Service
@ConditionalOnProperty(prefix = "cert-alert.ldap.changelog", name = "enabled", havingValue = "true")
public class DirectoryChangeApplier {

    private static final Logger log = LoggerFactory.getLogger(DirectoryChangeApplier.class);

    private final LdapEntryReader entryReader;
    private final DirectoryPersistenceService persistenceService;
    private final DirectoryUserRepository userRepository;
    private final DirectoryServerRepository serverRepository;
    private final EntityManager entityManager;
    private final TransactionTemplate transaction;
    private final String base;

    public DirectoryChangeApplier(
            LdapEntryReader entryReader,
            DirectoryPersistenceService persistenceService,
            DirectoryUserRepository userRepository,
            DirectoryServerRepository serverRepository,
            EntityManager entityManager,
            PlatformTransactionManager transactions,
            LdapConnectionDetails connectionDetails) {
        this.entryReader = entryReader;
        this.persistenceService = persistenceService;
        this.userRepository = userRepository;
        this.serverRepository = serverRepository;
        this.entityManager = entityManager;
        this.transaction = new TransactionTemplate(transactions);
        this.base = connectionDetails.getBase() == null ? "" : connectionDetails.getBase().trim();
    }

    /** What one change did. */
    public enum Outcome {
        /** The cache changed. */
        APPLIED,
        /** The change was to something this application does not track. */
        IGNORED
    }

    /** Applies one change: reads the directory first, then writes, each write committing on its own. */
    public Outcome apply(ChangelogEntry change, Instant now) {
        return switch (change.changeType()) {
            case DELETE -> removed(change.targetDn());
            case ADD, MODIFY -> reread(change.targetDn(), now);
            // A rename moves the entry: the old name is gone and the new one is read fresh.
            case MODRDN -> {
                Outcome removed = removed(change.targetDn());
                Outcome added = reread(change.effectiveDn(), now);
                yield added == Outcome.APPLIED || removed == Outcome.APPLIED ? Outcome.APPLIED : Outcome.IGNORED;
            }
            case UNKNOWN -> {
                log.debug("Ignoring change {} of unrecognised type at '{}'",
                        change.changeNumber(), change.targetDn());
                yield Outcome.IGNORED;
            }
        };
    }

    /**
     * Re-reads the named entry and writes it, or removes it from the cache if it is gone or
     * no longer matches.
     *
     * <p>That last case matters: an entry whose objectClass or status changed so that the
     * sweep's filter no longer selects it has effectively left, and leaving a stale copy
     * behind would keep it in the search tables until somebody noticed.
     */
    private Outcome reread(String dn, Instant now) {
        Optional<LdapUserEntry> user = entryReader.readUser(dn);
        if (user.isPresent()) {
            LdapUserEntry read = user.get();
            LdapUserEntry named = new LdapUserEntry(
                    asTheSweepNamesIt(read.dn()), read.values(), read.extraEmails(), read.certificates());
            persistenceService.upsertUsers(List.of(named), now, AuditActors.CHANGELOG);
            log.debug("Applied change to person '{}'", dn);
            return Outcome.APPLIED;
        }

        Optional<LdapServerEntry> server = entryReader.readServer(dn);
        if (server.isPresent()) {
            LdapServerEntry read = server.get();
            LdapServerEntry named = new LdapServerEntry(
                    asTheSweepNamesIt(read.dn()), read.values(), read.serverPocs(), read.certificates());
            persistenceService.upsertServers(List.of(named), now, AuditActors.CHANGELOG);
            log.debug("Applied change to server '{}'", dn);
            return Outcome.APPLIED;
        }

        return removed(dn);
    }

    /** Drops an entry from the cache, if it was ever in it. */
    private Outcome removed(String dn) {
        Set<String> names = new LinkedHashSet<>(List.of(asTheSweepNamesIt(dn), dn));
        Integer deleted = transaction.execute(status -> {
            int count = 0;
            for (String name : names) {
                count += userRepository.deleteByDn(name) + serverRepository.deleteByDn(name);
            }
            if (count > 0) {
                return count;
            }
            // Not under any name it could have been given exactly: the changelog spelled the
            // part below the base differently from the directory. A scan, but only for a
            // delete of something that was cached under neither name - rarely anything.
            for (String name : storedIgnoringCase(asTheSweepNamesIt(dn))) {
                count += userRepository.deleteByDn(name) + serverRepository.deleteByDn(name);
            }
            return count;
        });
        if (deleted != null && deleted > 0) {
            log.debug("Removed '{}' from the cache", dn);
            return Outcome.APPLIED;
        }
        return Outcome.IGNORED;
    }

    private List<String> storedIgnoringCase(String dn) {
        String lower = dn.toLowerCase(Locale.ROOT);
        List<String> found = new java.util.ArrayList<>(entityManager
                .createQuery("select u.dn from DirectoryUser u where lower(u.dn) = :dn", String.class)
                .setParameter("dn", lower)
                .getResultList());
        found.addAll(entityManager
                .createQuery("select s.dn from DirectoryServer s where lower(s.dn) = :dn", String.class)
                .setParameter("dn", lower)
                .getResultList());
        return found;
    }

    /**
     * The name a sweep would store this entry under: {@code spring.ldap.base} as configured,
     * and the given name's own spelling of what lies below it - the way Spring LDAP puts a
     * search result's name together. A name outside the base, or that is not a DN, is left
     * as it is.
     */
    String asTheSweepNamesIt(String dn) {
        if (base.isEmpty()) {
            return dn;
        }
        try {
            LdapName root = new LdapName(base);
            LdapName name = new LdapName(dn);
            if (!name.startsWith(root)) {
                return dn;
            }
            LdapName named = new LdapName(base);
            named.addAll(name.getSuffix(root.size()));
            return named.toString();
        } catch (InvalidNameException e) {
            return dn;
        }
    }
}
