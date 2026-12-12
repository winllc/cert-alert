package com.winllc.certalert.ldap;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/**
 * Where a modrdn moves an entry (SYNC-9). The parent used to be found at the first comma of
 * the old name, escaped or not, so a rename of {@code cn=Smith\, John} computed a name that
 * was no DN at all and the renamed entry was never read.
 */
class ChangelogEntryTest {

    private static ChangelogEntry rename(String from, String newRdn, String newSuperior) {
        return new ChangelogEntry(1, from, ChangelogEntry.ChangeType.MODRDN, newRdn, newSuperior);
    }

    @Test
    void anEscapedCommaInTheOldNameIsNotWhereItsParentStarts() {
        assertThat(rename("cn=Smith\\, John,ou=people,dc=example,dc=test", "cn=Smith\\, Jane", null).effectiveDn())
                .isEqualTo("cn=Smith\\, Jane,ou=people,dc=example,dc=test");
    }

    @Test
    void aMultiValuedRdnIsKeptWhole() {
        assertThat(rename("uid=alice,ou=people,dc=example,dc=test", "cn=Alice+uid=alice2", null).effectiveDn())
                .isEqualTo("cn=Alice+uid=alice2,ou=people,dc=example,dc=test");
        assertThat(rename("cn=a+sn=b,ou=people,dc=example,dc=test", "cn=c", null).effectiveDn())
                .isEqualTo("cn=c,ou=people,dc=example,dc=test");
    }

    @Test
    void aSlashIsJustACharacter() {
        assertThat(rename("cn=HTTP/web01,ou=servers,dc=example,dc=test", "cn=HTTP/web02", null).effectiveDn())
                .isEqualTo("cn=HTTP/web02,ou=servers,dc=example,dc=test");
    }

    @Test
    void aNewSuperiorIsWhereItMovesTo() {
        assertThat(rename("uid=alice,ou=people,dc=example,dc=test", "uid=alice", "ou=leavers,dc=example,dc=test")
                        .effectiveDn())
                .isEqualTo("uid=alice,ou=leavers,dc=example,dc=test");
    }

    @Test
    void anEntryAtTheTopHasNoParent() {
        assertThat(rename("dc=test", "dc=example", null).effectiveDn()).isEqualTo("dc=example");
    }

    @Test
    void namesThatAreNotDnsLeaveTheOldName() {
        assertThat(rename("uid=alice,ou=people,dc=example,dc=test", "not a dn", null).effectiveDn())
                .isEqualTo("uid=alice,ou=people,dc=example,dc=test");
    }

    @Test
    void anythingButARenameIsWhereItWas() {
        assertThat(new ChangelogEntry(1, "uid=a,dc=test", ChangelogEntry.ChangeType.MODIFY, "uid=b", null).effectiveDn())
                .isEqualTo("uid=a,dc=test");
    }
}
