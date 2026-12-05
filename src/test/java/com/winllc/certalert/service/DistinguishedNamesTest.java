package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Whether a directory entry is under a base DN, compared a component at a time rather than as
 * text.
 *
 * <p>The cases that matter are the ones string matching gets wrong in each direction: the
 * same DN spelled differently, and a different DN that ends in the same characters.
 */
class DistinguishedNamesTest {

    private static final String BASE = "ou=Servers,dc=example,dc=com";

    @Test
    void theBaseItselfIsWithinIt() {
        assertThat(DistinguishedNames.isWithin(BASE, BASE)).isTrue();
    }

    @Test
    void anEntryBelowTheBaseIsWithinIt() {
        assertThat(DistinguishedNames.isWithin("cn=web01,ou=Servers,dc=example,dc=com", BASE)).isTrue();
        assertThat(DistinguishedNames.isWithin("cn=a,ou=b,ou=Servers,dc=example,dc=com", BASE))
                .as("however deep").isTrue();
    }

    @Test
    void caseDoesNotMatterInTypesOrValues() {
        assertThat(DistinguishedNames.isWithin("CN=WEB01,OU=SERVERS,DC=Example,DC=COM", BASE)).isTrue();
        assertThat(DistinguishedNames.isWithin("cn=web01,ou=servers,dc=example,dc=com", "OU=SERVERS,DC=EXAMPLE,DC=COM"))
                .isTrue();
    }

    @Test
    void spacesAroundTheSeparatorsDoNotMatter() {
        assertThat(DistinguishedNames.isWithin("cn=web01,ou=Servers,dc=example,dc=com", "ou=servers, dc=example,dc=com"))
                .isTrue();
        assertThat(DistinguishedNames.isWithin("cn = web01 , ou = Servers , dc = example , dc = com", BASE)).isTrue();
        assertThat(DistinguishedNames.isWithin("cn=web01,ou=Servers,dc=example,dc=com", "  ou=Servers,dc=example,dc=com  "))
                .isTrue();
    }

    @Test
    void aSiblingWhoseNameEndsInTheBaseIsNotWithinIt() {
        assertThat("cn=x,ou=OtherServers,dc=example,dc=com").endsWith("Servers,dc=example,dc=com");

        assertThat(DistinguishedNames.isWithin("cn=x,ou=OtherServers,dc=example,dc=com", BASE)).isFalse();
        assertThat(DistinguishedNames.isWithin("ou=OtherServers,dc=example,dc=com", BASE)).isFalse();
        assertThat(DistinguishedNames.isWithin("cn=web01,ou=Servers,dc=example,dc=org", BASE)).isFalse();
        assertThat(DistinguishedNames.isWithin("dc=example,dc=com", BASE)).as("the parent is not under its child")
                .isFalse();
    }

    @Test
    void anEscapedCommaIsPartOfAValueAndNotASeparator() {
        // Ends with the base's text, but is one component holding a comma, directly under
        // dc=example,dc=com.
        assertThat(DistinguishedNames.isWithin("cn=a\\,ou=Servers,dc=example,dc=com", BASE)).isFalse();
        assertThat(DistinguishedNames.isWithin("cn=a\\,ou=Servers,dc=example,dc=com", "dc=example,dc=com")).isTrue();

        String base = "cn=Smith\\, John,ou=people,dc=example,dc=com";
        assertThat(DistinguishedNames.isWithin("uid=device1,cn=smith\\, john,ou=people,dc=example,dc=com", base))
                .isTrue();
        // The same comma written as a hex escape is the same value.
        assertThat(DistinguishedNames.isWithin("uid=device1,cn=Smith\\2C John,ou=people,dc=example,dc=com", base))
                .isTrue();
        assertThat(DistinguishedNames.isWithin("uid=device1,cn=Smith,ou=people,dc=example,dc=com", base)).isFalse();
    }

    @Test
    void aMultiValuedComponentMatchesInEitherOrder() {
        assertThat(DistinguishedNames.isWithin("cn=x,ou=a+l=east,dc=example", "l=East+ou=A,dc=example")).isTrue();
    }

    @Test
    void everySpellingOfOneDnNormalisesTheSame() {
        assertThat(DistinguishedNames.normalise("OU=Servers, DC=Example ,dc=COM"))
                .isEqualTo(DistinguishedNames.normalise("ou=servers,dc=example,dc=com"))
                .isEqualTo("ou=servers,dc=example,dc=com");
        assertThat(DistinguishedNames.normalise("cn=Smith\\2C John,dc=example"))
                .isEqualTo(DistinguishedNames.normalise("cn=smith\\, john,dc=example"));
    }

    @Test
    void anEntryWhoseDnDoesNotParseIsWithinNothing() {
        assertThat(DistinguishedNames.components("not a dn")).isEmpty();
        assertThat(DistinguishedNames.isWithin("not a dn", BASE)).isFalse();
        assertThat(DistinguishedNames.isWithin(null, BASE)).isFalse();
        assertThat(DistinguishedNames.isWithin("", BASE)).isFalse();
        assertThat(DistinguishedNames.isWithin(BASE, "")).as("an empty base allows nothing").isFalse();
    }

    @Test
    void anInvalidBaseIsRefusedWithAReason() {
        for (String invalid : List.of("servers", "ou=servers,,dc=example", "=servers", "ou=servers,dc")) {
            assertThatThrownBy(() -> DistinguishedNames.parse(invalid))
                    .as(invalid)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("is not a distinguished name");
        }
        assertThatThrownBy(() -> DistinguishedNames.parse("  "))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("A base DN is required");
        assertThatThrownBy(() -> DistinguishedNames.parse(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DistinguishedNames.parse("ou=" + "x".repeat(DistinguishedNames.MAX_LENGTH)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("at most " + DistinguishedNames.MAX_LENGTH);
    }
}
