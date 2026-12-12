package com.winllc.certalert.security;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Set;
import org.junit.jupiter.api.Test;

/** What a sign-in does with each answer the directory gives about somebody's standing (SEC-1). */
class SignInStandingPolicyTest {

    private static final String DN = "uid=ada,ou=people,dc=example,dc=test";

    private static SignInStanding answering(DirectoryStanding.State state, SecurityProperties properties) {
        DirectoryStanding standing = mock(DirectoryStanding.class);
        when(standing.of(anyString(), any())).thenReturn(new DirectoryStanding.Standing(state, Set.of(), "said so"));
        return new SignInStanding(standing, properties);
    }

    @Test
    void goneAndDisabledAreRefused() {
        SecurityProperties properties = new SecurityProperties();
        assertThatThrownBy(() -> answering(DirectoryStanding.State.GONE, properties).check(DN))
                .isInstanceOf(StandingRefusedException.class).hasMessage("directory entry gone");
        assertThatThrownBy(() -> answering(DirectoryStanding.State.DISABLED, properties).check(DN))
                .isInstanceOf(StandingRefusedException.class).hasMessageContaining("disabled or locked");
        assertThatCode(() -> answering(DirectoryStanding.State.ACTIVE, properties).check(DN)).doesNotThrowAnyException();
    }

    @Test
    void anUnreachableDirectoryRefusesByDefaultAndAllowsWhereThatIsThePolicy() {
        SecurityProperties properties = new SecurityProperties();
        assertThatThrownBy(() -> answering(DirectoryStanding.State.UNREACHABLE, properties).check(DN))
                .isInstanceOf(StandingRefusedException.class).hasMessage("directory unreachable");

        properties.getSignIn().setWhenUnreachable(SecurityProperties.SignIn.WhenUnreachable.ALLOW);
        assertThatCode(() -> answering(DirectoryStanding.State.UNREACHABLE, properties).check(DN))
                .doesNotThrowAnyException();
    }

    @Test
    void turnedOffTheDirectoryIsNotAsked() {
        SecurityProperties properties = new SecurityProperties();
        properties.getSignIn().setCheckStanding(false);
        DirectoryStanding standing = mock(DirectoryStanding.class);
        new SignInStanding(standing, properties).check(DN);
        verifyNoInteractions(standing);
    }
}
