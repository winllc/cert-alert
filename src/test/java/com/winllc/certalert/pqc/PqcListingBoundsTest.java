package com.winllc.certalert.pqc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.winllc.certalert.license.Licensing;
import com.winllc.certalert.pqc.web.PqcViews;
import java.time.Clock;
import java.util.List;
import java.util.stream.LongStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * PQX-5 and PQX-8, by the repository calls made: no listing asks for every server or person at
 * once, a project's section groups that project alone, and a server's section is worked out once
 * a request however many fragments read it.
 */
class PqcListingBoundsTest {

    private final PqcReportRepository repository = mock(PqcReportRepository.class);
    private final Licensing licensing = mock(Licensing.class);
    private PqcReportService reports;

    @BeforeEach
    void setUp() {
        when(licensing.shows(any())).thenReturn(true);
        reports = new PqcReportService(repository, mock(PqcSnapshotRepository.class), mock(PqcEndpointTestRepository.class),
                mock(PqcPolicyService.class), mock(PqcClassificationService.class), licensing, null,
                Clock.systemUTC(), new PqcProperties(), mock(PlatformTransactionManager.class));
    }

    @AfterEach
    void forgetTheRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void aPageOfServersOrPeopleIsAPageOfTheQuery() {
        List<PqcReportRepository.Profile> fifty = profiles(50);
        when(repository.serverProfiles(any())).thenReturn(fifty);
        assertThat(reports.entities("server", 2, 50)).hasSize(50);
        verify(repository).serverProfiles(PageRequest.of(2, 50));
        reports.entities("person", 0, 10);
        verify(repository).userProfiles(PageRequest.of(0, 10));
        assertThatThrownBy(() -> reports.entities("planet", 0, 10)).isInstanceOf(IllegalArgumentException.class);
    }

    /** Projects and organisations are added up, then paged. */
    @Test
    void aPageOfOrganisationsIsCutFromTheirSums() {
        List<PqcReportRepository.Profile> seven = profiles(7);
        when(repository.serverOrganizationProfiles()).thenReturn(seven);
        when(repository.userOrganizationProfiles()).thenReturn(List.of());
        assertThat(reports.entities("organization", 1, 5)).hasSize(2);
        assertThat(reports.entities("organization", 2, 5)).isEmpty();
    }

    /** The export and the PDF read no further than they write, and say when they stopped short. */
    @Test
    void theExportsReadNoFurtherThanTheyWrite() {
        List<PqcReportRepository.Profile> many = profiles(10);
        List<PqcReportRepository.Profile> one = profiles(1);
        when(repository.serverProfiles(any()))
                .thenAnswer(call -> many.subList(0, Math.min(many.size(), ((Pageable) call.getArgument(0)).getPageSize())));
        when(repository.userProfiles(any())).thenReturn(one);
        PqcReportService.Listed listed = reports.entitiesUpTo(4, 4);
        assertThat(listed.rows()).hasSize(4).allSatisfy(row -> assertThat(row.type()).isEqualTo("server"));
        assertThat(listed.truncated()).isTrue();
        verify(repository).serverProfiles(PageRequest.of(0, 5));
        verify(repository, never()).serverProfiles(argThat(page -> page.getPageSize() > 5));

        PqcReportService.Listed perKind = reports.entitiesUpTo(100, 2);
        assertThat(perKind.rows()).filteredOn(row -> row.type().equals("server")).hasSize(2);
        assertThat(perKind.rows()).filteredOn(row -> row.type().equals("person")).hasSize(1);
        assertThat(perKind.truncated()).isTrue();
    }

    @Test
    void aProjectsSectionGroupsThatProjectAlone() {
        List<PqcReportRepository.Profile> servers = profiles(1);
        List<PqcReportRepository.Profile> members = profiles(1);
        when(repository.projectServerProfile(7L)).thenReturn(servers);
        when(repository.projectMemberProfile(7L)).thenReturn(members);
        PqcReportService.Section section = reports.project(7L);
        // A server profile and a member profile of the same project, added together.
        assertThat(section.total()).isEqualTo(2 * 3);
        verify(repository, never()).projectServerProfiles();
        verify(repository, never()).projectMemberProfiles();
    }

    @Test
    void aServersSectionIsWorkedOutOnceARequest() {
        PqcReportService counted = mock(PqcReportService.class);
        PqcReportService.Section section = new PqcReportService.Section(java.util.Map.of(), 0, List.of(), List.of(), "serverId=5");
        when(counted.server(anyLong())).thenReturn(section);
        PqcViews views = new PqcViews(counted, licensing, null, null);

        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        assertThat(views.server(5L)).isSameAs(views.server(5L));
        verify(counted, times(1)).server(5L);
        views.server(6L);
        verify(counted, times(1)).server(6L);

        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        views.server(5L);
        verify(counted, times(2)).server(5L);
    }

    /** {@code count} profiles, ids 1 to count, each three certificates of which one non-compliant. */
    private static List<PqcReportRepository.Profile> profiles(int count) {
        return LongStream.rangeClosed(1, count).mapToObj(id -> {
            PqcReportRepository.Profile profile = mock(PqcReportRepository.Profile.class);
            when(profile.getId()).thenReturn(id);
            when(profile.getName()).thenReturn("entity " + id);
            when(profile.getNonCompliant()).thenReturn(1L);
            when(profile.getVulnerable()).thenReturn(2L);
            when(profile.getTotal()).thenReturn(3L);
            return profile;
        }).toList();
    }
}
