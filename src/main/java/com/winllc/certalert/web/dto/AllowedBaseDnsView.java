package com.winllc.certalert.web.dto;

import com.winllc.certalert.domain.AllowedBaseDn;
import com.winllc.certalert.service.AllowedBaseDnService;
import java.time.Instant;
import java.util.List;

/**
 * The allowed base DNs as the notifications page shows them.
 *
 * @param entries the list, in the order of their canonical spelling
 * @param empty whether there is nothing on it, in which case nothing is sent to anybody
 * @param warning what to say about that, or null where the list has something on it
 * @param outsideServers servers outside the list, so nobody is told about their certificates
 * @param outsidePeople people outside the list, the same
 * @param editable whether this request may add and remove them
 */
public record AllowedBaseDnsView(
        List<Entry> entries,
        boolean empty,
        String warning,
        long outsideServers,
        long outsidePeople,
        boolean editable) {

    /**
     * One allowed base DN.
     *
     * @param dn as it was typed
     * @param addedBy who added it; {@code configuration} where it came from the configuration file
     */
    public record Entry(Long id, String dn, String addedBy, Instant addedAt) {

        public static Entry of(AllowedBaseDn allowed) {
            return new Entry(allowed.getId(), allowed.getDn(), allowed.getAddedBy(), allowed.getAddedAt());
        }
    }

    public static AllowedBaseDnsView of(
            List<AllowedBaseDn> allowed, AllowedBaseDnService.Outside outside, boolean editable) {
        return new AllowedBaseDnsView(
                allowed.stream().map(Entry::of).toList(),
                allowed.isEmpty(),
                allowed.isEmpty() ? AllowedBaseDnService.EMPTY_WARNING : null,
                outside.servers(),
                outside.people(),
                editable);
    }
}
