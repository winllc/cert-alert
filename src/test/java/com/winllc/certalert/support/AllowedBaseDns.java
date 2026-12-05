package com.winllc.certalert.support;

import com.winllc.certalert.config.NotificationProperties;
import com.winllc.certalert.repository.AllowedBaseDnRepository;
import com.winllc.certalert.service.AllowedBaseDnService;
import org.springframework.context.ApplicationContext;

/**
 * The allowed base DN list, set for a test and put back afterwards.
 *
 * <p>The tests share one database, and the test profile starts its list with the bases every
 * test's entries live under (application-test.yml). A test about the list itself replaces it
 * with what it needs, and puts the profile's back when it is done, so the next class still
 * has its notifications sent.
 */
public final class AllowedBaseDns {

    private final AllowedBaseDnRepository repository;
    private final AllowedBaseDnService service;
    private final NotificationProperties properties;

    private AllowedBaseDns(ApplicationContext context) {
        this.repository = context.getBean(AllowedBaseDnRepository.class);
        this.service = context.getBean(AllowedBaseDnService.class);
        this.properties = context.getBean(NotificationProperties.class);
    }

    public static AllowedBaseDns in(ApplicationContext context) {
        return new AllowedBaseDns(context);
    }

    /** Nothing on the list but these; none at all for an empty list. */
    public AllowedBaseDns only(String... dns) {
        repository.deleteAllInBatch();
        for (String dn : dns) {
            service.add(dn, "test");
        }
        return this;
    }

    /** The test profile's list, as the first context to start left it. */
    public void restore() {
        repository.deleteAllInBatch();
        service.seed(properties.getAllowedBaseDns());
    }
}
