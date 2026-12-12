package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.winllc.certalert.config.NotificationProperties;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.Banner;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * GEN-3: the allowed base DN list is started from the configuration before any runner runs.
 * The demo's first sweep and round-up is a runner, and the list used to be started only once
 * the application was ready - after every runner - so a demo's first round-up found it empty,
 * said so, and told nobody anything.
 *
 * <p>A real application start, of the startup class alone: the order is Spring Boot's, and is
 * the thing being tested.
 */
class AllowedBaseDnStartupTest {

    @Test
    void theListIsStartedBeforeAnyRunnerRuns() {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(Startup.class)
                .web(WebApplicationType.NONE)
                .bannerMode(Banner.Mode.OFF)
                .logStartupInfo(false)
                // The test profile's logging, as every other context in the run has it.
                .profiles("test")
                .run()) {
            AskingRunner runner = context.getBean(AskingRunner.class);
            assertThat(runner.asked).as("the runner ran").isTrue();
            assertThat(runner.emptyWhenRun).as("the list was empty when the runner ran").isFalse();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class Startup {

        private final AtomicBoolean seeded = new AtomicBoolean();

        /**
         * Not a bean itself: the mock is a subclass of the service, persistence context field
         * and all, and Spring would try to inject one into it.
         */
        private final AllowedBaseDnService allowed = mock(AllowedBaseDnService.class);

        Startup() {
            when(allowed.seed(anyList())).thenAnswer(call -> {
                seeded.set(true);
                return 1;
            });
            when(allowed.isEmpty()).thenAnswer(call -> !seeded.get());
        }

        @Bean
        AllowedBaseDnStartup allowedBaseDnStartup() {
            NotificationProperties properties = new NotificationProperties();
            properties.setAllowedBaseDns(List.of("dc=example,dc=gov"));
            return new AllowedBaseDnStartup(allowed, properties);
        }

        @Bean
        AskingRunner askingRunner() {
            return new AskingRunner(allowed);
        }
    }

    /** A runner of no particular order, as DemoDirectoryLoader is, asking what its round-up would. */
    static class AskingRunner implements ApplicationRunner {

        private final AllowedBaseDnService allowed;
        private boolean asked;
        private boolean emptyWhenRun;

        AskingRunner(AllowedBaseDnService allowed) {
            this.allowed = allowed;
        }

        @Override
        public void run(ApplicationArguments args) {
            asked = true;
            emptyWhenRun = allowed.isEmpty();
        }
    }
}
