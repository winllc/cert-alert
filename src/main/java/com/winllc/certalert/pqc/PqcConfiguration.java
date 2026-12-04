package com.winllc.certalert.pqc;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Reads the standards file once, at start-up, and refuses to start on one that does not read
 * or does not name the configured framework: a policy that cannot be applied is better found
 * by the deployment than by the first report.
 */
@Configuration(proxyBeanMethods = false)
public class PqcConfiguration {

    private static final Logger log = LoggerFactory.getLogger(PqcConfiguration.class);

    @Bean
    public PqcStandards pqcStandards(PqcProperties properties) throws IOException {
        PqcStandards standards;
        String file = properties.getStandardsFile();
        if (file == null || file.isBlank()) {
            standards = PqcStandards.bundled();
        } else {
            try (InputStream in = Files.newInputStream(Path.of(file.trim()))) {
                standards = PqcStandards.read(in);
            }
            log.info("Post-quantum standards read from {} (revision {})", file, standards.revision());
        }
        if (standards.framework(properties.getFramework()).isEmpty()) {
            throw new IllegalStateException("cert-alert.pqc.framework is '%s', which the standards file does not define; it defines %s"
                    .formatted(properties.getFramework(),
                            standards.frameworks().stream().map(PqcStandards.Framework::id).toList()));
        }
        return standards;
    }
}
