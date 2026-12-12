package com.winllc.certalert.pqc;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Post-quantum compliance, bound from {@code cert-alert.pqc}.
 *
 * <p>The framework named here is the one the deployment is judged by until an administrator
 * chooses another on the Post-quantum page; the dates come from the standards file, never
 * from here.
 */
@ConfigurationProperties(prefix = "cert-alert.pqc")
public class PqcProperties {

    /** The framework certificates and endpoints are judged by, by its id in the standards file. */
    private String framework = "nist-ir-8547";

    /**
     * A standards file to read in place of the one in the jar, for guidance that has moved
     * since this release. Empty for the bundled one.
     */
    private String standardsFile = "";

    /**
     * Whether to classify what is already cached, in pages, once the application has started:
     * anything never classified, or classified under another policy. The hourly refresh does
     * the same, so turning this off only delays it.
     */
    private boolean backfillOnStartup = true;

    /** Certificates classified per transaction by the backfill. */
    private int pageSize = 500;

    /**
     * How long the report - the Post-quantum page and {@code /api/v1/pqc/summary} - is kept
     * once worked out. It is some twenty grouped counts over every cached certificate, so a
     * page left refreshing, or several people looking at once, would each work it out again.
     * A change of policy or a new endpoint test shows at once; a sweep's reclassification
     * within this. Zero works it out on every view.
     */
    private Duration reportFor = Duration.ofSeconds(60);

    private final EndpointTest endpointTest = new EndpointTest();

    public Duration getReportFor() {
        return reportFor;
    }

    public void setReportFor(Duration reportFor) {
        this.reportFor = reportFor;
    }

    public String getFramework() {
        return framework;
    }

    public void setFramework(String framework) {
        this.framework = framework;
    }

    public String getStandardsFile() {
        return standardsFile;
    }

    public void setStandardsFile(String standardsFile) {
        this.standardsFile = standardsFile;
    }

    public boolean isBackfillOnStartup() {
        return backfillOnStartup;
    }

    public void setBackfillOnStartup(boolean backfillOnStartup) {
        this.backfillOnStartup = backfillOnStartup;
    }

    public int getPageSize() {
        return pageSize;
    }

    public void setPageSize(int pageSize) {
        this.pageSize = pageSize;
    }

    public EndpointTest getEndpointTest() {
        return endpointTest;
    }

    /**
     * The post-quantum TLS test of a server's endpoint. It shares the endpoint probe's switch
     * and timeouts ({@code cert-alert.probe}); these are what it adds.
     */
    public static class EndpointTest {

        /**
         * Addresses never connected to, whatever the directory says a server's address is:
         * loopback, link-local (where cloud metadata services listen), unspecified, multicast
         * and broadcast. A directory entry is somebody else's free text, and a test is a
         * connection made from inside the network this runs on. On top of the addresses no
         * outbound connection here goes to, whatever this says
         * ({@link com.winllc.certalert.net.OutboundAddressPolicy}), as for the endpoint probe.
         */
        private List<String> refusedNetworks = new ArrayList<>(List.of(
                "127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "0.0.0.0/8", "::/128",
                "224.0.0.0/4", "ff00::/8", "255.255.255.255/32"));

        /** How soon the same server may be tested again: a button pressed twice is not two tests. */
        private Duration cooldown = Duration.ofSeconds(30);

        /** Results kept per server; older ones are removed as new ones arrive. */
        private int history = 50;

        /**
         * The longest one test asks questions for. Each connection is bounded by the probe's
         * timeouts already; this bounds the dozen of them together, and the questions still
         * unasked when it passes are reported as not asked.
         */
        private Duration timeLimit = Duration.ofSeconds(60);

        /**
         * Tests that may run at once on one replica. Each holds the request that asked for it,
         * so one person cannot start a test of every server they look after and take every
         * thread the pages need; a test past this is turned away as busy.
         */
        private int concurrent = 4;

        public List<String> getRefusedNetworks() {
            return refusedNetworks;
        }

        public void setRefusedNetworks(List<String> refusedNetworks) {
            this.refusedNetworks = refusedNetworks;
        }

        public Duration getCooldown() {
            return cooldown;
        }

        public void setCooldown(Duration cooldown) {
            this.cooldown = cooldown;
        }

        public int getHistory() {
            return history;
        }

        public void setHistory(int history) {
            this.history = history;
        }

        public Duration getTimeLimit() {
            return timeLimit;
        }

        public void setTimeLimit(Duration timeLimit) {
            this.timeLimit = timeLimit;
        }

        public int getConcurrent() {
            return concurrent;
        }

        public void setConcurrent(int concurrent) {
            this.concurrent = concurrent;
        }
    }
}
