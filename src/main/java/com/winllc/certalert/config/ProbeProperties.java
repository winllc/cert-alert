package com.winllc.certalert.config;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The endpoint probe, bound from {@code cert-alert.probe}.
 *
 * <p>The only outbound connection this application makes that is not to the directory or
 * the mail server, and the only one somebody asks for by pressing a button - which is why
 * it can be switched off wholesale on a network where reaching a server from here is not
 * something the application should be doing.
 */
@ConfigurationProperties(prefix = "cert-alert.probe")
public class ProbeProperties {

    /** Whether a probe may be run at all. Off removes the card from the page too. */
    private boolean enabled = true;

    /** The port offered when the entry's URL does not name one. */
    private int defaultPort = 443;

    /** How long to wait for the connection. Short: an endpoint that is down is the answer. */
    private Duration connectTimeout = Duration.ofSeconds(5);

    /** How long to wait for the handshake once connected. */
    private Duration readTimeout = Duration.ofSeconds(5);

    /**
     * Addresses never connected to, whatever the directory says a server's address is - the
     * same list, for the same reason, as {@code cert-alert.pqc.endpoint-test.refused-networks}:
     * loopback, link-local (where cloud metadata services listen), unspecified, multicast and
     * broadcast. The host comes from a directory entry, which is somebody else's free text, the
     * port from whoever presses the button, and the connection is made from inside the network
     * this runs on. An IPv6 address carrying an IPv4 address in the list (NAT64, 6to4,
     * IPv4-compatible) is refused with it.
     *
     * <p>On top of the addresses no outbound connection here goes to, whatever this says
     * ({@link com.winllc.certalert.net.OutboundAddressPolicy}: link-local, cloud metadata,
     * unspecified, multicast, broadcast and the IPv6 forms carrying them). Removing an entry
     * allows only what is not among those - loopback, say.
     */
    private List<String> refusedNetworks = new ArrayList<>(List.of(
            "127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "0.0.0.0/8", "::/128",
            "224.0.0.0/4", "ff00::/8", "255.255.255.255/32"));

    /**
     * How many probes may run at once on a replica (OUT-4). Each holds a request thread for
     * as long as the endpoint takes to answer or time out; past this a probe is refused as
     * busy, as the post-quantum test is.
     */
    private int concurrent = 4;

    /**
     * How soon the same server may be probed again, on any port (OUT-4). Without it a point of
     * contact could loop over every port of the host the entry names - a port scan from
     * inside the network, one audit record per port.
     */
    private Duration cooldown = Duration.ofSeconds(10);

    public int getConcurrent() {
        return concurrent;
    }

    public void setConcurrent(int concurrent) {
        this.concurrent = concurrent;
    }

    public Duration getCooldown() {
        return cooldown;
    }

    public void setCooldown(Duration cooldown) {
        this.cooldown = cooldown == null ? Duration.ZERO : cooldown;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public int getDefaultPort() {
        return defaultPort;
    }

    public void setDefaultPort(int defaultPort) {
        this.defaultPort = defaultPort;
    }

    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    public void setConnectTimeout(Duration connectTimeout) {
        this.connectTimeout = connectTimeout;
    }

    public Duration getReadTimeout() {
        return readTimeout;
    }

    public void setReadTimeout(Duration readTimeout) {
        this.readTimeout = readTimeout;
    }

    public List<String> getRefusedNetworks() {
        return refusedNetworks;
    }

    public void setRefusedNetworks(List<String> refusedNetworks) {
        this.refusedNetworks = refusedNetworks;
    }
}
