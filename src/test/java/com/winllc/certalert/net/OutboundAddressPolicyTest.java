package com.winllc.certalert.net;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.when;

import com.winllc.certalert.config.ProbeProperties;
import com.winllc.certalert.domain.DirectoryServer;
import com.winllc.certalert.repository.DirectoryServerRepository;
import com.winllc.certalert.revocation.FetchPolicy;
import com.winllc.certalert.service.AuditService;
import com.winllc.certalert.service.EndpointProbeException;
import com.winllc.certalert.service.ServerProbeService;
import com.winllc.certalert.service.TlsEndpointProbe;
import com.winllc.certalert.webhook.WebhookAddressGuard;
import com.winllc.certalert.webhook.WebhookProperties;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * OUT-8: the addresses nothing here connects to on somebody else's say-so are one list, and
 * every caller that connects where it is told - a webhook, a revocation fetch, the endpoint
 * probe (and the post-quantum test, in {@code PqcEndpointAddressTest}) - decides each address
 * in one table the same way.
 *
 * <p>Each caller is asked twice: with its settings as open as they go (a webhook's host on the
 * allowlist and private networks allowed; every address on revocation's allowlist; nothing in
 * the probe's {@code refused-networks}), where only {@link Kind#NEVER} is refused; and with
 * private networks refused (a webhook's default, revocation's {@code block-private-networks},
 * the private ranges in {@code refused-networks}), where {@link Kind#PRIVATE} is refused too.
 * Loopback itself is not in the table: it is each caller's own decision.
 *
 * <p>Address literals only, so nothing is looked up, and the probe's connection is a mock.
 */
public class OutboundAddressPolicyTest {

    /** What every caller does with an address. */
    public enum Kind {
        /** Refused, however open the caller's settings. */
        NEVER,
        /** A private network, plain or carried in IPv6: refused only where those are. */
        PRIVATE,
        /** Connected to, however closed. */
        PUBLIC
    }

    /** The private ranges, as somebody would list them in a probe's {@code refused-networks}. */
    public static final List<String> PRIVATE_RANGES =
            List.of("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7");

    /** The table: an address, what every caller does with it, and what it is. */
    public static Stream<Arguments> addresses() {
        return Stream.of(
                arguments("169.254.169.254", Kind.NEVER, "link-local, most clouds' metadata service"),
                arguments("fe80::1", Kind.NEVER, "IPv6 link-local"),
                arguments("168.63.129.16", Kind.NEVER, "Azure's WireServer"),
                arguments("100.100.100.200", Kind.NEVER, "Alibaba Cloud's metadata service"),
                arguments("fd00:ec2::254", Kind.NEVER, "AWS's metadata service over IPv6"),
                arguments("fd20:ce::254", Kind.NEVER, "Google Cloud's metadata server over IPv6"),
                arguments("192.0.0.192", Kind.NEVER, "Oracle Cloud's older metadata address"),
                arguments("0.0.0.0", Kind.NEVER, "unspecified"),
                arguments("0.1.2.3", Kind.NEVER, "this network"),
                arguments("::", Kind.NEVER, "IPv6 unspecified"),
                arguments("224.0.0.251", Kind.NEVER, "multicast"),
                arguments("ff02::1", Kind.NEVER, "IPv6 multicast"),
                arguments("255.255.255.255", Kind.NEVER, "broadcast"),
                arguments("64:ff9b::7f00:1", Kind.NEVER, "NAT64 carrying loopback"),
                arguments("64:ff9b::a9fe:a9fe", Kind.NEVER, "NAT64 carrying the metadata service"),
                arguments("64:ff9b::a83f:8110", Kind.NEVER, "NAT64 carrying Azure's WireServer"),
                arguments("::7f00:1", Kind.NEVER, "IPv4-compatible loopback"),
                arguments("::a9fe:a9fe", Kind.NEVER, "IPv4-compatible metadata service"),
                arguments("2002:7f00:1::", Kind.NEVER, "6to4 carrying loopback"),
                arguments("2002:a9fe:a9fe::1", Kind.NEVER, "6to4 carrying the metadata service"),
                arguments("2001:0:4136:e378:8000:63bf:3fff:fdd2", Kind.NEVER, "Teredo"),
                arguments("64:ff9b:1::5db8:d822", Kind.NEVER, "local-use NAT64, whatever it carries"),
                arguments("::ffff:0:7f00:1", Kind.NEVER, "SIIT IPv4-translated loopback"),
                arguments("::ffff:0:5db8:d822", Kind.NEVER, "SIIT IPv4-translated, whatever it carries"),
                arguments("::ffff:169.254.169.254", Kind.NEVER, "IPv4-mapped, which the JDK reads as IPv4"),
                arguments("10.1.2.3", Kind.PRIVATE, "private"),
                arguments("172.16.0.5", Kind.PRIVATE, "private"),
                arguments("192.168.1.1", Kind.PRIVATE, "private"),
                arguments("100.64.0.1", Kind.PRIVATE, "shared address space"),
                arguments("fd12:3456::1", Kind.PRIVATE, "unique local"),
                arguments("64:ff9b::a01:203", Kind.PRIVATE, "NAT64 carrying a private address"),
                arguments("2002:c0a8:101::1", Kind.PRIVATE, "6to4 carrying a private address"),
                arguments("::a01:203", Kind.PRIVATE, "IPv4-compatible private address"),
                arguments("93.184.216.34", Kind.PUBLIC, "public"),
                arguments("2606:2800:220:1:248:1893:25c8:1946", Kind.PUBLIC, "public IPv6"),
                arguments("64:ff9b::5db8:d822", Kind.PUBLIC, "NAT64 carrying a public address"),
                arguments("2002:5db8:d822::1", Kind.PUBLIC, "6to4 carrying a public address"),
                arguments("::5db8:d822", Kind.PUBLIC, "IPv4-compatible public address"));
    }

    @ParameterizedTest(name = "{0}: {2}")
    @MethodSource("addresses")
    void everyCallerRefusesTheSameAddresses(String literal, Kind kind, String what) throws Exception {
        for (Caller caller : Caller.values()) {
            assertThat(caller.refuses(literal, false))
                    .as("%s, with its settings as open as they go, refusing %s (%s)", caller, literal, what)
                    .isEqualTo(kind == Kind.NEVER);
            assertThat(caller.refuses(literal, true))
                    .as("%s, refusing private networks, refusing %s (%s)", caller, literal, what)
                    .isEqualTo(kind != Kind.PUBLIC);
        }
    }

    /** The callers, each asked through what it does with a destination. */
    enum Caller {
        WEBHOOK {
            @Override
            boolean refuses(String literal, boolean refusePrivate) throws IOException {
                WebhookProperties properties = new WebhookProperties();
                properties.setBlockPrivateNetworks(refusePrivate);
                if (!refusePrivate) {
                    // Named on the allowlist: the most a webhook's settings can open.
                    properties.setAllowedHosts(List.of("receiver.example"));
                }
                InetAddress address = address(literal);
                WebhookAddressGuard guard = new WebhookAddressGuard(properties, host -> new InetAddress[] {address});
                try {
                    guard.checkUrl("https://receiver.example/hook");
                    return false;
                } catch (WebhookAddressGuard.RefusedDestinationException e) {
                    return true;
                }
            }
        },
        REVOCATION_FETCH {
            @Override
            boolean refuses(String literal, boolean refusePrivate) throws IOException {
                FetchPolicy policy = refusePrivate
                        ? FetchPolicy.of(List.of(), true)
                        : FetchPolicy.of(List.of("0.0.0.0/0", "::/0"), false);
                String host = literal.contains(":") ? "[" + literal + "]" : literal;
                try {
                    policy.check(URI.create("http://" + host + "/ca.crl"));
                    return false;
                } catch (FetchPolicy.RefusedDestinationException e) {
                    return true;
                }
            }
        },
        ENDPOINT_PROBE {
            @Override
            boolean refuses(String literal, boolean refusePrivate) {
                ProbeProperties properties = new ProbeProperties();
                properties.setRefusedNetworks(refusePrivate ? PRIVATE_RANGES : List.of());
                properties.setCooldown(Duration.ZERO);
                DirectoryServer server = new DirectoryServer("cn=probed,ou=servers");
                server.setIcServerAddress(literal);
                DirectoryServerRepository servers = mock(DirectoryServerRepository.class);
                when(servers.findWithCertificatesById(1L)).thenReturn(Optional.of(server));
                TlsEndpointProbe endpoint = mock(TlsEndpointProbe.class);
                when(endpoint.probe(any(InetAddress.class), anyString(), anyInt()))
                        .thenThrow(new EndpointProbeException("connected"));
                ServerProbeService probes = new ServerProbeService(
                        servers, endpoint, mock(AuditService.class), properties, Clock.systemUTC());

                ServerProbeService.Result result = probes.probe(1L, 443, "test");

                // Refused is never connecting: the handshake is not attempted at all.
                boolean connected = !mockingDetails(endpoint).getInvocations().isEmpty();
                assertThat(result.error()).contains(connected ? "connected" : "resolves to");
                return !connected;
            }
        };

        abstract boolean refuses(String literal, boolean refusePrivate) throws IOException;
    }

    static InetAddress address(String literal) {
        try {
            // A literal: parsed, not looked up.
            return InetAddress.getByName(literal);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException(literal, e);
        }
    }
}
