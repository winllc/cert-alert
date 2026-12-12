package com.winllc.certalert.net;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * The addresses nothing here connects to on somebody else's say-so - one list for the three
 * kinds of connection whose destination comes from outside: a webhook's URL (typed by an
 * administrator, resolved by whoever runs its DNS), a revocation fetch (a CRL distribution
 * point or OCSP responder a certificate names) and an endpoint probe or post-quantum test (a
 * host a directory entry names).
 *
 * <p>Refused whatever is configured:
 *
 * <ul>
 *   <li>link-local (169.254.0.0/16, fe80::/10 - where 169.254.169.254, most clouds' metadata
 *       service, listens) and the metadata addresses that are not link-local: AWS's
 *       fd00:ec2::254, Google's fd20:ce::254, Alibaba's 100.100.100.200, Azure's WireServer
 *       168.63.129.16 and Oracle's older 192.0.0.192;
 *   <li>unspecified (0.0.0.0/8, which reaches the local host on Linux, and ::), multicast and
 *       broadcast;
 *   <li>an IPv6 address carrying one of those, or loopback, in its IPv4 part: NAT64
 *       (64:ff9b::/96), IPv4-compatible (::a.b.c.d) and 6to4 (2002::/16). A NAT64 gateway
 *       translates 64:ff9b::7f00:1 to 127.0.0.1;
 *   <li>and the forms whose destination cannot be read off them: Teredo (2001::/32), the
 *       local-use NAT64 prefix (64:ff9b:1::/48, translated however the network decides), and an
 *       IPv4-mapped (::ffff:0:0/96) or SIIT IPv4-translated (::ffff:0:0:0/96) address that
 *       arrives as IPv6 - which the JDK did not read as the IPv4 address it is.
 * </ul>
 *
 * <p>Loopback itself, and private networks, are each caller's decision, by its own settings
 * (OUT-8): webhooks never go to loopback and refuse private networks unless allowed; revocation
 * fetches go to loopback only when the host is named and refuse private networks only when
 * told to; a probe refuses what {@code refused-networks} lists, loopback by default. What a
 * caller's list or allowlist says is held against an IPv6 address's IPv4 part as well, through
 * {@link #isPrivate} and {@link #refusal(InetAddress, Collection, String)}.
 *
 * <p>Addresses only: nothing here looks a name up.
 */
public final class OutboundAddressPolicy {

    /**
     * Private networks: refused or not by each caller's own setting, and read through what an
     * IPv6 address carries ({@link #isPrivate}).
     */
    public static final List<AddressRange> PRIVATE = List.of(
            AddressRange.parse("10.0.0.0/8"),
            AddressRange.parse("172.16.0.0/12"),
            AddressRange.parse("192.168.0.0/16"),
            AddressRange.parse("100.64.0.0/10"),
            AddressRange.parse("fc00::/7"),
            AddressRange.parse("fec0::/10"));

    /** Instance metadata services that are not link-local, and so not refused as that. */
    private static final List<AddressRange> METADATA = List.of(
            // AWS's instance metadata service over IPv6.
            AddressRange.parse("fd00:ec2::254/128"),
            // Google Cloud's metadata server over IPv6.
            AddressRange.parse("fd20:ce::254/128"),
            // Alibaba Cloud's metadata service.
            AddressRange.parse("100.100.100.200/32"),
            // Azure's WireServer: the host agent's channel, metadata and extensions included.
            AddressRange.parse("168.63.129.16/32"),
            // Oracle Cloud's older metadata address.
            AddressRange.parse("192.0.0.192/32"));

    /** Nowhere to connect to: "this network" (0.0.0.0 reaches the local host on Linux) and broadcast. */
    private static final List<AddressRange> NOWHERE = List.of(
            AddressRange.parse("0.0.0.0/8"),
            AddressRange.parse("255.255.255.255/32"));

    /**
     * IPv6 whose IPv4 destination cannot be read off it reliably: Teredo tunnels through a
     * server and a client address of the relay's choosing, and the local-use NAT64 prefix is
     * translated however the network decides.
     */
    private static final List<AddressRange> UNREADABLE = List.of(
            AddressRange.parse("2001::/32"),
            AddressRange.parse("64:ff9b:1::/48"));

    /** NAT64's well-known prefix, which carries an IPv4 address in its last 32 bits. */
    private static final AddressRange NAT64 = AddressRange.parse("64:ff9b::/96");

    /** IPv4-compatible (deprecated, still routed by some stacks): the IPv4 address in the last 32 bits. */
    private static final AddressRange IPV4_COMPATIBLE = AddressRange.parse("::/96");

    /** 6to4: the IPv4 address of the relay in bits 16 to 48. */
    private static final AddressRange SIX_TO_FOUR = AddressRange.parse("2002::/16");

    private OutboundAddressPolicy() {}

    /**
     * Why nothing here connects to this address, whatever is configured, or null where that
     * is the caller's own settings' to decide. Worded to follow "... resolves to 64:ff9b::7f00:1, ".
     */
    public static String refusal(InetAddress address) {
        if (address instanceof Inet6Address
                && (UNREADABLE.stream().anyMatch(range -> range.matches(address)) || isMappedIpv4(address))) {
            return "a Teredo, local-use NAT64, IPv4-mapped or IPv4-translated address";
        }
        if (isNowhereOrMetadata(address)) {
            return "a link-local, metadata, unspecified, multicast or broadcast address";
        }
        Optional<Inet4Address> embedded = embeddedIpv4(address);
        if (embedded.isPresent() && (isNowhereOrMetadata(embedded.get()) || embedded.get().isLoopbackAddress())) {
            return "an IPv6 address carrying " + embedded.get().getHostAddress();
        }
        return null;
    }

    /** Whether nothing here connects to this address, whatever is configured. */
    public static boolean isNeverReachable(InetAddress address) {
        return refusal(address) != null;
    }

    /**
     * For a caller that keeps a list of networks it refuses - the endpoint probe and the
     * post-quantum test: why it does not connect to this address, or null where it may. In the
     * list (the address, or the IPv4 address an IPv6 one carries), or refused whatever the list
     * says ({@link #refusal(InetAddress)}).
     *
     * @param setting the property the list is read from, to name in the answer
     */
    public static String refusal(InetAddress address, Collection<AddressRange> refusedNetworks, String setting) {
        Optional<Inet4Address> embedded = embeddedIpv4(address);
        for (AddressRange range : refusedNetworks) {
            if (range.matches(address) || embedded.filter(range::matches).isPresent()) {
                return "in %s, which %s refuses".formatted(range, setting);
            }
        }
        String never = refusal(address);
        return never == null ? null : never + ", which is never connected to";
    }

    /** Whether the address is on a private network, or is an IPv6 address carrying one. */
    public static boolean isPrivate(InetAddress address) {
        Optional<Inet4Address> embedded = embeddedIpv4(address);
        return PRIVATE.stream().anyMatch(range -> range.matches(address) || embedded.filter(range::matches).isPresent());
    }

    /**
     * The IPv4 address a NAT64 (64:ff9b::a.b.c.d), IPv4-compatible (::a.b.c.d) or 6to4
     * (2002:aabb:ccdd::) address carries, to be held to the same rules as that address. None
     * for an IPv4 address, for :: and ::1 (which are what they are), and for other IPv6.
     */
    public static Optional<Inet4Address> embeddedIpv4(InetAddress address) {
        if (!(address instanceof Inet6Address) || address.isLoopbackAddress() || address.isAnyLocalAddress()) {
            return Optional.empty();
        }
        byte[] bytes = address.getAddress();
        try {
            if (NAT64.matches(address) || IPV4_COMPATIBLE.matches(address)) {
                return Optional.of((Inet4Address) InetAddress.getByAddress(Arrays.copyOfRange(bytes, 12, 16)));
            }
            if (SIX_TO_FOUR.matches(address)) {
                return Optional.of((Inet4Address) InetAddress.getByAddress(Arrays.copyOfRange(bytes, 2, 6)));
            }
        } catch (UnknownHostException e) {
            // Four bytes are always an address; nothing to read here otherwise.
        }
        return Optional.empty();
    }

    private static boolean isNowhereOrMetadata(InetAddress address) {
        return address.isLinkLocalAddress()
                || address.isAnyLocalAddress()
                || address.isMulticastAddress()
                || METADATA.stream().anyMatch(range -> range.matches(address))
                || NOWHERE.stream().anyMatch(range -> range.matches(address));
    }

    /**
     * An IPv4 address carried in the low 32 bits after ::ffff - whether IPv4-mapped
     * (::ffff:a.b.c.d, which the JDK normally turns into IPv4) or SIIT's IPv4-translated
     * form (::ffff:0:a.b.c.d) - held as an IPv6 address.
     */
    private static boolean isMappedIpv4(InetAddress address) {
        byte[] bytes = address.getAddress();
        if (bytes.length != 16) {
            return false;
        }
        for (int i = 0; i < 8; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        boolean mapped = bytes[8] == 0 && bytes[9] == 0 && bytes[10] == (byte) 0xff && bytes[11] == (byte) 0xff;
        boolean translated = bytes[8] == (byte) 0xff && bytes[9] == (byte) 0xff && bytes[10] == 0 && bytes[11] == 0;
        return mapped || translated;
    }
}
