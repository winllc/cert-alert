package com.winllc.certalert.webhook;

import com.winllc.certalert.net.AddressRange;
import com.winllc.certalert.net.OutboundAddressPolicy;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Where a webhook may be posted. An administrator types the URL, but what it resolves to is
 * up to whoever runs its DNS, so the rules are about addresses as much as names:
 *
 * <ul>
 *   <li>https only, with a host and no credentials in the URL;
 *   <li>where {@code cert-alert.webhooks.allowed-hosts} is set, only the hosts it names (by
 *       name, {@code *.suffix}, or address range);
 *   <li>never loopback, nor any address {@link OutboundAddressPolicy} refuses for every
 *       outbound connection (link-local and cloud metadata, unspecified, multicast and
 *       broadcast, an IPv6 address carrying one of those or loopback, Teredo and the like) -
 *       whatever the allowlist says;
 *   <li>and no private address either, unless the allowlist names the host or its address,
 *       or {@code block-private-networks} is false - or, while it is unset, for a webhook saved
 *       before private addresses were refused by default.
 * </ul>
 *
 * <p>Checked when the URL is saved, and again at every send, on the addresses the name
 * resolves to <em>then</em> - and the post goes to the address that was checked, not to a
 * second lookup (see {@link WebhookTransport}). A name that resolved somewhere harmless when
 * it was saved and somewhere else now (DNS rebinding) is refused at the send.
 */
@Component
public class WebhookAddressGuard {

    /** Looks a host up. The JDK's resolver, but a test can stand in for DNS. */
    @FunctionalInterface
    public interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    private final WebhookProperties properties;
    private final Resolver resolver;
    private final List<String> names = new ArrayList<>();
    private final List<String> suffixes = new ArrayList<>();
    private final List<AddressRange> ranges = new ArrayList<>();

    @Autowired
    public WebhookAddressGuard(WebhookProperties properties) {
        this(properties, InetAddress::getAllByName);
    }

    public WebhookAddressGuard(WebhookProperties properties, Resolver resolver) {
        this.properties = properties;
        this.resolver = resolver;
        for (String entry : properties.getAllowedHosts()) {
            String value = entry == null ? "" : entry.trim().toLowerCase(Locale.ROOT);
            if (value.isEmpty()) {
                continue;
            }
            if (value.startsWith("*.")) {
                suffixes.add(value.substring(1));
            } else if (value.contains("/") || value.matches("[0-9.]+") || value.contains(":")) {
                ranges.add(AddressRange.parse(value));
            } else {
                names.add(value);
            }
        }
    }

    /** A webhook URL refused, and why - said to the administrator, and in the delivery log. */
    public static final class RefusedDestinationException extends IOException {
        public RefusedDestinationException(String message) {
            super(message);
        }
    }

    /**
     * The URL as it may be saved: its form, and where it resolves now.
     *
     * @throws RefusedDestinationException where it may not be posted to
     */
    public URI checkUrl(String url) throws IOException {
        return checkUrl(url, false);
    }

    /**
     * The URL as it may be saved, for a webhook that may keep a private address it was saved
     * with before they were refused by default ({@code grandfathered}).
     */
    public URI checkUrl(String url, boolean grandfathered) throws IOException {
        URI uri = parse(url);
        resolve(uri, grandfathered);
        return uri;
    }

    /**
     * Looks the host up now, checks every address it resolves to, and returns the one to
     * connect to. Every address has to pass, not just the first: a name that answers with a
     * public address and a private one is not one to post to.
     */
    public InetAddress resolve(URI uri) throws IOException {
        return resolve(uri, false);
    }

    /**
     * {@link #resolve(URI)} for a webhook saved before private addresses were refused by
     * default ({@code grandfathered}), which keeps the private address it had while
     * {@code block-private-networks} is unset.
     */
    public InetAddress resolve(URI uri, boolean grandfathered) throws IOException {
        String host = hostOf(uri);
        boolean allowedByName = names.contains(host) || suffixes.stream().anyMatch(s -> host.endsWith(s) && host.length() > s.length());
        if (isRestricted() && !allowedByName && ranges.isEmpty()) {
            throw new RefusedDestinationException(host + " is not in cert-alert.webhooks.allowed-hosts");
        }
        InetAddress[] addresses;
        try {
            addresses = resolver.resolve(host);
        } catch (UnknownHostException e) {
            throw new IOException("Unknown host " + host, e);
        }
        if (addresses == null || addresses.length == 0) {
            throw new IOException("Unknown host " + host);
        }
        for (InetAddress address : addresses) {
            boolean listed = allowedByName || ranges.stream().anyMatch(range -> range.matches(address));
            // A host the allowlist names may be private: that is what the allowlist is for.
            String refusal = refusalFor(address, !listed && properties.blocksPrivateNetworks(grandfathered));
            if (refusal != null) {
                throw new RefusedDestinationException(host + " resolves to " + address.getHostAddress() + ", " + refusal);
            }
            if (isRestricted() && !listed) {
                throw new RefusedDestinationException(host + " is not in cert-alert.webhooks.allowed-hosts");
            }
        }
        return addresses[0];
    }

    /** Why this address is never posted to, or null where it may be, for a webhook saved now. */
    String refusalFor(InetAddress address) {
        return refusalFor(address, properties.blocksPrivateNetworks(false));
    }

    /**
     * Why this address is not posted to, or null where it may be; private ones only if
     * {@code blockPrivate}. Loopback never, and never what {@link OutboundAddressPolicy}
     * refuses for every outbound connection (OUT-8).
     */
    String refusalFor(InetAddress address, boolean blockPrivate) {
        if (address.isLoopbackAddress()) {
            return "a loopback address, which webhooks are never sent to";
        }
        String never = OutboundAddressPolicy.refusal(address);
        if (never != null) {
            return never + ", which webhooks are never sent to";
        }
        if (blockPrivate && OutboundAddressPolicy.isPrivate(address)) {
            return "a private address, which webhooks are not sent to unless cert-alert.webhooks.allowed-hosts "
                    + "names it (or cert-alert.webhooks.block-private-networks is false)";
        }
        return null;
    }

    private boolean isRestricted() {
        return !names.isEmpty() || !suffixes.isEmpty() || !ranges.isEmpty();
    }

    static URI parse(String url) throws RefusedDestinationException {
        if (url == null || url.isBlank() || url.length() > 2000) {
            throw new RefusedDestinationException("Give the webhook an https URL of up to 2000 characters");
        }
        URI uri;
        try {
            uri = new URI(url.trim());
        } catch (URISyntaxException e) {
            throw new RefusedDestinationException("Not a URL: " + e.getReason());
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new RefusedDestinationException("Webhooks are sent over https only");
        }
        if (uri.getRawUserInfo() != null) {
            throw new RefusedDestinationException("A webhook URL may not carry a user name or password");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new RefusedDestinationException("A webhook URL needs a host");
        }
        if (uri.getRawFragment() != null) {
            throw new RefusedDestinationException("A webhook URL may not have a fragment");
        }
        return uri;
    }

    static String hostOf(URI uri) {
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        return host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
    }
}
