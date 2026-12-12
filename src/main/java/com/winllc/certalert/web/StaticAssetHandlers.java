package com.winllc.certalert.web;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.nio.channels.ReadableByteChannel;
import java.time.Duration;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.AbstractResource;
import org.springframework.core.io.Resource;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.resource.AbstractResourceResolver;
import org.springframework.web.servlet.resource.CachingResourceResolver;
import org.springframework.web.servlet.resource.CachingResourceTransformer;
import org.springframework.web.servlet.resource.HttpResource;
import org.springframework.web.servlet.resource.LiteWebJarsResourceResolver;
import org.springframework.web.servlet.resource.PathResourceResolver;
import org.springframework.web.servlet.resource.ResourceResolverChain;
import org.springframework.web.servlet.resource.VersionResourceResolver;
import org.webjars.WebJarVersionLocator;

/**
 * The application's scripts and stylesheets, and the libraries, at addresses that name what they
 * hold, so a browser keeps each for a year without asking again.
 *
 * <p>Pages link {@code /js/app.js}; what reaches the browser is {@code /js/app-<md5 of its
 * content>.js}, and a library's {@code /webjars/jquery/jquery.min.js} becomes
 * {@code /webjars/jquery/4.0.0/jquery.min.js} (Boot's resource URL filter rewrites every
 * {@code @{...}} link through these handlers). A release that changes a file changes its address,
 * so such an address can be kept for good: it is answered {@code immutable} with a year's
 * {@code max-age}. Before this every asset was {@code no-cache}, and every page view asked the
 * server again about each of the 18 to 20 it uses.
 *
 * <p>Only an address checked against what is here is kept that long: one whose hash is this
 * file's content, or whose library version is the one in the jar. Anything else - the plain
 * address, or one naming another release's content - is served {@code no-cache} as before, with
 * its content's ETag. During a rolling update a page from one replica can ask another replica
 * for the other release's address; that replica serves the file it has, rather than nothing, and
 * the browser asks again next time instead of keeping it. Requests for other addresses are not
 * remembered, so made-up versions cannot grow the resolution cache.
 *
 * <p>Images and the favicon stay on Boot's own handler, {@code no-cache} by
 * {@code spring.web.resources.cache}: their addresses are written into e-mails and bookmarks.
 * Registered ahead of Boot's configuration, which then leaves {@code /webjars/**} to this one.
 */
@Configuration(proxyBeanMethods = false)
@Order(Ordered.HIGHEST_PRECEDENCE)
public class StaticAssetHandlers implements WebMvcConfigurer {

    /** How long an address that names its content is kept: a year, the longest worth asking for. */
    static final CacheControl VERSIONED = CacheControl.maxAge(Duration.ofDays(365)).cachePublic().immutable();

    /** {@code name-<32 hex digits>.ext}: the content hash the version strategy puts in a name. */
    private static final Pattern CONTENT_HASH = Pattern.compile("^(.*)-[0-9a-f]{32}(\\.[^/.]+)$");

    private final WebJarVersionLocator webJars = new WebJarVersionLocator();

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        ownAssets(registry, "/js/**", "classpath:/static/js/");
        ownAssets(registry, "/css/**", "classpath:/static/css/");
        registry.addResourceHandler("/webjars/**")
                .addResourceLocations("classpath:/META-INF/resources/webjars/")
                .setCacheControl(CacheControl.noCache())
                .setUseLastModified(false)
                .resourceChain(false)
                .addResolver(new Checked(this::webJarWithoutVersion))
                .addResolver(new CachingResourceResolver(new ConcurrentMapCache("webjars")))
                .addResolver(new LiteWebJarsResourceResolver(webJars))
                .addResolver(new PathResourceResolver());
    }

    private void ownAssets(ResourceHandlerRegistry registry, String pattern, String location) {
        ConcurrentMapCache cache = new ConcurrentMapCache(pattern);
        registry.addResourceHandler(pattern)
                .addResourceLocations(location)
                .setCacheControl(CacheControl.noCache())
                .setUseLastModified(false)
                .resourceChain(false)
                .addResolver(new Checked(StaticAssetHandlers::withoutContentHash))
                .addResolver(new CachingResourceResolver(cache))
                .addResolver(new VersionResourceResolver().addContentVersionStrategy("/**"))
                .addResolver(new PathResourceResolver())
                // Keyed by the resource the resolvers return; Spring adds its stylesheet link
                // rewriter after this, which leaves a stylesheet with no links as it was.
                .addTransformer(new CachingResourceTransformer(cache));
    }

    /** {@code app.js} for {@code app-<hash>.js}; null for a name that carries no content hash. */
    static @Nullable String withoutContentHash(String path) {
        Matcher matcher = CONTENT_HASH.matcher(path);
        return matcher.matches() ? matcher.group(1) + matcher.group(2) : null;
    }

    /**
     * {@code jquery/jquery.min.js} for {@code jquery/<version>/jquery.min.js}, whatever the version;
     * null where there is nothing in the second place to take out.
     */
    @Nullable String webJarWithoutVersion(String path) {
        String[] parts = path.split("/", 3);
        return parts.length == 3 ? parts[0] + "/" + parts[2] : null;
    }

    /** Whether the second part of a library address is the version of that library in the jar. */
    boolean namesTheVersionHere(String path) {
        String[] parts = path.split("/", 3);
        return parts.length == 3 && parts[1].equals(webJars.version(parts[0]));
    }

    /**
     * Ahead of the caching resolver: marks what was found at a checked address as kept for good,
     * and finds the plain file for an address that names other content, without caching the
     * address it was asked for.
     */
    private final class Checked extends AbstractResourceResolver {

        private final UnaryOperator<@Nullable String> unversioned;

        Checked(UnaryOperator<@Nullable String> unversioned) {
            this.unversioned = unversioned;
        }

        @Override
        protected @Nullable Resource resolveResourceInternal(@Nullable HttpServletRequest request, String requestPath,
                List<? extends Resource> locations, ResourceResolverChain chain) {
            Resource found = chain.resolveResource(request, requestPath, locations);
            String plain = unversioned.apply(requestPath);
            if (plain == null) {
                return found;
            }
            if (found != null) {
                // A hashed name is found only when the hash is this content's (VersionResourceResolver
                // checks it); a library address only under a version it has, so check that one.
                boolean checked = CONTENT_HASH.matcher(requestPath).matches() || namesTheVersionHere(requestPath);
                return checked ? new KeptForGood(found) : found;
            }
            return chain.resolveResource(request, plain, locations);
        }

        @Override
        protected @Nullable String resolveUrlPathInternal(String resourceUrlPath, List<? extends Resource> locations,
                ResourceResolverChain chain) {
            return chain.resolveUrlPath(resourceUrlPath, locations);
        }
    }

    /** A resource served with {@link #VERSIONED} in place of the handler's {@code no-cache}. */
    static final class KeptForGood extends AbstractResource implements HttpResource {

        private final Resource resource;

        KeptForGood(Resource resource) {
            this.resource = resource;
        }

        @Override
        public HttpHeaders getResponseHeaders() {
            HttpHeaders headers = resource instanceof HttpResource http
                    ? HttpHeaders.copyOf(http.getResponseHeaders())
                    : new HttpHeaders();
            headers.setCacheControl(VERSIONED);
            return headers;
        }

        @Override
        public InputStream getInputStream() throws IOException {
            return resource.getInputStream();
        }

        @Override
        public boolean exists() {
            return resource.exists();
        }

        @Override
        public boolean isReadable() {
            return resource.isReadable();
        }

        @Override
        public boolean isOpen() {
            return resource.isOpen();
        }

        @Override
        public boolean isFile() {
            return resource.isFile();
        }

        @Override
        public URL getURL() throws IOException {
            return resource.getURL();
        }

        @Override
        public URI getURI() throws IOException {
            return resource.getURI();
        }

        @Override
        public File getFile() throws IOException {
            return resource.getFile();
        }

        @Override
        public ReadableByteChannel readableChannel() throws IOException {
            return resource.readableChannel();
        }

        @Override
        public byte[] getContentAsByteArray() throws IOException {
            return resource.getContentAsByteArray();
        }

        @Override
        public long contentLength() throws IOException {
            return resource.contentLength();
        }

        @Override
        public long lastModified() throws IOException {
            return resource.lastModified();
        }

        @Override
        public Resource createRelative(String relativePath) throws IOException {
            return resource.createRelative(relativePath);
        }

        @Override
        public @Nullable String getFilename() {
            return resource.getFilename();
        }

        @Override
        public String getDescription() {
            return resource.getDescription();
        }

        // The transformer cache is keyed by the resource; equal wrappers share one entry.
        @Override
        public boolean equals(@Nullable Object other) {
            return this == other || other instanceof KeptForGood kept && resource.equals(kept.resource);
        }

        @Override
        public int hashCode() {
            return resource.hashCode() * 31 + 1;
        }
    }
}
