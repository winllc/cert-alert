package com.winllc.certalert.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.servlet.resource.ResourceUrlProvider;

/**
 * What the pages are made of, as a browser gets it from the running server: linked at addresses
 * that name their content, which are kept for a year, and gzipped where the browser accepts it.
 * Both happen outside the dispatcher - the links are rewritten by a filter, the compression is
 * the servlet container's - so this is a real server rather than a mock one.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class StaticAssetDeliveryTest {

    private static final Pattern NAMES_ITS_CONTENT = Pattern.compile(
            "/(js|css)/[^/]+-[0-9a-f]{32}\\.(js|css)|/webjars/[^/]+/\\d[^/]*/.+");

    @LocalServerPort
    private int port;

    @Autowired
    private ResourceUrlProvider urls;

    private final HttpClient client = HttpClient.newHttpClient();

    @Test
    void aPageLinksAddressesThatNameTheirContent() throws Exception {
        String page = new String(fetch("/login", false).body(), java.nio.charset.StandardCharsets.UTF_8);
        Matcher links = Pattern.compile("(?:href|src)=\"((?:/js/|/css/|/webjars/)[^\"]+)\"").matcher(page);
        List<String> assets = new ArrayList<>();
        while (links.find()) {
            assets.add(links.group(1));
        }
        assertThat(assets).isNotEmpty().allMatch(link -> NAMES_ITS_CONTENT.matcher(link).matches());
        for (String asset : assets) {
            HttpResponse<byte[]> served = fetch(asset, false);
            assertThat(served.statusCode()).as(asset).isEqualTo(200);
            assertThat(served.headers().firstValue("Cache-Control")).as(asset)
                    .hasValue("max-age=31536000, public, immutable");
        }
    }

    @Test
    void stylesheetsAndScriptsAreCompressedAndPagesAreNot() throws Exception {
        for (String plain : List.of("/css/app.css", "/js/directory-table.js",
                "/webjars/tabler__core/dist/css/tabler.min.css", "/webjars/datatables/js/dataTables.min.js")) {
            String asset = urls.getForLookupPath(plain);
            HttpResponse<byte[]> whole = fetch(asset, false);
            HttpResponse<byte[]> gzipped = fetch(asset, true);
            assertThat(whole.headers().firstValue("Content-Encoding")).as(asset).isEmpty();
            assertThat(gzipped.headers().firstValue("Content-Encoding")).as(asset).hasValue("gzip");
            assertThat(gzipped.body().length).as(asset).isLessThan(whole.body().length);
            try (GZIPInputStream unzipped = new GZIPInputStream(new ByteArrayInputStream(gzipped.body()))) {
                assertThat(unzipped.readAllBytes()).as(asset).isEqualTo(whole.body());
            }
        }
        assertThat(fetch("/login", true).headers().firstValue("Content-Encoding")).isEmpty();
    }

    /** A compressed asset is still answered 304 by the ETag the browser was given with it. */
    @Test
    void aCompressedAssetIsStillAnsweredUnchanged() throws Exception {
        HttpResponse<byte[]> first = fetch("/css/app.css", true);
        String etag = first.headers().firstValue("ETag").orElseThrow();
        HttpResponse<byte[]> again = client.send(HttpRequest.newBuilder(uri("/css/app.css"))
                        .header("Accept-Encoding", "gzip").header("If-None-Match", etag).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        assertThat(again.statusCode()).isEqualTo(304);
    }

    private HttpResponse<byte[]> fetch(String path, boolean gzip) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri(path));
        if (gzip) {
            request.header("Accept-Encoding", "gzip");
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }
}
