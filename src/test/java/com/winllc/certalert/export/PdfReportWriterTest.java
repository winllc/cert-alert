package com.winllc.certalert.export;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.font.encoding.GlyphList;
import org.apache.pdfbox.pdmodel.font.encoding.WinAnsiEncoding;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;

/**
 * The hand-written PDF, read back by a real PDF library: it parses, its cross-reference table
 * points at every object, its text comes out as written - wrapped, escaped, and {@code ?} where
 * WinAnsi has no character - and a long table runs onto pages that each repeat its header.
 */
class PdfReportWriterTest {

    private static final Instant CREATED = Instant.parse("2026-12-05T14:22:33Z");

    private static final List<PdfReportWriter.Column> COLUMNS = List.of(
            PdfReportWriter.Column.text("Holder", 1),
            PdfReportWriter.Column.text("Subject DN", 2),
            PdfReportWriter.Column.number("Count", 0.6f));

    @Test
    void aSmallReportParsesWithItsPagesAndProperties() throws Exception {
        byte[] pdf = write(null, writer -> {
            writer.title("Post-quantum readiness report");
            Map<String, String> about = new LinkedHashMap<>();
            about.put("Exported (UTC)", "2026-12-05 14:22:33");
            about.put("By", "alice");
            writer.details(about);
            writer.heading("Certificates");
            writer.startTable(COLUMNS);
            writer.row(List.of("web01", "CN=web01.example.gov,OU=Servers,O=Example,C=US", "3"));
            writer.row(java.util.Arrays.asList("web02", null, "12"));
            writer.endTable();
            writer.note("Every value is as the directory published it.");
        });

        assertThat(new String(pdf, 0, 8, StandardCharsets.ISO_8859_1)).isEqualTo("%PDF-1.4");
        try (PDDocument document = Loader.loadPDF(pdf)) {
            assertThat(document.getNumberOfPages()).isEqualTo(1);
            assertThat(document.getDocumentInformation().getTitle()).isEqualTo("Post-quantum readiness report");
            assertThat(document.getDocumentInformation().getProducer()).isEqualTo("CertAlert");
            assertThat(document.getDocumentInformation().getCreationDate().toInstant()).isEqualTo(CREATED);
            assertThat(document.getPage(0).getMediaBox().getWidth()).isEqualTo(792f);
            assertThat(document.getPage(0).getMediaBox().getHeight()).isEqualTo(612f);
            String text = new PDFTextStripper().getText(document);
            assertThat(text).contains("Post-quantum readiness report", "Exported (UTC)", "alice",
                    "Holder", "Subject DN", "web01", "web02", "12", "Every value is as the directory published it.",
                    "Page 1 of 1");
        }
        // The content is deflated, not written in the clear.
        assertThat(new String(pdf, StandardCharsets.ISO_8859_1)).contains("/FlateDecode").doesNotContain("web02");
    }

    @Test
    void textIsWrappedEscapedAndWhatWinAnsiCannotSayIsAQuestionMark() throws Exception {
        String dn = "CN=a rather long common name for one server,OU=Platform Engineering Services,"
                + "O=Example (Test) Agency,L=Washington,ST=District of Columbia,C=US";
        byte[] pdf = write(null, writer -> {
            // Three equal columns: the DN's is too narrow for it.
            writer.startTable(List.of(PdfReportWriter.Column.text("Holder", 1), PdfReportWriter.Column.text("Subject DN", 1),
                    PdfReportWriter.Column.number("Count", 1)));
            writer.row(List.of("back\\slash (one)", dn, "1"));
            writer.row(List.of("caf\u00e9 \u201cquoted\u201d \u2013 \u20ac5", "\u03a9mega \u4e2d \ud83d\ude00", "2"));
            writer.row(List.of("tab\there\u0007bell", "unbrokenunbrokenunbrokenunbrokenunbrokenunbrokenunbrokenunbrokenunbroken"
                    + "unbrokenunbrokenunbrokenunbrokenunbroken", "3"));
        });
        try (PDDocument document = Loader.loadPDF(pdf)) {
            String text = new PDFTextStripper().getText(document);
            assertThat(text).contains("back\\slash (one)", "O=Example (Test) Agency,", "C=US");
            // The DN broke after its components, not inside them.
            assertThat(text.lines().filter(line -> line.contains("CN=a rather long")).findFirst().orElseThrow())
                    .doesNotContain("Platform Engineering Services");
            assertThat(text).contains("caf\u00e9 \u201cquoted\u201d \u2013 \u20ac5", "?mega ? ?", "tab herebell");
            assertThat(text).doesNotContain("\u0007");
        }
        // Each line no wider than its column, and a DN cut at a comma where it can be.
        List<String> lines = PdfReportWriter.wrap(PdfReportWriter.clean(dn), 200, PdfReportWriter.Font.REGULAR, 7.5f);
        assertThat(lines).hasSizeGreaterThan(2);
        for (String line : lines) {
            assertThat(PdfReportWriter.Font.REGULAR.width(line, 7.5f)).isLessThanOrEqualTo(200f);
        }
        assertThat(lines.subList(0, lines.size() - 1)).allSatisfy(line -> assertThat(line).endsWith(","));
        assertThat(String.join("", lines)).isEqualTo(dn);
        // A component longer than the line is cut at its spaces.
        List<String> narrow = PdfReportWriter.wrap(PdfReportWriter.clean(dn), 100, PdfReportWriter.Font.REGULAR, 7.5f);
        assertThat(narrow.getFirst()).isEqualTo("CN=a rather long common");
        assertThat(String.join(" ", narrow).replace(", ", ",")).isEqualTo(dn);
        // A word wider than the line is cut anywhere, and nothing is lost.
        List<String> word = PdfReportWriter.wrap("x".repeat(200), 50, PdfReportWriter.Font.REGULAR, 7.5f);
        assertThat(word).hasSizeGreaterThan(1);
        assertThat(String.join("", word)).isEqualTo("x".repeat(200));
        assertThat(PdfReportWriter.wrap("", 50, PdfReportWriter.Font.REGULAR, 7.5f)).isEmpty();
        // The escapes: a string can neither end early nor carry an operator.
        assertThat(new String(PdfReportWriter.literal("a(b)c\\d"), StandardCharsets.ISO_8859_1)).isEqualTo("a\\(b\\)c\\\\d");
        assertThat(new String(PdfReportWriter.literal("\u00e9\u20ac"), StandardCharsets.ISO_8859_1)).isEqualTo("\\351\\200");
        assertThat(PdfReportWriter.clean("a\u0000b\u001bc\u0085d\re")).isEqualTo("abcd e");
    }

    @Test
    void theCrossReferenceTablePointsAtEveryObject() throws Exception {
        byte[] pdf = write("UNCLASSIFIED", writer -> {
            writer.title("Cross-reference");
            writer.startTable(COLUMNS);
            for (int i = 0; i < 120; i++) {
                writer.row(List.of("holder-" + i, "CN=host" + i + ".example.gov", String.valueOf(i)));
            }
        });
        String file = new String(pdf, StandardCharsets.ISO_8859_1);
        assertThat(file).endsWith("%%EOF\n");
        Matcher start = Pattern.compile("startxref\n(\\d+)\n%%EOF\n$").matcher(file);
        assertThat(start.find()).isTrue();
        int xref = Integer.parseInt(start.group(1));
        assertThat(file.substring(xref)).startsWith("xref\n0 ");
        String[] lines = file.substring(xref).split("\n");
        int size = Integer.parseInt(lines[1].split(" ")[1]);
        assertThat(lines[2]).isEqualTo("0000000000 65535 f ");
        for (int n = 1; n < size; n++) {
            String entry = lines[2 + n];
            // Every entry is exactly twenty bytes, the line end included.
            assertThat(entry.length() + 1).isEqualTo(20);
            assertThat(entry).endsWith(" 00000 n ");
            int offset = Integer.parseInt(entry.substring(0, 10));
            assertThat(file.substring(offset)).as("object %d", n).startsWith(n + " 0 obj\n");
        }
        assertThat(file).contains("trailer\n<< /Size " + size + " /Root 1 0 R /Info 7 0 R >>");
        try (PDDocument document = Loader.loadPDF(pdf)) {
            assertThat(document.getNumberOfPages()).isGreaterThan(1);
        }
    }

    @Test
    void aLongTableRunsOntoPagesThatEachRepeatItsHeaderAndKeepEachRowWhole() throws Exception {
        int rows = 400;
        byte[] pdf = write("UNCLASSIFIED//FOR OFFICIAL USE ONLY", writer -> {
            writer.title("Many rows");
            writer.startTable(COLUMNS);
            for (int i = 0; i < rows; i++) {
                // Every third row wraps to three lines, so rows are of different heights.
                String subject = i % 3 == 0
                        ? "CN=row-" + i + " with a name long enough to wrap,OU=Some Organisational Unit,O=Example Agency,C=US"
                        : "CN=row-" + i;
                writer.row(List.of("holder-" + i, subject, String.valueOf(i)));
            }
        });
        try (PDDocument document = Loader.loadPDF(pdf)) {
            int pages = document.getNumberOfPages();
            assertThat(pages).isGreaterThan(3);
            List<String> texts = new ArrayList<>();
            for (int p = 1; p <= pages; p++) {
                PDFTextStripper stripper = new PDFTextStripper();
                stripper.setStartPage(p);
                stripper.setEndPage(p);
                String text = stripper.getText(document);
                texts.add(text);
                assertThat(text).as("page %d", p).contains("Holder", "Subject DN", "Count", "Page " + p + " of " + pages);
                // The marking at the head and the foot of every page.
                assertThat(text.split(Pattern.quote("UNCLASSIFIED//FOR OFFICIAL USE ONLY"), -1)).as("page %d", p).hasSize(3);
            }
            for (int i = 0; i < rows; i++) {
                String holder = "holder-" + i + " ";
                List<String> on = texts.stream().filter(text -> text.contains(holder)).toList();
                assertThat(on).as("row %d", i).hasSize(1);
                if (i % 3 == 0) {
                    // All of a wrapped row is on the page its first line is on.
                    assertThat(on.getFirst()).as("row %d", i).contains("CN=row-" + i + " with a name", "O=Example Agency,C=US");
                }
            }
        }
    }

    @Test
    void aRowTallerThanAPageIsTheOnlyOneSplit() throws Exception {
        String huge = String.join(" ", java.util.Collections.nCopies(3000, "word"));
        byte[] pdf = write(null, writer -> {
            writer.startTable(COLUMNS);
            writer.row(List.of("before", "short", "1"));
            writer.row(List.of("huge", huge, "2"));
            writer.row(List.of("after", "short", "3"));
        });
        try (PDDocument document = Loader.loadPDF(pdf)) {
            assertThat(document.getNumberOfPages()).isGreaterThan(1);
            String text = new PDFTextStripper().getText(document);
            assertThat(text.split("word", -1)).hasSize(3001);
            assertThat(text).contains("before", "after");
        }
    }

    @Test
    void anEmptyReportIsStillOnePage() throws Exception {
        byte[] pdf = write(null, writer -> {});
        try (PDDocument document = Loader.loadPDF(pdf)) {
            assertThat(document.getNumberOfPages()).isEqualTo(1);
            assertThat(new PDFTextStripper().getText(document)).contains("Page 1 of 1");
        }
    }

    /** The widths are Adobe's, and the encoding is WinAnsi, as PDFBox has them. */
    @Test
    void theMetricsAndTheEncodingAreTheStandardOnes() throws IOException {
        PDType1Font helvetica = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
        PDType1Font bold = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
        GlyphList glyphs = GlyphList.getAdobeGlyphList();
        int checked = 0;
        for (int code = 32; code <= 255; code++) {
            String name = WinAnsiEncoding.INSTANCE.getName(code);
            String unicode = glyphs.toUnicode(name);
            if (code == 0x7F || (code >= 0x80 && code <= 0x9F && "bullet".equals(name) && code != 0x95)) {
                assertThat(PdfReportWriter.winAnsi((char) code)).as("unused code %x", code).isEqualTo(-1);
                continue;
            }
            assertThat(unicode).as("code %x", code).hasSize(1);
            char c = unicode.charAt(0);
            if (code == 0xA0) {
                // No-break space: written as a space.
                assertThat(PdfReportWriter.clean(unicode)).isEqualTo(" ");
                continue;
            }
            assertThat(PdfReportWriter.winAnsi(c)).as("code %x (%s)", code, name).isEqualTo(code);
            assertThat(PdfReportWriter.Font.REGULAR.width(c)).as("Helvetica %s", name)
                    .isEqualTo(Math.round(helvetica.getWidth(code == 0xAD ? 0x2D : code)));
            assertThat(PdfReportWriter.Font.BOLD.width(c)).as("Helvetica-Bold %s", name)
                    .isEqualTo(Math.round(bold.getWidth(code == 0xAD ? 0x2D : code)));
            checked++;
        }
        assertThat(checked).isGreaterThan(210);
    }

    private interface Body {
        void write(PdfReportWriter writer) throws IOException;
    }

    private static byte[] write(String marking, Body body) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (PdfReportWriter writer = new PdfReportWriter(out, "Post-quantum readiness report", marking, CREATED)) {
            body.write(writer);
        }
        return out.toByteArray();
    }
}
