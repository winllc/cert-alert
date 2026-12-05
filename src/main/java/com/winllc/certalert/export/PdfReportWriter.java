package com.winllc.certalert.export;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

/**
 * A PDF report - a title, headed sections of text, label and value details, and tables -
 * written as it goes, on landscape US Letter.
 *
 * <p>Written directly rather than through a PDF library, for the reasons {@link XlsxTableWriter}
 * is: what is needed here is text and ruled tables in one typeface, and the libraries that do
 * the general case bring a dependency tree - and a CVE history - this does not need. It is
 * PDF 1.4 with the two standard fonts every reader has, Helvetica and Helvetica-Bold, in
 * WinAnsiEncoding, so no font is embedded; their AFM glyph widths are below, so text can be
 * measured and wrapped.
 *
 * <p><b>Text is WinAnsi (Windows-1252)</b>: ASCII, Latin-1 and the handful of extras that
 * encoding carries (curly quotes, dashes, the euro sign, Š, Ž, Œ and so on). A character it
 * cannot encode - Greek, Cyrillic, CJK, emoji - is written as {@code ?}. Tabs and line breaks
 * become spaces, other control characters are dropped, and {@code (}, {@code )} and
 * {@code \} are escaped, so no text can end a string early or reach the content stream as an
 * operator.
 *
 * <p>A table's cell that is too wide for its column wraps between a distinguished name's
 * components ({@code ,}, {@code ;}, {@code +}) where it can, otherwise at a space or after a
 * {@code /} or {@code -}, and at any character as a last resort. Its header row is shaded and repeats on every page
 * the table runs onto, and a row is never split across pages unless it is taller than a whole
 * page on its own.
 *
 * <p>Pages are streamed: each page's content is deflated (FlateDecode) and written as soon as
 * the page is full, so only the page's object number is kept, and memory stays flat however
 * many rows there are. The footer's "Page n of m" draws the m from a form XObject every page
 * shares, written last, once the total is known. A classification marking, where one is
 * configured, is centred in every page's header and footer.
 */
public final class PdfReportWriter implements Closeable {

    /** A PDF's media type. */
    public static final String CONTENT_TYPE = "application/pdf";

    /** One column of a table: its heading, its share of the width, and whether it is a number (set right). */
    public record Column(String name, float weight, boolean numeric) {

        public static Column text(String name, float weight) {
            return new Column(name, weight, false);
        }

        public static Column number(String name, float weight) {
            return new Column(name, weight, true);
        }
    }

    // Landscape US Letter, in points, with half-inch margins.
    static final float PAGE_WIDTH = 792;
    static final float PAGE_HEIGHT = 612;
    private static final float MARGIN = 36;
    private static final float CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN;
    private static final float CONTENT_TOP = PAGE_HEIGHT - 44;
    private static final float CONTENT_BOTTOM = 50;
    private static final float HEADER_BASELINE = PAGE_HEIGHT - 26;
    private static final float FOOTER_MARKING_BASELINE = 34;
    private static final float FOOTER_BASELINE = 22;

    private static final float TITLE_SIZE = 18;
    private static final float HEADING_SIZE = 12;
    private static final float BODY_SIZE = 9;
    private static final float BODY_LEADING = 12;
    private static final float TABLE_SIZE = 7.5f;
    private static final float TABLE_LEADING = 9;
    private static final float CELL_PAD_X = 3;
    private static final float CELL_PAD_Y = 3;
    private static final float FOOTER_SIZE = 7.5f;
    private static final float MARKING_SIZE = 8;

    // Objects whose numbers are known before the pages: written at the end, when the pages are.
    private static final int CATALOG = 1;
    private static final int PAGES = 2;
    private static final int FONT_REGULAR = 3;
    private static final int FONT_BOLD = 4;
    private static final int TOTAL_PAGES = 5;
    private static final int RESOURCES = 6;
    private static final int INFO = 7;

    private static final DateTimeFormatter PDF_DATE =
            DateTimeFormatter.ofPattern("'D:'yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter FOOTER_DATE =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);

    private final Counting out;
    private final String title;
    private final String marking;
    private final Instant created;
    private final String footer;
    private long[] offsets = new long[64];
    private int nextObject = INFO + 1;
    private int[] pageObjects = new int[64];
    private int pageCount;

    /** The page being drawn, or null between pages. */
    private ByteArrayOutputStream page;
    private float y;

    /** The table being drawn, or null. */
    private Table table;
    private boolean closed;

    /**
     * @param title the document's title, in its properties and every page's footer
     * @param marking the classification marking, or null for none
     * @param created when it was made, in its properties and every page's footer
     */
    public PdfReportWriter(OutputStream out, String title, String marking, Instant created) throws IOException {
        this.out = new Counting(new BufferedOutputStream(out, 64 * 1024));
        this.title = clean(title);
        this.marking = marking == null || marking.isBlank() ? null : clean(marking.strip());
        this.created = created;
        this.footer = this.title + "  |  " + FOOTER_DATE.format(created);
        // The binary comment tells a transfer that this is not text.
        this.out.write("%PDF-1.4\n%\u00e2\u00e3\u00cf\u00d3\n".getBytes(StandardCharsets.ISO_8859_1));
    }

    // -------------------------------------------------------------------------------------
    // What a report is made of
    // -------------------------------------------------------------------------------------

    /** The report's title, large and bold. */
    public void title(String text) throws IOException {
        endTable();
        List<String> lines = wrap(clean(text), CONTENT_WIDTH, Font.BOLD, TITLE_SIZE);
        room(lines.size() * TITLE_SIZE * 1.25f);
        for (String line : lines) {
            y -= TITLE_SIZE;
            text(Font.BOLD, TITLE_SIZE, MARGIN, y, line);
            y -= TITLE_SIZE * 0.25f;
        }
        y -= 6;
    }

    /** A section's heading, kept with what follows it. */
    public void heading(String text) throws IOException {
        endTable();
        List<String> lines = wrap(clean(text), CONTENT_WIDTH, Font.BOLD, HEADING_SIZE);
        ensurePage();
        if (y < CONTENT_TOP) {
            y -= 10;
        }
        // Never the last thing on a page: a heading and a few lines of what it heads, or a new page.
        room(lines.size() * HEADING_SIZE * 1.3f + 4 + 3 * BODY_LEADING);
        for (String line : lines) {
            y -= HEADING_SIZE;
            text(Font.BOLD, HEADING_SIZE, MARGIN, y, line);
            y -= HEADING_SIZE * 0.3f;
        }
        y -= 4;
    }

    /** A paragraph of body text, wrapped to the page. */
    public void paragraph(String text) throws IOException {
        paragraph(text, false);
    }

    /** A paragraph in grey: an explanation rather than a finding. */
    public void note(String text) throws IOException {
        paragraph(text, true);
    }

    private void paragraph(String text, boolean quiet) throws IOException {
        endTable();
        for (String line : wrap(clean(text), CONTENT_WIDTH, Font.REGULAR, BODY_SIZE)) {
            room(BODY_LEADING);
            y -= BODY_LEADING;
            if (quiet) {
                op("0.35 g\n");
            }
            text(Font.REGULAR, BODY_SIZE, MARGIN, y + 3, line);
            if (quiet) {
                op("0 g\n");
            }
        }
        y -= 4;
    }

    /** Label and value pairs, the labels bold in a column of their own and the values wrapped beside them. */
    public void details(Map<String, String> details) throws IOException {
        endTable();
        float labels = 0;
        for (String label : details.keySet()) {
            labels = Math.max(labels, Font.BOLD.width(clean(label), BODY_SIZE));
        }
        labels = Math.min(labels + 12, CONTENT_WIDTH / 3);
        for (Map.Entry<String, String> entry : details.entrySet()) {
            List<String> label = wrap(clean(entry.getKey()), labels - 12, Font.BOLD, BODY_SIZE);
            List<String> value = wrap(clean(entry.getValue()), CONTENT_WIDTH - labels, Font.REGULAR, BODY_SIZE);
            int lines = Math.max(1, Math.max(label.size(), value.size()));
            room(lines * BODY_LEADING);
            for (int i = 0; i < lines; i++) {
                y -= BODY_LEADING;
                if (i < label.size()) {
                    text(Font.BOLD, BODY_SIZE, MARGIN, y + 3, label.get(i));
                }
                if (i < value.size()) {
                    text(Font.REGULAR, BODY_SIZE, MARGIN + labels, y + 3, value.get(i));
                }
            }
        }
        y -= 4;
    }

    /** Starts a table: its header is drawn now, and again at the top of every page it runs onto. */
    public void startTable(List<Column> columns) throws IOException {
        endTable();
        Table started = new Table(columns);
        // The header and at least one row, or a new page.
        room(started.headerHeight + TABLE_LEADING + 2 * CELL_PAD_Y);
        table = started;
        drawTableHeader();
    }

    /** One row of the table: a cell per column, null for an empty one. */
    public void row(List<String> cells) throws IOException {
        if (table == null) {
            throw new IllegalStateException("No table started");
        }
        List<List<String>> lines = new ArrayList<>(table.columns.size());
        int height = 1;
        for (int i = 0; i < table.columns.size(); i++) {
            String cell = i < cells.size() ? cells.get(i) : null;
            List<String> wrapped = cell == null ? List.of()
                    : wrap(clean(cell), table.widths[i] - 2 * CELL_PAD_X, Font.REGULAR, TABLE_SIZE);
            lines.add(wrapped);
            height = Math.max(height, wrapped.size());
        }
        // A page below the repeated header holds this many lines of one row.
        int perPage = (int) ((CONTENT_TOP - table.headerHeight - CONTENT_BOTTOM - 2 * CELL_PAD_Y) / TABLE_LEADING);
        int from = 0;
        while (from < height) {
            int fits = (int) ((y - CONTENT_BOTTOM - 2 * CELL_PAD_Y) / TABLE_LEADING);
            int left = height - from;
            if (fits >= left) {
                drawRow(lines, from, height);
                break;
            }
            // Whole rows move to the next page; only a row taller than a page is cut, here.
            if ((left <= perPage && !table.atTopOfPage) || fits <= 0) {
                newPage();
                continue;
            }
            drawRow(lines, from, from + fits);
            from += fits;
            newPage();
        }
        table.rows++;
    }

    /** Ends the table being drawn, if one is. */
    public void endTable() {
        if (table != null) {
            table = null;
            y -= 8;
        }
    }

    /** How many pages there are so far, the one being drawn included. */
    public int pages() {
        return pageCount + (page != null ? 1 : 0);
    }

    /** Finishes the document: the last page, the shared objects, the cross-reference table. Nothing may be written after. */
    @Override
    public void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        table = null;
        ensurePage();
        finishPage();

        // The total, drawn by every page's footer.
        stream(TOTAL_PAGES, "/Type /XObject /Subtype /Form /BBox [0 -4 120 12] /Resources << /Font << /F1 "
                + FONT_REGULAR + " 0 R >> >>",
                ascii("BT /F1 " + number(FOOTER_SIZE) + " Tf 0 0 Td (" + pageCount + ") Tj ET\n"));
        font(FONT_REGULAR, Font.REGULAR);
        font(FONT_BOLD, Font.BOLD);
        object(RESOURCES, "<< /Font << /F1 " + FONT_REGULAR + " 0 R /F2 " + FONT_BOLD + " 0 R >> /XObject << /Tot "
                + TOTAL_PAGES + " 0 R >> >>");
        StringBuilder kids = new StringBuilder("<< /Type /Pages /Count ").append(pageCount).append(" /Kids [");
        for (int i = 0; i < pageCount; i++) {
            kids.append(i % 10 == 0 ? "\n" : " ").append(pageObjects[i]).append(" 0 R");
        }
        object(PAGES, kids.append("\n] >>").toString());
        object(CATALOG, "<< /Type /Catalog /Pages " + PAGES + " 0 R /Lang (en)"
                + " /ViewerPreferences << /DisplayDocTitle true >> >>");
        object(INFO, "<< /Title " + textString(title) + " /Producer (CertAlert) /Creator (CertAlert)"
                + " /CreationDate (" + PDF_DATE.format(created) + ") >>");

        long xref = out.count;
        StringBuilder xrefTable = new StringBuilder("xref\n0 ").append(nextObject).append("\n0000000000 65535 f \n");
        for (int n = 1; n < nextObject; n++) {
            if (offsets[n] == 0) {
                throw new IllegalStateException("Object " + n + " was never written");
            }
            xrefTable.append(String.format("%010d 00000 n \n", offsets[n]));
        }
        xrefTable.append("trailer\n<< /Size ").append(nextObject).append(" /Root ").append(CATALOG).append(" 0 R /Info ")
                .append(INFO).append(" 0 R >>\nstartxref\n").append(xref).append("\n%%EOF\n");
        out.write(ascii(xrefTable.toString()));
        out.flush();
    }

    // -------------------------------------------------------------------------------------
    // Pages
    // -------------------------------------------------------------------------------------

    /** Room for {@code height} more points on this page, or a new page. */
    private void room(float height) throws IOException {
        ensurePage();
        if (y - height < CONTENT_BOTTOM && y < CONTENT_TOP) {
            newPage();
        }
    }

    private void ensurePage() throws IOException {
        if (page == null) {
            startPage();
        }
    }

    private void newPage() throws IOException {
        finishPage();
        startPage();
    }

    private void startPage() throws IOException {
        page = new ByteArrayOutputStream(16 * 1024);
        int number = pageCount + 1;
        if (marking != null) {
            op("0 g\n");
            centred(Font.BOLD, MARKING_SIZE, HEADER_BASELINE, marking);
            centred(Font.BOLD, MARKING_SIZE, FOOTER_MARKING_BASELINE, marking);
        }
        op("0.35 g\n");
        String prefix = "Page " + number + " of ";
        text(Font.REGULAR, FOOTER_SIZE, MARGIN, FOOTER_BASELINE, prefix);
        op("q 1 0 0 1 " + number(MARGIN + Font.REGULAR.width(prefix, FOOTER_SIZE)) + " " + number(FOOTER_BASELINE)
                + " cm /Tot Do Q\n");
        String right = fit(footer, CONTENT_WIDTH / 2, FOOTER_SIZE);
        text(Font.REGULAR, FOOTER_SIZE, PAGE_WIDTH - MARGIN - Font.REGULAR.width(right, FOOTER_SIZE), FOOTER_BASELINE, right);
        op("0 g\n");
        y = CONTENT_TOP;
        if (table != null) {
            drawTableHeader();
        }
    }

    private void finishPage() throws IOException {
        if (page == null) {
            return;
        }
        int contents = nextObject++;
        int pageObject = nextObject++;
        stream(contents, "", page.toByteArray());
        object(pageObject, "<< /Type /Page /Parent " + PAGES + " 0 R /MediaBox [0 0 " + number(PAGE_WIDTH) + " "
                + number(PAGE_HEIGHT) + "] /Resources " + RESOURCES + " 0 R /Contents " + contents + " 0 R >>");
        if (pageCount == pageObjects.length) {
            pageObjects = Arrays.copyOf(pageObjects, pageCount * 2);
        }
        pageObjects[pageCount++] = pageObject;
        page = null;
    }

    // -------------------------------------------------------------------------------------
    // Tables
    // -------------------------------------------------------------------------------------

    private static final class Table {
        final List<Column> columns;
        final float[] widths;
        final List<List<String>> header = new ArrayList<>();
        final float headerHeight;
        boolean atTopOfPage;
        long rows;

        Table(List<Column> columns) {
            this.columns = List.copyOf(columns);
            this.widths = new float[columns.size()];
            float total = 0;
            for (Column column : columns) {
                total += column.weight();
            }
            int lines = 1;
            for (int i = 0; i < columns.size(); i++) {
                widths[i] = CONTENT_WIDTH * columns.get(i).weight() / total;
                List<String> wrapped = wrap(clean(columns.get(i).name()), widths[i] - 2 * CELL_PAD_X, Font.BOLD, TABLE_SIZE);
                header.add(wrapped);
                lines = Math.max(lines, wrapped.size());
            }
            this.headerHeight = lines * TABLE_LEADING + 2 * CELL_PAD_Y;
        }
    }

    private void drawTableHeader() throws IOException {
        float top = y;
        // Shaded lightly, so it reads as a header in print and on screen without colour.
        op("0.9 g " + number(MARGIN) + " " + number(top - table.headerHeight) + " " + number(CONTENT_WIDTH) + " "
                + number(table.headerHeight) + " re f 0 g\n");
        float x = MARGIN;
        for (int i = 0; i < table.columns.size(); i++) {
            List<String> lines = table.header.get(i);
            for (int l = 0; l < lines.size(); l++) {
                cell(Font.BOLD, x, table.widths[i], top - CELL_PAD_Y - (l + 1) * TABLE_LEADING, lines.get(l),
                        table.columns.get(i).numeric());
            }
            x += table.widths[i];
        }
        y = top - table.headerHeight;
        rule(y, 0.6f, "0.55");
        table.atTopOfPage = true;
    }

    private void drawRow(List<List<String>> lines, int from, int to) throws IOException {
        float top = y;
        float x = MARGIN;
        for (int i = 0; i < table.columns.size(); i++) {
            List<String> cell = lines.get(i);
            for (int l = from; l < Math.min(to, cell.size()); l++) {
                cell(Font.REGULAR, x, table.widths[i], top - CELL_PAD_Y - (l - from + 1) * TABLE_LEADING, cell.get(l),
                        table.columns.get(i).numeric());
            }
            x += table.widths[i];
        }
        y = top - (to - from) * TABLE_LEADING - 2 * CELL_PAD_Y;
        rule(y, 0.4f, "0.8");
        table.atTopOfPage = false;
    }

    /** One line of a cell, its baseline a little above the line's foot. */
    private void cell(Font font, float x, float width, float foot, String line, boolean numeric) throws IOException {
        float left = numeric ? x + width - CELL_PAD_X - font.width(line, TABLE_SIZE) : x + CELL_PAD_X;
        text(font, TABLE_SIZE, left, foot + 2, line);
    }

    private void rule(float at, float width, String grey) throws IOException {
        op(grey + " G " + number(width) + " w " + number(MARGIN) + " " + number(at) + " m " + number(MARGIN + CONTENT_WIDTH)
                + " " + number(at) + " l S 0 G\n");
    }

    // -------------------------------------------------------------------------------------
    // Text
    // -------------------------------------------------------------------------------------

    private void centred(Font font, float size, float baseline, String text) throws IOException {
        // A marking longer than the page is set smaller until it fits, and never below 5pt.
        float width = font.width(text, size);
        while (width > CONTENT_WIDTH && size > 5) {
            size -= 0.5f;
            width = font.width(text, size);
        }
        String shown = fit(text, CONTENT_WIDTH, size, font);
        text(font, size, (PAGE_WIDTH - font.width(shown, size)) / 2, baseline, shown);
    }

    private static String fit(String text, float width, float size) {
        return fit(text, width, size, Font.REGULAR);
    }

    /** As much of the text as fits, ending in an ellipsis where it was cut. */
    private static String fit(String text, float width, float size, Font font) {
        if (font.width(text, size) <= width) {
            return text;
        }
        String ellipsis = "\u2026";
        int end = text.length();
        while (end > 0 && font.width(text.substring(0, end) + ellipsis, size) > width) {
            end--;
        }
        return text.substring(0, end) + ellipsis;
    }

    private void text(Font font, float size, float x, float baseline, String text) throws IOException {
        if (text.isEmpty()) {
            return;
        }
        op("BT /" + font.resource + " " + number(size) + " Tf " + number(x) + " " + number(baseline) + " Td (");
        page.write(literal(text));
        op(") Tj ET\n");
    }

    private void op(String operators) {
        page.writeBytes(ascii(operators));
    }

    /**
     * Wraps text, already {@linkplain #clean cleaned}, to lines no wider than {@code width}:
     * at a space, after a separator, or - a word wider than the line - at any character.
     * Empty text is no lines.
     */
    static List<String> wrap(String text, float width, Font font, float size) {
        List<String> lines = new ArrayList<>();
        int length = text.length();
        int start = 0;
        while (start < length && text.charAt(start) == ' ') {
            start++;
        }
        float scale = size / 1000f;
        while (start < length) {
            float used = 0;
            int lastBreak = -1;
            int lastComponent = -1;
            float componentAt = 0;
            int i = start;
            int cut = length;
            while (i < length) {
                char c = text.charAt(i);
                float w = font.width(c) * scale;
                if (used + w > width && i > start) {
                    // A DN reads best cut between its components, so the last one ends the line
                    // if it is past the line's middle; otherwise the last space or separator.
                    cut = lastComponent > start && componentAt >= width / 2 ? lastComponent
                            : c == ' ' ? i : lastBreak > start ? lastBreak : i;
                    break;
                }
                used += w;
                i++;
                if (c == ' ' || BREAK_AFTER.indexOf(c) >= 0) {
                    lastBreak = i;
                }
                if (COMPONENT_SEPARATORS.indexOf(c) >= 0) {
                    lastComponent = i;
                    componentAt = used;
                }
            }
            lines.add(stripTrailing(text.substring(start, cut)));
            start = cut;
            while (start < length && text.charAt(start) == ' ') {
                start++;
            }
        }
        return lines;
    }

    /** Where a line may end other than at a space: after a DN's separators, a slash or a hyphen. */
    private static final String BREAK_AFTER = ",;+/-";

    /** What separates a DN's components (RFC 4514's comma and plus, and the older semicolon). */
    private static final String COMPONENT_SEPARATORS = ",;+";

    private static String stripTrailing(String line) {
        int end = line.length();
        while (end > 0 && line.charAt(end - 1) == ' ') {
            end--;
        }
        return line.substring(0, end);
    }

    /**
     * Text as this writer can set it: tabs and line breaks as spaces, other control characters
     * gone, and every character WinAnsi cannot encode as {@code ?}.
     */
    static String clean(String text) {
        if (text == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\t' || cp == '\n' || cp == '\r') {
                out.append(' ');
            } else if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                continue;
            } else if (cp == 0xA0) {
                out.append(' ');
            } else if (cp < 0x10000 && winAnsi((char) cp) >= 0) {
                out.append((char) cp);
            } else {
                out.append('?');
            }
        }
        return out.toString();
    }

    /** A PDF string literal's bytes, WinAnsi, with {@code ( ) \} escaped and anything outside printable ASCII in octal. */
    static byte[] literal(String cleaned) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(cleaned.length() + 8);
        for (int i = 0; i < cleaned.length(); i++) {
            int code = winAnsi(cleaned.charAt(i));
            if (code < 0) {
                code = '?';
            }
            if (code == '(' || code == ')' || code == '\\') {
                bytes.write('\\');
                bytes.write(code);
            } else if (code < 0x20 || code > 0x7E) {
                bytes.write('\\');
                bytes.write('0' + ((code >> 6) & 7));
                bytes.write('0' + ((code >> 3) & 7));
                bytes.write('0' + (code & 7));
            } else {
                bytes.write(code);
            }
        }
        return bytes.toByteArray();
    }

    /** The character's WinAnsi code, or -1 where it has none. */
    static int winAnsi(char c) {
        if ((c >= 0x20 && c <= 0x7E) || (c >= 0xA0 && c <= 0xFF)) {
            return c;
        }
        for (int i = 0; i < WIN_ANSI_EXTRAS.length; i++) {
            if (WIN_ANSI_EXTRAS[i] == c) {
                return 0x80 + i;
            }
        }
        return -1;
    }

    /** What WinAnsi puts at 0x80-0x9F, which is not Latin-1's; 0 where the code is unused. */
    private static final char[] WIN_ANSI_EXTRAS = {
        '\u20ac', 0, '\u201a', '\u0192', '\u201e', '\u2026', '\u2020', '\u2021',
        '\u02c6', '\u2030', '\u0160', '\u2039', '\u0152', 0, '\u017d', 0,
        0, '\u2018', '\u2019', '\u201c', '\u201d', '\u2022', '\u2013', '\u2014',
        '\u02dc', '\u2122', '\u0161', '\u203a', '\u0153', 0, '\u017e', '\u0178'
    };

    /** A document-information string: literal where it is printable ASCII, otherwise UTF-16 with a byte-order mark. */
    private static String textString(String value) {
        boolean ascii = value.chars().allMatch(c -> c >= 0x20 && c <= 0x7E);
        if (ascii) {
            return "(" + new String(literal(value), StandardCharsets.ISO_8859_1) + ")";
        }
        StringBuilder hex = new StringBuilder("<FEFF");
        for (byte b : value.getBytes(StandardCharsets.UTF_16BE)) {
            hex.append(String.format("%02X", b & 0xFF));
        }
        return hex.append('>').toString();
    }

    // -------------------------------------------------------------------------------------
    // Objects
    // -------------------------------------------------------------------------------------

    private void object(int number, String body) throws IOException {
        begin(number);
        out.write(ascii(body));
        out.write(ascii("\nendobj\n"));
    }

    /** A deflated stream object; {@code dictionary} is what goes in its dictionary besides the length and filter. */
    private void stream(int number, String dictionary, byte[] content) throws IOException {
        byte[] deflated = deflate(content);
        begin(number);
        out.write(ascii("<< " + (dictionary.isEmpty() ? "" : dictionary + " ") + "/Length " + deflated.length
                + " /Filter /FlateDecode >>\nstream\n"));
        out.write(deflated);
        out.write(ascii("\nendstream\nendobj\n"));
    }

    private void font(int number, Font font) throws IOException {
        StringBuilder widths = new StringBuilder();
        for (int i = 0; i < font.widths.length; i++) {
            widths.append(i % 16 == 0 ? "\n" : " ").append(font.widths[i]);
        }
        object(number, "<< /Type /Font /Subtype /Type1 /BaseFont /" + font.baseFont
                + " /Encoding /WinAnsiEncoding /FirstChar 32 /LastChar 255 /Widths [" + widths + "\n] >>");
    }

    private void begin(int number) throws IOException {
        if (number >= offsets.length) {
            offsets = Arrays.copyOf(offsets, Math.max(offsets.length * 2, number + 1));
        }
        offsets[number] = out.count;
        out.write(ascii(number + " 0 obj\n"));
    }

    private static byte[] deflate(byte[] content) throws IOException {
        Deflater deflater = new Deflater(Deflater.DEFAULT_COMPRESSION);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(Math.max(64, content.length / 3));
        try (DeflaterOutputStream stream = new DeflaterOutputStream(bytes, deflater)) {
            stream.write(content);
        } finally {
            deflater.end();
        }
        return bytes.toByteArray();
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** A number for a content stream: at most two decimals, no exponent, no trailing zeros. */
    static String number(float value) {
        long hundredths = Math.round(value * 100.0);
        StringBuilder text = new StringBuilder();
        if (hundredths < 0) {
            text.append('-');
            hundredths = -hundredths;
        }
        text.append(hundredths / 100);
        long fraction = hundredths % 100;
        if (fraction != 0) {
            text.append('.').append(fraction / 10);
            if (fraction % 10 != 0) {
                text.append(fraction % 10);
            }
        }
        return text.toString();
    }

    /** The output, counting what has been written so the cross-reference table can say where each object starts. */
    private static final class Counting extends OutputStream {
        private final OutputStream out;
        long count;

        Counting(OutputStream out) {
            this.out = out;
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            count++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            count += len;
        }

        @Override
        public void flush() throws IOException {
            out.flush();
        }
    }

    // -------------------------------------------------------------------------------------
    // The fonts
    // -------------------------------------------------------------------------------------

    /**
     * The two standard fonts, with their glyph widths (thousandths of the type size) for WinAnsi
     * codes 32 to 255, from Adobe's Helvetica and Helvetica-Bold AFM files. The codes WinAnsi
     * leaves unused (0x7F, 0x81, 0x8D, 0x8F, 0x90, 0x9D) are given the bullet's width, as
     * readers show them; nothing here writes them.
     */
    enum Font {
        REGULAR("F1", "Helvetica", new short[] {
            278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
            556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
            1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
            667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
            333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
            556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 350,
            556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350,
            350, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667,
            278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333,
            400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611,
            667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278,
            722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
            556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278,
            556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500
        }),
        BOLD("F2", "Helvetica-Bold", new short[] {
            278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
            556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
            975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
            667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
            333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
            611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, 350,
            556, 350, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350,
            350, 278, 278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 350, 500, 667,
            278, 333, 556, 556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333,
            400, 584, 333, 333, 333, 611, 556, 278, 333, 333, 365, 556, 834, 834, 834, 611,
            722, 722, 722, 722, 722, 722, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278,
            722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
            556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278, 278,
            611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556
        });

        final String resource;
        final String baseFont;
        final short[] widths;

        Font(String resource, String baseFont, short[] widths) {
            this.resource = resource;
            this.baseFont = baseFont;
            this.widths = widths;
        }

        /** A character's width in thousandths of the type size; a character WinAnsi lacks is measured as {@code ?}. */
        int width(char c) {
            int code = winAnsi(c);
            return widths[(code < 0 ? '?' : code) - 32];
        }

        float width(String text, float size) {
            int total = 0;
            for (int i = 0; i < text.length(); i++) {
                total += width(text.charAt(i));
            }
            return total * size / 1000f;
        }
    }
}
