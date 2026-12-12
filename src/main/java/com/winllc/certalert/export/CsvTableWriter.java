package com.winllc.certalert.export;

import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * RFC 4180 CSV, UTF-8 with a byte-order mark (without one, Excel reads UTF-8 as the local
 * code page), CRLF line ends, instants in ISO-8601 UTC.
 */
public final class CsvTableWriter implements TableWriter {

    private final Writer out;

    public CsvTableWriter(OutputStream stream) throws IOException {
        this.out = new OutputStreamWriter(stream, StandardCharsets.UTF_8);
        out.write('﻿');
    }

    @Override
    public void header(List<String> columns) throws IOException {
        line(columns.stream().map(TableWriter::text).toList());
    }

    @Override
    public void row(List<Cell> cells) throws IOException {
        line(cells);
    }

    private void line(List<Cell> cells) throws IOException {
        StringBuilder line = new StringBuilder();
        for (int i = 0; i < cells.size(); i++) {
            if (i > 0) {
                line.append(',');
            }
            line.append(format(cells.get(i)));
        }
        line.append("\r\n");
        out.write(line.toString());
    }

    static String format(Cell cell) {
        if (cell == null) {
            return "";
        }
        return switch (cell) {
            case Text text -> text(text.value());
            case Number number -> quoted(number.value().toString());
            case Time time -> quoted(time.value().toString());
        };
    }

    /**
     * Text as one CSV field: neutralised as {@link TableWriter#neutralise} says, then quoted
     * as RFC 4180 says.
     *
     * <p>A comma is not the only separator a spreadsheet splits at. Excel where the list
     * separator is {@code ;} - much of Europe - opens a CSV by splitting each line at
     * {@code ;}, and only a quote at the very start of a field means anything to it there.
     * So a directory value such as {@code x;=HYPERLINK(...)} became a cell of its own
     * starting with {@code =}, which a check on the start of the whole value never saw. Every
     * part after a {@code ;} or a tab is neutralised as the start is, and a value holding
     * either is quoted, so a reader that splits at commas still reads it as one field.
     */
    public static String text(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        return quoted(neutraliseParts(TableWriter.neutralise(value)));
    }

    /** Each part after a {@code ;} or a tab, neutralised as a cell of its own would be. */
    static String neutraliseParts(String value) {
        if (value.indexOf(';') < 0 && value.indexOf('\t') < 0) {
            return value;
        }
        StringBuilder parts = new StringBuilder(value.length() + 4);
        int start = 0;
        for (int i = 0; i <= value.length(); i++) {
            if (i == value.length() || value.charAt(i) == ';' || value.charAt(i) == '\t') {
                String part = value.substring(start, i);
                // The first part is the start of the value, already seen to.
                parts.append(start == 0 ? part : TableWriter.neutralise(part));
                if (i < value.length()) {
                    parts.append(value.charAt(i));
                }
                start = i + 1;
            }
        }
        return parts.toString();
    }

    /** RFC 4180 quoting, where the field holds a separator - a {@code ;} or tab among them - a quote or a line end. */
    static String quoted(String value) {
        if (value.contains(",") || value.contains(";") || value.contains("\t")
                || value.contains("\"") || value.contains("\n") || value.contains("\r")) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    @Override
    public void close() throws IOException {
        out.flush();
    }
}
