package com.winllc.certalert.mailtemplate;

import java.io.IOException;
import java.io.StringWriter;
import java.io.Writer;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.IContext;
import org.thymeleaf.exceptions.TemplateProcessingException;

/**
 * How much work one rendering of an email may do: expressions evaluated, and characters
 * written. Past either, it stops with an error rather than going on.
 *
 * <p>The sandbox limits what a template may say, and how long it may be, but not how much it
 * may do: forty {@code th:each} loops one inside another over two entries is 2^40 trips round
 * the innermost, in 64 KB. A preview - which auditors may ask for, and in a demo anybody -
 * or the check before a save would hold a server thread for good, and a template like that
 * in the template directory, which is not checked by rendering, would keep the round-up from
 * ever finishing (its lock renewed all the while). Every loop's own expression and every
 * expression inside one is evaluated afresh on each trip, so counting evaluations bounds that
 * work; a loop that writes text and evaluates nothing is bounded by what it writes.
 *
 * <p>The limits are far beyond a real round-up: a message to somebody with thousands of
 * certificates evaluates a few hundred thousand expressions and writes a few megabytes.
 */
final class RenderBudget {

    /** Expressions one rendering may evaluate. */
    static final long MAX_EVALUATIONS = 2_000_000;

    /** Characters one rendering may write. */
    static final long MAX_OUTPUT_CHARS = 32L * 1024 * 1024;

    private static final ThreadLocal<long[]> EVALUATIONS_LEFT = new ThreadLocal<>();

    private RenderBudget() {}

    /** One more evaluation, in the rendering under way on this thread, if any. */
    static void evaluating() {
        long[] left = EVALUATIONS_LEFT.get();
        if (left != null && --left[0] < 0) {
            throw new TemplateProcessingException("This template does too much: it evaluated more than "
                    + MAX_EVALUATIONS + " expressions in one message (loops inside loops?)");
        }
    }

    static String process(TemplateEngine engine, String template, IContext context) {
        StringWriter out = new StringWriter();
        process(engine, template, context, out);
        return out.toString();
    }

    static void process(TemplateEngine engine, String template, IContext context, Writer out) {
        long[] outer = EVALUATIONS_LEFT.get();
        EVALUATIONS_LEFT.set(new long[] {MAX_EVALUATIONS});
        try {
            engine.process(template, context, new Bounded(out));
        } finally {
            if (outer == null) {
                EVALUATIONS_LEFT.remove();
            } else {
                EVALUATIONS_LEFT.set(outer);
            }
        }
    }

    /** Passes what is written on, up to {@link #MAX_OUTPUT_CHARS}. */
    static final class Bounded extends Writer {
        private final Writer out;
        private long written;

        Bounded(Writer out) {
            this.out = out;
        }

        @Override
        public void write(char[] buffer, int offset, int length) throws IOException {
            written += length;
            if (written > MAX_OUTPUT_CHARS) {
                throw new TemplateProcessingException("This template does too much: it wrote more than "
                        + MAX_OUTPUT_CHARS + " characters in one message (loops inside loops?)");
            }
            out.write(buffer, offset, length);
        }

        @Override
        public void flush() throws IOException {
            out.flush();
        }

        @Override
        public void close() throws IOException {
            out.close();
        }
    }
}
