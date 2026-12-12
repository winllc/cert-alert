package com.winllc.certalert.mailtemplate;

import java.io.IOException;
import java.io.StringWriter;
import java.io.Writer;
import java.time.Duration;
import java.util.Collection;
import java.util.Map;
import org.thymeleaf.ITemplateEngine;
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
 * <p>Counting evaluations does not see what one evaluation does, so two more limits stand
 * beside it (NOTIFY-1): what expressions produce is charged as they produce it - a string by
 * its length, a collection by its size - since text held in nested {@code th:with} scopes is
 * never written and so never reaches the writer's count; and a rendering has a deadline, which
 * is what bounds the operations inside each evaluation.
 *
 * <p>The limits are far beyond a real round-up: a message to somebody with thousands of
 * certificates evaluates a few hundred thousand expressions and writes a few megabytes.
 */
final class RenderBudget {

    /** Expressions one rendering may evaluate. */
    static final long MAX_EVALUATIONS = 2_000_000;

    /** Characters one rendering may write. */
    static final long MAX_OUTPUT_CHARS = 32L * 1024 * 1024;

    /**
     * Characters, and collection elements, one rendering's expressions may produce in all.
     * What is produced is mostly written, so this is the output limit again, counted earlier.
     */
    static final long MAX_PRODUCED = MAX_OUTPUT_CHARS;

    /** How long a message being sent may take to render. */
    static final Duration SENDING = Duration.ofSeconds(60);

    /** How long a preview or the check before a save may take: somebody is waiting for it. */
    static final Duration INTERACTIVE = Duration.ofSeconds(5);

    /** What is left of one rendering's allowances. */
    private static final class Allowance {
        long evaluations = MAX_EVALUATIONS;
        long produced = MAX_PRODUCED;
        final long deadline;
        final Duration limit;

        Allowance(Duration limit) {
            this.limit = limit;
            this.deadline = System.nanoTime() + limit.toNanos();
        }

        void checkTime() {
            if (System.nanoTime() - deadline > 0) {
                throw new TemplateProcessingException("This template does too much: it took longer than "
                        + limit.toSeconds() + " seconds to render one message");
            }
        }
    }

    private static final ThreadLocal<Allowance> ALLOWANCE = new ThreadLocal<>();

    private RenderBudget() {}

    /** One more evaluation, in the rendering under way on this thread, if any. */
    static void evaluating() {
        Allowance left = ALLOWANCE.get();
        if (left == null) {
            return;
        }
        if (--left.evaluations < 0) {
            throw new TemplateProcessingException("This template does too much: it evaluated more than "
                    + MAX_EVALUATIONS + " expressions in one message (loops inside loops?)");
        }
        left.checkTime();
    }

    /** What an evaluation produced: a string by its length, a collection or map by its size. */
    static void produced(Object value) {
        Allowance left = ALLOWANCE.get();
        if (left == null || value == null) {
            return;
        }
        long size = switch (value) {
            case CharSequence text -> text.length();
            case Collection<?> items -> items.size();
            case Map<?, ?> entries -> entries.size();
            case Object[] items -> items.length;
            default -> 0;
        };
        left.produced -= size;
        if (left.produced < 0) {
            throw new TemplateProcessingException("This template does too much: its expressions produced more than "
                    + MAX_PRODUCED + " characters in one message");
        }
    }

    static String process(ITemplateEngine engine, String template, IContext context) {
        return process(engine, template, context, SENDING);
    }

    static String process(ITemplateEngine engine, String template, IContext context, Duration limit) {
        StringWriter out = new StringWriter();
        process(engine, template, context, out, limit);
        return out.toString();
    }

    static void process(ITemplateEngine engine, String template, IContext context, Writer out) {
        process(engine, template, context, out, SENDING);
    }

    static void process(ITemplateEngine engine, String template, IContext context, Writer out, Duration limit) {
        Allowance outer = ALLOWANCE.get();
        Allowance allowance = new Allowance(limit);
        ALLOWANCE.set(allowance);
        try {
            engine.process(template, context, new Bounded(out, allowance));
        } finally {
            if (outer == null) {
                ALLOWANCE.remove();
            } else {
                ALLOWANCE.set(outer);
            }
        }
    }

    /** Passes what is written on, up to {@link #MAX_OUTPUT_CHARS}. */
    static final class Bounded extends Writer {
        private final Writer out;
        private final Allowance allowance;
        private long written;

        Bounded(Writer out) {
            this(out, null);
        }

        private Bounded(Writer out, Allowance allowance) {
            this.out = out;
            this.allowance = allowance;
        }

        @Override
        public void write(char[] buffer, int offset, int length) throws IOException {
            if (allowance != null) {
                // A loop that writes text and evaluates nothing is held to the deadline here.
                allowance.checkTime();
            }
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
