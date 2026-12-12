package com.winllc.certalert.mailtemplate;

import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.mailtemplate.EmailTemplate.Named;
import com.winllc.certalert.mailtemplate.EmailTemplate.Part;
import com.winllc.certalert.service.DigestPreviews;
import com.winllc.certalert.service.ExpiryDigest;
import java.io.Reader;
import java.io.StringReader;
import java.io.Writer;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.function.LongSupplier;
import org.springframework.stereotype.Component;
import org.thymeleaf.IEngineConfiguration;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.cache.ICacheEntryValidity;
import org.thymeleaf.cache.NonCacheableCacheEntryValidity;
import org.thymeleaf.context.Context;
import org.thymeleaf.context.IExpressionContext;
import org.thymeleaf.context.ITemplateContext;
import org.thymeleaf.exceptions.TemplateInputException;
import org.thymeleaf.exceptions.TemplateProcessingException;
import org.thymeleaf.linkbuilder.ILinkBuilder;
import org.thymeleaf.messageresolver.IMessageResolver;
import org.thymeleaf.standard.StandardDialect;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ITemplateResolver;
import org.thymeleaf.templateresolver.TemplateResolution;
import org.thymeleaf.templateresource.ITemplateResource;

/**
 * Renders the round-up's emails, in a sandbox, whatever their templates came from.
 *
 * <p>Its own Thymeleaf engine, not the one Spring configures for the pages: that one resolves
 * beans and reaches any method of anything, which is right for templates in the jar and wrong
 * for text somebody typed into a browser. This engine:
 *
 * <ul>
 *   <li>evaluates expressions with {@link SandboxExpressionEvaluator}, which sees the round-up
 *       and nothing behind it;
 *   <li>resolves the five email templates by name and nothing else - no file, no class path,
 *       no URL - so {@code th:insert} and {@code th:replace} reach {@code email/fragments} at
 *       most, and the check in {@link SandboxPolicy} is made on whatever it loads, as it loads
 *       it (which is also what keeps a template from inserting itself for ever);
 *   <li>builds no links and looks up no messages: both refuse;
 *   <li>escapes what it writes into HTML, as it always has;
 *   <li>and stops a rendering that does too much work ({@link RenderBudget}).
 * </ul>
 *
 * <p>The packaged templates, a template directory's and an edit made in the browser are all
 * rendered here. An edit to {@code email/fragments} is inserted into the others, so a
 * sandbox for edits alone would be no sandbox at all.
 *
 * <p>What it renders is held in Thymeleaf's cache for as long as {@link
 * EmailTemplateSources#generation()} stands still, and let go of when it moves. A preview, or
 * the check made before a save, renders a draft in an engine of its own that caches nothing,
 * so a draft never reaches a message that is really sent.
 */
@Component
public class EmailRenderer {

    private final EmailTemplateSources sources;
    private final Clock clock;
    private final TemplateEngine engine;

    public EmailRenderer(EmailTemplateSources sources, Clock clock) {
        this.sources = sources;
        this.clock = clock;
        this.engine = engine(new Resolver(this::current, sources::generation));
    }

    /** One message, both halves; {@code text} is null for a template with no plain-text half. */
    public record Message(String html, String text) {}

    /**
     * Something not yet saved, standing in for what a template says.
     *
     * @param text null where the template has no plain-text half
     */
    public record Draft(EmailTemplate template, String html, String text) {

        String body(Part part) {
            return part == Part.HTML ? html : text;
        }
    }

    /** Reads every template again, as a round-up starts: see {@link EmailTemplateSources#refresh()}. */
    public void refresh() {
        sources.refresh();
    }

    /** One half of the message a round-up of this kind is sent as. */
    public String render(Part part, ExpiryDigest digest) {
        return RenderBudget.process(engine, name(digest, part), context(digest));
    }

    /** Into a writer: a rehearsal past its previews writes into nothing. */
    public void render(Part part, ExpiryDigest digest, Writer out) {
        RenderBudget.process(engine, name(digest, part), context(digest), out);
    }

    /**
     * A message as it would be built with this draft in place of what is saved; nothing is
     * cached and nothing is sent.
     *
     * @param draft null to preview what is saved
     */
    public Message preview(ExpiryDigest digest, Draft draft) {
        TemplateEngine drafting = drafting(draft);
        Context context = context(digest);
        EmailTemplate message = EmailTemplate.forOwner(digest.getOwnerType());
        return new Message(
                RenderBudget.process(drafting, message.name(Part.HTML), context, RenderBudget.INTERACTIVE),
                message.hasText()
                        ? RenderBudget.process(drafting, message.name(Part.TEXT), context, RenderBudget.INTERACTIVE)
                        : null);
    }

    /**
     * Everything that stops this draft being saved: what {@link SandboxPolicy} refuses, and
     * anything that goes wrong rendering it against each sample round-up. A shared part is
     * tried in both messages. Empty where it can be saved.
     */
    public List<String> validate(Draft draft) {
        List<String> problems = new ArrayList<>();
        for (Part part : EmailTemplateSources.parts(draft.template())) {
            String label = part == Part.HTML ? "HTML: " : "Plain text: ";
            SandboxPolicy.problems(draft.template(), draft.body(part), part).forEach(problem -> problems.add(label + problem));
        }
        if (!problems.isEmpty()) {
            return problems;
        }
        List<EmailTemplate> messages = draft.template().isMessage()
                ? List.of(draft.template())
                : List.of(EmailTemplate.EXPIRING_USER, EmailTemplate.EXPIRING_SERVER);
        TemplateEngine drafting = drafting(draft);
        Instant now = Instant.now(clock);
        for (EmailTemplate message : messages) {
            OwnerType type = message == EmailTemplate.EXPIRING_USER ? OwnerType.USER : OwnerType.SERVER;
            for (Part part : EmailTemplateSources.parts(message)) {
                if (!draft.template().isMessage() && part == Part.TEXT) {
                    continue;
                }
                for (ExpiryDigest sample : DigestPreviews.samples(type, now)) {
                    try {
                        RenderBudget.process(
                                drafting, message.name(part), context(sample), Writer.nullWriter(), RenderBudget.INTERACTIVE);
                    } catch (RuntimeException e) {
                        problems.add("Rendering " + message.name(part) + " against the sample "
                                + (sample.getRecipientName() == null ? "without a name" : "with a name")
                                + ": " + describe(e));
                        break;
                    }
                }
            }
        }
        return problems;
    }

    /**
     * The shortest true thing about a failure: Thymeleaf's own message, which names the
     * template and the line, and what was underneath it where that says more.
     */
    public static String describe(Throwable failure) {
        // The innermost of Thymeleaf's own: an outer one says only that parsing failed
        // somewhere, and the one underneath it says where and why.
        Throwable said = failure;
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof TemplateProcessingException) {
                said = cause;
            }
        }
        String message = said.getMessage() == null ? said.getClass().getSimpleName() : said.getMessage();
        return message.lines().findFirst().orElse(said.getClass().getSimpleName());
    }

    private String current(Named named) {
        return sources.current(named.template(), named.part()).content();
    }

    private TemplateEngine drafting(Draft draft) {
        Function<Named, String> content = named -> draft != null && named.template() == draft.template()
                ? draft.body(named.part())
                : current(named);
        return engine(new Resolver(content, null));
    }

    private static Context context(ExpiryDigest digest) {
        Context context = new Context(Locale.ENGLISH);
        context.setVariable("digest", digest);
        return context;
    }

    private static String name(ExpiryDigest digest, Part part) {
        return EmailTemplate.forOwner(digest.getOwnerType()).name(part);
    }

    private static TemplateEngine engine(ITemplateResolver resolver) {
        StandardDialect dialect = new StandardDialect();
        dialect.setVariableExpressionEvaluator(new SandboxExpressionEvaluator());
        TemplateEngine engine = new TemplateEngine();
        engine.setDialect(dialect);
        engine.setTemplateResolver(resolver);
        engine.setLinkBuilder(Refusals.INSTANCE);
        engine.setMessageResolver(Refusals.INSTANCE);
        return engine;
    }

    /**
     * The five email templates by name, from {@link EmailTemplateSources} or a draft, checked
     * as they are loaded. Anything else is not found.
     */
    private record Resolver(Function<Named, String> content, LongSupplier generation) implements ITemplateResolver {

        @Override
        public String getName() {
            return "email-sandbox";
        }

        @Override
        public Integer getOrder() {
            return 1;
        }

        @Override
        public TemplateResolution resolveTemplate(
                IEngineConfiguration configuration,
                String ownerTemplate,
                String template,
                Map<String, Object> templateResolutionAttributes) {
            Named named = EmailTemplate.byName(template).orElse(null);
            if (named == null) {
                return null;
            }
            // The generation before the text, not after: an edit landing between the two then
            // costs one needless reload, where the other way round it cached the old text under
            // the new generation, to be served until the next edit.
            long loaded = generation == null ? 0 : generation.getAsLong();
            String text = content.apply(named);
            if (text == null) {
                return null;
            }
            List<String> problems = SandboxPolicy.problems(named.template(), text, named.part());
            if (!problems.isEmpty()) {
                throw new TemplateInputException(
                        template + " is not allowed in an email template: " + problems.getFirst());
            }
            ICacheEntryValidity validity = generation == null
                    ? NonCacheableCacheEntryValidity.INSTANCE
                    : new Generation(generation, loaded);
            return new TemplateResolution(
                    new Source(template, text),
                    true,
                    named.part() == Part.HTML ? TemplateMode.HTML : TemplateMode.TEXT,
                    false,
                    validity);
        }
    }

    /**
     * A template's text, under its own name: Thymeleaf names a template by its resource's
     * description in what it reports, and a string resource's is the whole text.
     */
    private record Source(String name, String text) implements ITemplateResource {

        @Override
        public String getDescription() {
            return name;
        }

        @Override
        public String getBaseName() {
            return name.substring(name.lastIndexOf('/') + 1);
        }

        @Override
        public boolean exists() {
            return true;
        }

        @Override
        public Reader reader() {
            return new StringReader(text);
        }

        @Override
        public ITemplateResource relative(String relativeLocation) {
            // Nothing is reached relative to an email template: there is nothing beside it.
            throw new TemplateInputException("An email template cannot refer to " + relativeLocation);
        }
    }

    /** Cached until what the templates say changes. */
    private record Generation(LongSupplier current, long loaded) implements ICacheEntryValidity {

        @Override
        public boolean isCacheable() {
            return true;
        }

        @Override
        public boolean isCacheStillValid() {
            return current.getAsLong() == loaded;
        }
    }

    /** No links and no messages: an email template writes its addresses and wording out. */
    private enum Refusals implements ILinkBuilder, IMessageResolver {
        INSTANCE;

        @Override
        public String getName() {
            return "email-sandbox-refusals";
        }

        @Override
        public Integer getOrder() {
            return 1;
        }

        @Override
        public String buildLink(IExpressionContext context, String base, Map<String, Object> parameters) {
            throw new TemplateProcessingException("Links (@{...}) are not available in an email template");
        }

        @Override
        public String resolveMessage(ITemplateContext context, Class<?> origin, String key, Object[] parameters) {
            throw new TemplateProcessingException("Messages (#{...}) are not available in an email template");
        }

        @Override
        public String createAbsentMessageRepresentation(
                ITemplateContext context, Class<?> origin, String key, Object[] parameters) {
            throw new TemplateProcessingException("Messages (#{...}) are not available in an email template");
        }
    }
}
