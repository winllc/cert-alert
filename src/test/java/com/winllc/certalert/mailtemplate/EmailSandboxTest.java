package com.winllc.certalert.mailtemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.mailtemplate.EmailRenderer.Draft;
import com.winllc.certalert.mailtemplate.EmailTemplate.Part;
import com.winllc.certalert.service.DigestPreviews;
import com.winllc.certalert.service.ExpiryDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.expression.EvaluationException;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

/**
 * The email sandbox: what a template may say, and that nothing beyond it ever runs.
 *
 * <p>Every escape is aimed at {@link Tripwire} - by type, by constructor, by bean, by
 * reflection - and each test looks at whether it went off as well as whether the template
 * was refused. Refused at save is the first wall; never run, even when a template got past
 * the save (straight into the database, or a file in the template directory), is the second.
 */
class EmailSandboxTest {

    private static final String TRIPWIRE = Tripwire.class.getName();

    private EmailTemplateVersionRepository versions;
    private EmailTemplateSources sources;
    private EmailRenderer renderer;

    @BeforeEach
    void setUp() {
        Tripwire.TRIPPED.set(false);
        versions = mock(EmailTemplateVersionRepository.class);
        when(versions.findCurrent()).thenReturn(List.of());
        sources = new EmailTemplateSources(null, versions);
        renderer = new EmailRenderer(sources, Clock.systemUTC());
    }

    // -------------------------------------------------------------------------------------
    // The packaged templates live inside it
    // -------------------------------------------------------------------------------------

    @Test
    void everyPackagedTemplateIsWithinThePolicy() {
        for (EmailTemplate template : EmailTemplate.values()) {
            for (Part part : EmailTemplateSources.parts(template)) {
                assertThat(SandboxPolicy.problems(template, sources.packaged(template, part), part))
                        .as(template.name(part))
                        .isEmpty();
            }
        }
    }

    @Test
    void everyPackagedTemplateValidatesAgainstEverySample() {
        for (EmailTemplate template : EmailTemplate.values()) {
            Draft draft = new Draft(template, sources.packaged(template, Part.HTML),
                    template.hasText() ? sources.packaged(template, Part.TEXT) : null);
            assertThat(renderer.validate(draft)).as(template.id()).isEmpty();
        }
    }

    @Test
    void thePackagedMessagesRenderAsTheyAlwaysHave() {
        ExpiryDigest user = DigestPreviews.sample(OwnerType.USER, "Alice Archer", Instant.now());
        String html = renderer.render(Part.HTML, user);
        String text = renderer.render(Part.TEXT, user);

        assertThat(html).contains("Your certificates", "Hello Alice Archer,", "Serials 1A2B, 1A2C",
                "Signing and encryption (2 certificates, renewed together)", "Issued to", "#b32424");
        assertThat(text).contains("Hello Alice Archer,", "(serials 1A2B, 1A2C)", "Expired 3 day(s) ago");

        ExpiryDigest server = DigestPreviews.sample(OwnerType.SERVER, null, Instant.now());
        assertThat(renderer.render(Part.HTML, server)).contains("Servers you are a contact for", "Hello,",
                "www.example.gov", "mail.example.gov");
        assertThat(renderer.render(Part.TEXT, server)).contains("Server www.example.gov");
    }

    @Test
    void whatTheDirectoryPublishesIsEscapedInHtml() {
        ExpiryDigest digest = DigestPreviews.sample(OwnerType.USER, "<img src=x onerror=alert(1)>", Instant.now());

        String html = renderer.render(Part.HTML, digest);

        assertThat(html).doesNotContain("<img src=x").contains("&lt;img src=x onerror=alert(1)&gt;");
    }

    @Test
    void anUnknownTopLevelNameIsNullAndAnUnknownPropertyIsAnError() {
        String text = "Hi [(${greeting})]|[(${digest.headline})]";
        assertThat(renderer.preview(sample(), new Draft(EmailTemplate.EXPIRING_USER, packagedHtml(), text)).text())
                .startsWith("Hi |");

        assertThat(renderer.validate(new Draft(EmailTemplate.EXPIRING_USER, packagedHtml(),
                "[(${digest.thisDoesNotExist})]")))
                .singleElement().asString().contains("thisDoesNotExist");
    }

    @Test
    void whatATemplateMayDoStillWorks() {
        String html = """
                <html><body>
                <p th:object="${digest}" th:text="*{headline} + ' / ' + *{total}">x</p>
                <p th:text="${#strings.listJoin(digest.entries.![ownerName], '; ')}">x</p>
                <p th:text="${digest.entries.size()} + ' ' + ${digest.entries.isEmpty()}">x</p>
                <p th:each="entry : ${digest.entries}" th:text="${entryStat.count} + ':' + ${entry.days}">x</p>
                <p th:text="${#strings.toUpperCase(digest.recipientName ?: 'nobody')}">x</p>
                <p th:with="first=${digest.entries[0]}" th:text="${first.expired ? 'gone' : 'soon'}">x</p>
                <p th:text="${digest.entries.?[expired].size()}">x</p>
                <div th:replace="~{email/fragments :: footer('testing')}"></div>
                </body></html>
                """;
        Draft draft = new Draft(EmailTemplate.EXPIRING_USER, html, packagedText());
        assertThat(renderer.validate(draft)).isEmpty();

        String rendered = renderer.preview(sample(), draft).html();
        assertThat(rendered).contains("1 of your credential(s) expired, 1 expiring soon / 2", "Alice Archer; Alice Archer", "2 false",
                "1:-3", "2:5", "ALICE ARCHER", "gone", "<p>1</p>", "You are receiving this because testing.");
    }

    // -------------------------------------------------------------------------------------
    // The first wall: refused when it is saved, with a reason
    // -------------------------------------------------------------------------------------

    static Stream<Arguments> escapes() {
        return Stream.of(
                Arguments.of("a bean", "<p th:text=\"${@notificationService}\">x</p>", "beans"),
                Arguments.of("a bean's method", "<p th:text=\"${@tripwire.fire()}\">x</p>", "beans"),
                Arguments.of("a static method", "<p th:text=\"${T(java.lang.Runtime).getRuntime()}\">x</p>", "types"),
                Arguments.of("a static call", "<p th:text=\"${T(" + TRIPWIRE + ").trip()}\">x</p>", "types"),
                Arguments.of("a constructor", "<p th:text=\"${new java.io.File('/')}\">x</p>", "creating objects"),
                Arguments.of("a constructor of ours", "<p th:text=\"${new " + TRIPWIRE + "()}\">x</p>",
                        "creating objects"),
                Arguments.of("a process", "<p th:text=\"${new java.lang.ProcessBuilder('id').start()}\">x</p>",
                        "creating objects"),
                Arguments.of("preprocessing", "<p th:text=\"__${T(java.lang.Runtime).getRuntime()}__\">x</p>",
                        "preprocessing"),
                Arguments.of("innocent preprocessing", "<p th:text=\"${__${digest.headline}__}\">x</p>",
                        "preprocessing"),
                Arguments.of("preprocessed fragment", "<div th:insert=\"~{__${digest.headline}__}\"></div>",
                        "preprocessing"),
                Arguments.of("getClass", "<p th:text=\"${digest.getClass().getName()}\">x</p>", "calling getClass()"),
                Arguments.of("reflection", "<p th:text=\"${#strings.getClass().forName('" + TRIPWIRE
                        + "').newInstance()}\">x</p>", "calling getClass()"),
                Arguments.of("a String method", "<p th:text=\"${digest.headline.concat('x')}\">x</p>",
                        "calling concat()"),
                Arguments.of("Thymeleaf's objects", "<p th:text=\"${#ctx}\">x</p>", "#ctx is not available"),
                Arguments.of("the request", "<p th:text=\"${#request}\">x</p>", "#request is not available"),
                Arguments.of("a function", "<p th:text=\"${#strings2('x')}\">x</p>", "functions"),
                Arguments.of("an assignment", "<p th:text=\"${digest.recipientName = 'x'}\">x</p>", "changing"),
                Arguments.of("a regular expression", "<p th:if=\"${digest.headline matches '(a+)+$'}\">x</p>",
                        "regular expressions"),
                Arguments.of("instanceof", "<p th:if=\"${digest instanceof T(java.lang.Object)}\">x</p>", "types"),
                Arguments.of("a message", "<p th:text=\"#{greeting}\">x</p>", "message expressions"),
                Arguments.of("a link", "<a th:href=\"@{http://example.com/{x}(x=${digest.headline})}\">x</a>",
                        "link expressions"),
                Arguments.of("another template", "<div th:insert=\"~{fragments/layout :: navbar}\"></div>",
                        "only email/fragments"),
                Arguments.of("another template, unwrapped", "<div th:replace=\"fragments/layout :: navbar\"></div>",
                        "only email/fragments"),
                Arguments.of("another template, unquoted", "<div th:replace=fragments/layout></div>",
                        "only email/fragments"),
                Arguments.of("a worked-out template", "<div th:insert=\"~{${digest.headline} :: x}\"></div>",
                        "named outright"),
                Arguments.of("a file", "<div th:insert=\"~{file:/etc/passwd}\"></div>", "only email/fragments"),
                Arguments.of("itself, for ever", "<div th:fragment=\"loop\"><div th:insert=\"~{this :: loop}\"></div></div>",
                        "cannot insert from itself"),
                Arguments.of("itself, unnamed", "<div th:fragment=\"loop\"><div th:replace=\":: loop\"></div></div>",
                        "cannot insert from itself"),
                Arguments.of("unescaped output", "<p th:utext=\"${digest.headline}\">x</p>", "th:utext"),
                // Thymeleaf reads attribute names without regard to case (see below).
                Arguments.of("unescaped output, in capitals", "<p TH:UTEXT=\"${digest.headline}\">x</p>", "th:utext"),
                Arguments.of("unescaped output, data- and in capitals", "<p DATA-TH-UTEXT=\"${digest.headline}\">x</p>",
                        "th:utext"),
                Arguments.of("itself, in mixed case", "<div Th:Insert=\"email/expiring-user :: x\"></div>",
                        "only email/fragments"),
                Arguments.of("unescaped inlining", "<p>[(${digest.headline})]</p>", "unescaped"),
                Arguments.of("a property only reflection has", "<p th:text=\"${digest.class}\">x</p>", "class"),
                Arguments.of("an unclosed expression", "<p th:text=\"${digest.headline\">x</p>", "never closed"));
    }

    /**
     * Why the policy reads attribute names in any case: Thymeleaf does, in HTML. Checked
     * against the engine itself, so an upgrade that changed it would say so here.
     */
    @Test
    void thymeleafReadsAttributeNamesInAnyCase() {
        org.thymeleaf.TemplateEngine engine = new org.thymeleaf.spring6.SpringTemplateEngine();
        engine.setTemplateResolver(new org.thymeleaf.templateresolver.StringTemplateResolver());

        assertThat(engine.process("<p TH:UTEXT=\"'<b>x</b>'\">y</p>", new org.thymeleaf.context.Context()))
                .isEqualTo("<p><b>x</b></p>");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("escapes")
    void anEscapeIsRefusedWhenItIsSavedAndNeverRuns(String what, String template, String reason) {
        List<String> problems = renderer.validate(new Draft(EmailTemplate.EXPIRING_USER, template, packagedText()));

        assertThat(problems).as(what).isNotEmpty();
        assertThat(String.join("\n", problems)).as(what).contains(reason);
        assertThat(Tripwire.TRIPPED).as(what + " ran").isFalse();
    }

    @Test
    void theSameIsTrueOfThePlainTextHalf() {
        String text = "[(${T(" + TRIPWIRE + ").trip()})] [# th:insert=\"~{fragments/layout :: x}\"/]";
        List<String> problems = renderer.validate(new Draft(EmailTemplate.EXPIRING_USER, packagedHtml(), text));

        assertThat(problems).anySatisfy(problem -> assertThat(problem).startsWith("Plain text: ").contains("types"));
        assertThat(problems).anySatisfy(problem -> assertThat(problem).contains("only email/fragments"));
        assertThat(Tripwire.TRIPPED).isFalse();
    }

    /**
     * Loops inside loops: forty deep over the sample's two entries is 2^40 trips round the
     * innermost, in a few hundred characters. Checking it, previewing it and rendering it each
     * stop with a reason, soon, rather than holding the thread for good.
     */
    @Test
    void aTemplateThatDoesTooMuchIsStoppedNotRunForEver() {
        String loops = "<th:block th:each=\"e : ${digest.entries}\">".repeat(40)
                + "<p th:text=\"${digest.recipientName}\">x</p>" + "</th:block>".repeat(40);
        String html = packagedHtml().replace("</body>", loops + "</body>");
        assertThat(html).contains(loops);
        long started = System.nanoTime();

        assertThat(renderer.validate(new Draft(EmailTemplate.EXPIRING_USER, html, packagedText())))
                .anySatisfy(problem -> assertThat(problem).contains("does too much"));
        // As the preview page says it: Thymeleaf's innermost reason.
        assertThatThrownBy(() -> renderer.preview(sample(), new Draft(EmailTemplate.EXPIRING_USER, html, packagedText())))
                .satisfies(failure -> assertThat(EmailRenderer.describe(failure)).contains("does too much"));

        assertThat(java.time.Duration.ofNanos(System.nanoTime() - started)).isLessThan(java.time.Duration.ofSeconds(60));
    }

    /**
     * NOTIFY-1, memory: 1.5 KB that chains {@code #strings.listJoin} over an inline list of
     * about 400 elements eight {@code th:with} levels deep. Previewing it ended the JVM with
     * an OutOfMemoryError. Inline lists are refused, so it is turned away before rendering.
     */
    @Test
    void aTemplateThatBuildsHugeValuesIsStopped() throws Exception {
        String html = poc("builds-huge-values.html");
        long started = System.nanoTime();

        assertThat(renderer.validate(new Draft(EmailTemplate.EXPIRING_USER, html, packagedText())))
                .anySatisfy(problem -> assertThat(problem).contains("InlineList"));
        assertThat(java.time.Duration.ofNanos(System.nanoTime() - started)).isLessThan(java.time.Duration.ofSeconds(5));
    }

    /** NOTIFY-1, CPU: nested selections over inline lists took about 4.6 minutes a rendering. */
    @Test
    void aTemplateOfNestedSelectionsIsStopped() throws Exception {
        String html = poc("nested-selection.html");
        long started = System.nanoTime();

        assertThat(renderer.validate(new Draft(EmailTemplate.EXPIRING_USER, html, packagedText())))
                .isNotEmpty();
        assertThat(java.time.Duration.ofNanos(System.nanoTime() - started)).isLessThan(java.time.Duration.ofSeconds(5));
    }

    /** A rendering that runs past its time stops, however little it evaluates. */
    @Test
    void aRenderingHasADeadline() {
        org.thymeleaf.ITemplateEngine slow = mock(org.thymeleaf.ITemplateEngine.class);
        org.mockito.Mockito.doAnswer(invocation -> {
            Thread.sleep(50);
            RenderBudget.evaluating();
            return null;
        }).when(slow).process(org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(java.io.Writer.class));

        assertThatThrownBy(() -> RenderBudget.process(slow, "slow", new org.thymeleaf.context.Context(),
                        java.io.Writer.nullWriter(), java.time.Duration.ofMillis(10)))
                .hasMessageContaining("took longer");
    }

    /** What expressions produce is counted, written or not: text kept in th:with is never written. */
    @Test
    void whatExpressionsProduceIsCounted() {
        org.thymeleaf.ITemplateEngine producing = mock(org.thymeleaf.ITemplateEngine.class);
        org.mockito.Mockito.doAnswer(invocation -> {
            RenderBudget.produced(java.util.Collections.nCopies((int) RenderBudget.MAX_PRODUCED / 2, "x"));
            RenderBudget.produced(java.util.Collections.nCopies((int) RenderBudget.MAX_PRODUCED / 2 + 1, "x"));
            return null;
        }).when(producing).process(org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(java.io.Writer.class));

        assertThatThrownBy(() -> RenderBudget.process(producing, "producing", new org.thymeleaf.context.Context()))
                .hasMessageContaining("does too much");
    }

    @Test
    void aJoinedListHasALimit() {
        java.util.List<String> serials = java.util.Collections.nCopies(5_000, "x".repeat(300));

        assertThatThrownBy(() -> SandboxStrings.INSTANCE.listJoin(serials, ", "))
                .hasMessageContaining("joined list");
        assertThat(SandboxStrings.INSTANCE.listJoin(java.util.List.of("01", "02"), ", ")).isEqualTo("01, 02");
    }

    private static String poc(String name) throws java.io.IOException {
        try (var in = EmailSandboxTest.class.getResourceAsStream("/mailtemplate-poc/" + name)) {
            return new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    /** So is one that writes too much without evaluating anything. */
    @Test
    void soIsOneThatWritesTooMuch() {
        java.io.Writer bounded = new RenderBudget.Bounded(java.io.Writer.nullWriter());
        char[] chunk = new char[1024 * 1024];

        assertThatThrownBy(() -> {
            for (int i = 0; i < 64; i++) {
                bounded.write(chunk, 0, chunk.length);
            }
        }).hasMessageContaining("does too much");
    }

    @Test
    void aTemplateHasALimit() {
        String big = "<p>" + "x".repeat(SandboxPolicy.MAX_TEMPLATE_CHARS) + "</p>";

        assertThat(renderer.validate(new Draft(EmailTemplate.EXPIRING_USER, big, packagedText())))
                .singleElement().asString().contains("may be at most");
        assertThat(renderer.validate(new Draft(EmailTemplate.EXPIRING_USER, " ", packagedText())))
                .singleElement().asString().contains("cannot be empty");
    }

    @Test
    void soHasAnExpression() {
        String expression = "${" + "'a' + ".repeat(200) + "'a'}";
        assertThat(SandboxPolicy.problems(EmailTemplate.EXPIRING_USER, "<p th:text=\"" + expression + "\">x</p>", Part.HTML))
                .singleElement().asString().contains("at most " + SandboxPolicy.MAX_EXPRESSION_CHARS);
    }

    @Test
    void theSharedPartsInsertFromNothing() {
        String fragments = sources.packaged(EmailTemplate.FRAGMENTS, Part.HTML).replace("<body>",
                "<body><div th:fragment=\"again\" th:insert=\"~{email/fragments :: footer('x')}\"></div>");

        assertThat(renderer.validate(new Draft(EmailTemplate.FRAGMENTS, fragments, null)))
                .singleElement().asString().contains("cannot insert from themselves");
    }

    @Test
    void anEditedFragmentIsTriedInBothMessages() {
        String fragments = sources.packaged(EmailTemplate.FRAGMENTS, Part.HTML)
                .replace("th:text=\"${ownerHeading}\"", "th:text=\"${ownerHeading} + ${digest.nope}\"");

        assertThat(renderer.validate(new Draft(EmailTemplate.FRAGMENTS, fragments, null)))
                .hasSize(2)
                .allSatisfy(problem -> assertThat(problem).contains("nope"));
    }

    // -------------------------------------------------------------------------------------
    // The second wall: never run, whatever got past the first
    // -------------------------------------------------------------------------------------

    @Test
    void aForbiddenEditPutStraightIntoTheDatabaseIsRefusedWhenItIsLoaded() {
        EmailTemplateVersion planted = new EmailTemplateVersion(EmailTemplate.EXPIRING_USER, 1,
                EmailTemplateVersion.Action.EDITED, "<p th:text=\"${T(" + TRIPWIRE + ").trip()}\">x</p>",
                packagedText(), null, null, "nobody", Instant.now());
        when(versions.findCurrent()).thenReturn(List.of(planted));
        renderer.refresh();

        assertThatThrownBy(() -> renderer.render(Part.HTML, sample()))
                .hasMessageContaining("not allowed in an email template");
        assertThat(Tripwire.TRIPPED).isFalse();
        // And the half it did not spoil is unaffected.
        assertThat(renderer.render(Part.TEXT, sample())).contains("Hello Alice Archer,");
    }

    /**
     * The evaluation context on its own, the policy aside: what an expression that somehow
     * reached it could do. Nothing.
     */
    @Test
    void theEvaluatorCannotReachAnythingEvenUnchecked() {
        Map<String, String> escapes = Map.of(
                "T(" + TRIPWIRE + ").trip()", "type",
                "new " + TRIPWIRE + "()", "constructor",
                "@tripwire.fire()", "bean",
                "#strings.getClass().forName('" + TRIPWIRE + "')", "getClass",
                "#this.getClass()", "getClass on the root",
                "class", "a class property",
                "digest", "an unknown root");
        ExpiryDigest digest = sample();
        for (Map.Entry<String, String> escape : escapes.entrySet()) {
            SimpleEvaluationContext context = SandboxExpressionEvaluator.contextFor(digest);
            // A simple context has no bean resolver and cannot be given one.
            assertThat(context.getBeanResolver()).isNull();
            assertThatThrownBy(() -> SandboxPolicy.PARSER.parseExpression(escape.getKey()).getValue(context))
                    .as(escape.getValue())
                    .isInstanceOf(EvaluationException.class);
        }
        assertThat(Tripwire.TRIPPED).isFalse();
        // What it is there for, it can do.
        assertThat(SandboxPolicy.PARSER.parseExpression("headline")
                .getValue(SandboxExpressionEvaluator.contextFor(digest))).isEqualTo("1 of your credential(s) expired, 1 expiring soon");
    }

    @Test
    void anEditTakesEffectWhenItIsReadAgainAndNotBefore() {
        assertThat(renderer.render(Part.TEXT, sample())).contains("Hello Alice Archer,");

        EmailTemplateVersion edit = new EmailTemplateVersion(EmailTemplate.EXPIRING_USER, 1,
                EmailTemplateVersion.Action.EDITED, packagedHtml(), "Our own words for [(${digest.recipientName})].",
                null, null, "admin", Instant.now());
        when(versions.findCurrent()).thenReturn(List.of(edit));
        assertThat(renderer.render(Part.TEXT, sample())).contains("Hello Alice Archer,");

        renderer.refresh();
        assertThat(renderer.render(Part.TEXT, sample())).isEqualTo("Our own words for Alice Archer.");
        assertThat(sources.current(EmailTemplate.EXPIRING_USER, Part.TEXT).source())
                .isEqualTo(EmailTemplateSources.Source.UI);
    }

    private static ExpiryDigest sample() {
        return DigestPreviews.sample(OwnerType.USER, "Alice Archer", Instant.now());
    }

    private String packagedHtml() {
        return sources.packaged(EmailTemplate.EXPIRING_USER, Part.HTML);
    }

    private String packagedText() {
        return sources.packaged(EmailTemplate.EXPIRING_USER, Part.TEXT);
    }
}
