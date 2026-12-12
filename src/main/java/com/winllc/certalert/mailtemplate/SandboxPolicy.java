package com.winllc.certalert.mailtemplate;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.expression.ParseException;
import org.springframework.expression.spel.SpelCompilerMode;
import org.springframework.expression.spel.SpelNode;
import org.springframework.expression.spel.SpelParserConfiguration;
import org.springframework.expression.spel.ast.BooleanLiteral;
import org.springframework.expression.spel.ast.CompoundExpression;
import org.springframework.expression.spel.ast.Elvis;
import org.springframework.expression.spel.ast.FloatLiteral;
import org.springframework.expression.spel.ast.Indexer;
import org.springframework.expression.spel.ast.IntLiteral;
import org.springframework.expression.spel.ast.LongLiteral;
import org.springframework.expression.spel.ast.MethodReference;
import org.springframework.expression.spel.ast.NullLiteral;
import org.springframework.expression.spel.ast.OpAnd;
import org.springframework.expression.spel.ast.OpDivide;
import org.springframework.expression.spel.ast.OpEQ;
import org.springframework.expression.spel.ast.OpGE;
import org.springframework.expression.spel.ast.OpGT;
import org.springframework.expression.spel.ast.OpLE;
import org.springframework.expression.spel.ast.OpLT;
import org.springframework.expression.spel.ast.OpMinus;
import org.springframework.expression.spel.ast.OpModulus;
import org.springframework.expression.spel.ast.OpMultiply;
import org.springframework.expression.spel.ast.OpNE;
import org.springframework.expression.spel.ast.OpOr;
import org.springframework.expression.spel.ast.OpPlus;
import org.springframework.expression.spel.ast.OperatorNot;
import org.springframework.expression.spel.ast.Projection;
import org.springframework.expression.spel.ast.PropertyOrFieldReference;
import org.springframework.expression.spel.ast.RealLiteral;
import org.springframework.expression.spel.ast.Selection;
import org.springframework.expression.spel.ast.StringLiteral;
import org.springframework.expression.spel.ast.Ternary;
import org.springframework.expression.spel.ast.VariableReference;
import org.springframework.expression.spel.standard.SpelExpression;
import org.springframework.expression.spel.standard.SpelExpressionParser;

/**
 * What an email template may say, checked before it is ever handed to Thymeleaf.
 *
 * <p>A template an administrator edits in the browser is code that runs on the server, and
 * Thymeleaf's expressions are Spring's expression language: left alone they reach beans
 * ({@code @name}), static types ({@code T(...)}), constructors ({@code new ...}) and any
 * method on anything. So an email template is held to a much smaller language - reading the
 * properties of the round-up it is given, comparing, joining text - and this says, with a
 * line number, everything in one that goes beyond it.
 *
 * <p>It is the first of two walls. This one reads the source and refuses it whole, before
 * it is saved and again each time any template is loaded, wherever it came from; the
 * second is the evaluator itself ({@link SandboxExpressionEvaluator}), which could not run
 * any of it anyway. The first is there so that a template is refused when it is saved, with
 * a reason, rather than failing on the night for a branch the sample never took.
 *
 * <ul>
 *   <li>{@code ${...}} and {@code *{...}} are parsed as expressions and refused if they hold
 *       a type, a constructor, a bean, a function, an assignment, a regular expression, a
 *       variable other than {@code #strings}, or a call to anything but the few methods
 *       {@link SandboxStrings} has and a collection's {@code size()} and {@code isEmpty()};
 *   <li>{@code #{...}} (messages) and {@code @{...}} (links) are refused outright: there is
 *       nothing to look a message up in, and an address is written out;
 *   <li>a message may insert fragments from {@code email/fragments}, named outright - never
 *       from itself, from anything else, or from a name worked out at run time - and the
 *       shared parts insert from nothing, so no template can go round for ever;
 *   <li>preprocessing ({@code __${...}__}), which turns text into an expression, is refused;
 *   <li>in HTML, nothing is written out unescaped - no {@code th:utext}, no {@code [(...)]} -
 *       so a name or a subject in the directory is always text, never markup;
 *   <li>and a template is at most {@value #MAX_TEMPLATE_CHARS} characters.
 * </ul>
 */
public final class SandboxPolicy {

    /** How long one half of a template may be: well beyond any message somebody would read. */
    public static final int MAX_TEMPLATE_CHARS = 64 * 1024;

    /** How long one expression may be, which SpEL enforces as well. */
    static final int MAX_EXPRESSION_CHARS = 1_000;

    /** The only template anything may be inserted from, other than the template itself. */
    static final Set<String> FRAGMENT_TEMPLATES = Set.of(EmailTemplate.FRAGMENTS.name(EmailTemplate.Part.HTML));

    /** The methods a template may call: {@link SandboxStrings}'s, and a collection's two. */
    static final Set<String> CALLABLE = Set.of("listJoin", "isEmpty", "abbreviate", "toUpperCase", "toLowerCase", "size");

    /** The variables an expression may name with {@code #}. */
    static final Set<String> VARIABLES = Set.of("#strings", "#this", "#root");

    /** Every kind of expression node the language is made of here; anything else is refused. */
    private static final Set<Class<? extends SpelNode>> ALLOWED = Set.of(
            PropertyOrFieldReference.class, CompoundExpression.class, Indexer.class,
            StringLiteral.class, IntLiteral.class, LongLiteral.class, RealLiteral.class, FloatLiteral.class,
            BooleanLiteral.class, NullLiteral.class,
            OpEQ.class, OpNE.class, OpLT.class, OpGT.class, OpLE.class, OpGE.class, OpAnd.class, OpOr.class,
            OperatorNot.class, OpPlus.class, OpMinus.class, OpMultiply.class, OpDivide.class, OpModulus.class,
            Ternary.class, Elvis.class, Selection.class, Projection.class,
            // Checked by name below.
            MethodReference.class, VariableReference.class);

    /**
     * Operations one evaluation may perform. SpEL's own default is 10,000, and one evaluation
     * is one charge against the rendering's budget however many it performs (NOTIFY-1); an
     * email template's expressions read a property or compare two values.
     */
    static final int MAX_OPERATIONS = 1_000;

    static final SpelExpressionParser PARSER = new SpelExpressionParser(new SpelParserConfiguration(
            SpelCompilerMode.OFF, null, false, false, 0, MAX_EXPRESSION_CHARS, MAX_OPERATIONS));

    /** {@code __} beside an expression, either end: preprocessing. */
    private static final Pattern PREPROCESSING = Pattern.compile("__\\s*[$*#@~]\\{|}\\s*__");

    /**
     * A Thymeleaf attribute, in either mode and either spelling, and its value, quoted or not.
     * In any case: Thymeleaf reads attribute names in HTML without regard to case, so
     * {@code TH:UTEXT} is {@code th:utext} - and {@code Th:Insert} inserts - to it.
     */
    private static final Pattern ATTRIBUTE = Pattern.compile(
            "(?<![\\w-])(?:th|data-th)[:-]([\\w-]+)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>\\]]+))",
            Pattern.DOTALL | Pattern.CASE_INSENSITIVE);

    /** Text inlined in either mode: {@code [[...]]} and {@code [(...)]}. */
    private static final Pattern INLINED = Pattern.compile("\\[\\[(.*?)]]|\\[\\((.*?)\\)]", Pattern.DOTALL);

    private static final Set<String> INSERTING = Set.of("insert", "replace", "include", "substituteby");

    private SandboxPolicy() {}

    /**
     * Everything in this template the sandbox does not allow, one sentence each and in the
     * order it comes; empty where there is nothing.
     *
     * @param template which template it is, which decides what it may insert from
     * @param part which half it is: the HTML half may not write anything out unescaped
     */
    public static List<String> problems(EmailTemplate template, String source, EmailTemplate.Part part) {
        List<String> problems = new ArrayList<>();
        if (source == null || source.isBlank()) {
            problems.add("A template cannot be empty.");
            return problems;
        }
        if (source.length() > MAX_TEMPLATE_CHARS) {
            problems.add("It is %,d characters long; a template may be at most %,d."
                    .formatted(source.length(), MAX_TEMPLATE_CHARS));
            return problems;
        }
        Set<String> found = new LinkedHashSet<>();
        scanExpressions(source, template, found);
        Matcher preprocessing = PREPROCESSING.matcher(source);
        while (preprocessing.find()) {
            found.add(at(source, preprocessing.start())
                    + "preprocessing (__...__) is not available: it turns text into an expression");
        }
        Matcher attributes = ATTRIBUTE.matcher(source);
        while (attributes.find()) {
            String value = attributes.group(2) != null ? attributes.group(2)
                    : attributes.group(3) != null ? attributes.group(3) : attributes.group(4);
            String name = attributes.group(1).toLowerCase(java.util.Locale.ROOT);
            if (part == EmailTemplate.Part.HTML && name.equals("utext")) {
                found.add(at(source, attributes.start())
                        + "th:utext writes text out unescaped: use th:text, which escapes it");
            }
            if (value.contains("__")) {
                found.add(at(source, attributes.start())
                        + "preprocessing (__...__) is not available: it turns text into an expression");
            }
            String trimmed = value.trim();
            if (INSERTING.contains(name) && !trimmed.startsWith("~{")) {
                fragment(trimmed, template).ifPresent(problem -> found.add(at(source, attributes.start()) + problem));
            }
        }
        Matcher inlined = INLINED.matcher(source);
        while (inlined.find()) {
            if (inlined.group().contains("__")) {
                found.add(at(source, inlined.start())
                        + "preprocessing (__...__) is not available: it turns text into an expression");
            }
            if (part == EmailTemplate.Part.HTML && inlined.group(2) != null) {
                found.add(at(source, inlined.start())
                        + "[(...)] writes text out unescaped in HTML: use [[...]], which escapes it");
            }
        }
        problems.addAll(found);
        return problems;
    }

    /** What is wrong with one expression's contents - the part inside {@code ${...}} - if anything. */
    static List<String> problemsInExpression(String expression) {
        List<String> problems = new ArrayList<>();
        if (expression.length() > MAX_EXPRESSION_CHARS) {
            problems.add("an expression may be at most " + MAX_EXPRESSION_CHARS + " characters");
            return problems;
        }
        if (expression.contains("__")) {
            problems.add("preprocessing (__...__) is not available: it turns text into an expression");
            return problems;
        }
        SpelExpression parsed;
        try {
            parsed = (SpelExpression) PARSER.parseRaw(expression);
        } catch (ParseException | IllegalStateException e) {
            problems.add("\"" + expression + "\" is not an expression: " + firstLine(e.getMessage()));
            return problems;
        }
        walk(parsed.getAST(), problems);
        return problems;
    }

    private static void walk(SpelNode node, List<String> problems) {
        String said = node.toStringAST();
        if (!ALLOWED.contains(node.getClass())) {
            problems.add(describe(node, said));
        } else if (node instanceof MethodReference method && !CALLABLE.contains(method.getName())) {
            problems.add("calling " + method.getName() + "() is not available: read a property instead (\""
                    + said + "\")");
        } else if (node instanceof VariableReference && !VARIABLES.contains(said)) {
            problems.add(said + " is not available: the only variable an email template has is #strings");
        }
        for (int i = 0; i < node.getChildCount(); i++) {
            walk(node.getChild(i), problems);
        }
    }

    private static String describe(SpelNode node, String said) {
        String kind = switch (node.getClass().getSimpleName()) {
            case "TypeReference", "QualifiedIdentifier", "Identifier", "OperatorInstanceof" ->
                    "types (T(...)) are not available";
            case "ConstructorReference" -> "creating objects (new ...) is not available";
            case "BeanReference" -> "beans (@name) are not available";
            case "FunctionReference" -> "functions (#name(...)) are not available";
            case "Assign", "OpInc", "OpDec" -> "changing anything is not available: a template only reads";
            case "OperatorMatches" -> "regular expressions (matches) are not available";
            default -> "\"" + node.getClass().getSimpleName() + "\" is not available in an email template";
        };
        return kind + " (\"" + said + "\")";
    }

    /** Finds each expression, whatever kind, and checks its contents. */
    private static void scanExpressions(String source, EmailTemplate template, Set<String> found) {
        for (int i = 0; i < source.length() - 1; i++) {
            char kind = source.charAt(i);
            if ("$*#@~".indexOf(kind) < 0 || source.charAt(i + 1) != '{') {
                continue;
            }
            int end = closing(source, i + 1);
            if (end < 0) {
                found.add(at(source, i) + "an expression is opened (" + kind + "{) and never closed");
                return;
            }
            String content = source.substring(i + 2, end);
            int start = i;
            switch (kind) {
                case '$', '*' -> problemsInExpression(content).forEach(problem -> found.add(at(source, start) + problem));
                case '#' -> found.add(at(source, start)
                        + "message expressions (#{...}) are not available: write the wording out");
                case '@' -> found.add(at(source, start)
                        + "link expressions (@{...}) are not available: write the address out");
                default -> fragment(content, template).ifPresent(problem -> found.add(at(source, start) + problem));
            }
            // On from just inside it, not past it: a fragment's arguments hold expressions too.
        }
    }

    /**
     * What is wrong with a fragment reference, if anything: where it inserts from. A message
     * inserts from {@code email/fragments}, and the shared parts from nothing - so nothing
     * inserts from itself, and no template can go round for ever.
     */
    private static Optional<String> fragment(String spec, EmailTemplate inserting) {
        String trimmed = spec.trim();
        if (trimmed.isEmpty()) {
            return Optional.empty();
        }
        int separator = trimmed.indexOf("::");
        String template = (separator < 0 ? trimmed : trimmed.substring(0, separator)).trim();
        if (template.isEmpty() || template.equals("this")) {
            return Optional.of("a template cannot insert from itself: it could go round for ever");
        }
        if (template.contains("{") || template.contains("__") || template.contains("'") || template.contains("\"")) {
            return Optional.of("a fragment's template has to be named outright, not worked out (\""
                    + template + "\")");
        }
        if (!FRAGMENT_TEMPLATES.contains(template)) {
            return Optional.of("only email/fragments can be inserted from - not \"" + template + "\"");
        }
        if (inserting == EmailTemplate.FRAGMENTS) {
            return Optional.of("the shared parts cannot insert from themselves: they are what the messages insert");
        }
        return Optional.empty();
    }

    /** The index of the brace closing the one at {@code open}, quotes and nesting allowed for; -1 if none. */
    private static int closing(String source, int open) {
        int depth = 0;
        char quote = 0;
        for (int i = open; i < source.length(); i++) {
            char c = source.charAt(i);
            if (quote != 0) {
                if (c == '\\') {
                    i++;
                } else if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '\'') {
                quote = c;
            } else if (c == '{') {
                depth++;
            } else if (c == '}' && --depth == 0) {
                return i;
            }
        }
        return -1;
    }

    private static String at(String source, int index) {
        int line = 1;
        for (int i = 0; i < index; i++) {
            if (source.charAt(i) == '\n') {
                line++;
            }
        }
        return "Line " + line + ": ";
    }

    private static String firstLine(String message) {
        return message == null ? "" : message.lines().findFirst().orElse("");
    }
}
