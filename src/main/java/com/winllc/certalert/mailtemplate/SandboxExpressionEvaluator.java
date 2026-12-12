package com.winllc.certalert.mailtemplate;

import com.winllc.certalert.service.ExpiryDigest;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.core.convert.TypeDescriptor;
import org.springframework.expression.AccessException;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.EvaluationException;
import org.springframework.expression.Expression;
import org.springframework.expression.MethodExecutor;
import org.springframework.expression.MethodResolver;
import org.springframework.expression.PropertyAccessor;
import org.springframework.expression.TypedValue;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.thymeleaf.context.IExpressionContext;
import org.thymeleaf.context.ITemplateContext;
import org.thymeleaf.engine.IterationStatusVar;
import org.thymeleaf.exceptions.TemplateProcessingException;
import org.thymeleaf.standard.expression.IStandardConversionService;
import org.thymeleaf.standard.expression.IStandardVariableExpression;
import org.thymeleaf.standard.expression.IStandardVariableExpressionEvaluator;
import org.thymeleaf.standard.expression.StandardExpressionExecutionContext;
import org.thymeleaf.standard.expression.StandardExpressions;

/**
 * Evaluates {@code ${...}} and {@code *{...}} in an email template, and can do nothing else.
 *
 * <p>The second wall (the first is {@link SandboxPolicy}, which this checks again). Thymeleaf
 * hands every variable expression to one evaluator, and the one Spring configures runs SpEL
 * with a full {@code StandardEvaluationContext}: beans, types, constructors, any method of any
 * object. This one evaluates in a {@link SimpleEvaluationContext} built from nothing:
 *
 * <ul>
 *   <li>no bean resolver, so {@code @name} has nothing to find;
 *   <li>no type locator, so {@code T(...)} cannot name a class, and a simple context cannot
 *       construct one anyway;
 *   <li>properties read only from the round-up itself - {@link ExpiryDigest}, its entries, and
 *       Thymeleaf's iteration status - through their own getters, by name, and never
 *       {@code getClass()}; reading a property of anything else (a string, a date) is an error;
 *   <li>methods resolved only on {@link SandboxStrings}, as {@code #strings}, and a collection's
 *       {@code size()} and {@code isEmpty()};
 *   <li>no assignment, and the variables in scope are the ones the template was given -
 *       {@code digest}, and whatever the template itself names with {@code th:each},
 *       {@code th:with} or a fragment's parameters. A name that is none of those is null, as it
 *       always has been in these templates.
 * </ul>
 *
 * <p>Results are written out by Thymeleaf as before: escaped in HTML, as they are in text.
 */
final class SandboxExpressionEvaluator implements IStandardVariableExpressionEvaluator {

    /** The types a template may read properties of. */
    private static final Set<Class<?>> READABLE = Set.of(ExpiryDigest.class, ExpiryDigest.Entry.class, IterationStatusVar.class);

    /** Parsed expressions kept, so a run of thousands parses each once. Bounded: templates are. */
    private static final int CACHE_LIMIT = 2_000;

    private final Map<String, Expression> parsed = new ConcurrentHashMap<>();

    @Override
    public Object evaluate(
            IExpressionContext context,
            IStandardVariableExpression expression,
            StandardExpressionExecutionContext execution) {
        RenderBudget.evaluating();
        String text = expression.getExpression();
        Expression compiled = parsed.get(text);
        if (compiled == null) {
            // Checked again here, whatever the policy said of the template: this is the
            // evaluator a forbidden expression would reach, however it got there.
            List<String> problems = SandboxPolicy.problemsInExpression(text);
            if (!problems.isEmpty()) {
                throw new TemplateProcessingException("Not allowed in an email template: " + problems.getFirst());
            }
            compiled = SandboxPolicy.PARSER.parseExpression(text);
            if (parsed.size() >= CACHE_LIMIT) {
                parsed.clear();
            }
            parsed.put(text, compiled);
        }

        Object root = new Scope(context);
        if (expression.getUseSelectionAsRoot()
                && context instanceof ITemplateContext template
                && template.hasSelectionTarget()) {
            root = template.getSelectionTarget();
        }
        Object result;
        try {
            result = compiled.getValue(contextFor(root));
            RenderBudget.produced(result);
        } catch (EvaluationException e) {
            throw new TemplateProcessingException(
                    "Could not evaluate \"" + text + "\": " + e.getMessage(), e);
        }
        if (execution.getForbidUnsafeExpressionResults()
                && result != null && !(result instanceof Number) && !(result instanceof Boolean)) {
            throw new TemplateProcessingException(
                    "Only a number or true/false can be written here, and \"" + text + "\" is neither");
        }
        if (!execution.getPerformTypeConversion()) {
            return result;
        }
        IStandardConversionService conversion = StandardExpressions.getConversionService(context.getConfiguration());
        return conversion.convert(context, result, String.class);
    }

    /**
     * What an expression is evaluated in: the root it starts from, {@code #strings}, and the
     * accessors and methods above - and no bean resolver, type locator or constructor
     * resolver, which a simple context has no way to be given.
     */
    static SimpleEvaluationContext contextFor(Object root) {
        SimpleEvaluationContext evaluation = SimpleEvaluationContext
                .forPropertyAccessors(ScopeAccessor.INSTANCE, ModelAccessor.INSTANCE)
                .withMethodResolvers(Methods.INSTANCE)
                .withAssignmentDisabled()
                .withRootObject(root)
                .build();
        evaluation.setVariable("strings", SandboxStrings.INSTANCE);
        return evaluation;
    }

    /** The top of an expression: the variables in scope, and nothing behind them. */
    record Scope(IExpressionContext context) {}

    /** Reads {@code digest}, {@code entry} and the rest from the template's variables. */
    private static final class ScopeAccessor implements PropertyAccessor {

        static final ScopeAccessor INSTANCE = new ScopeAccessor();

        @Override
        public Class<?>[] getSpecificTargetClasses() {
            return new Class<?>[] {Scope.class};
        }

        @Override
        public boolean canRead(EvaluationContext context, Object target, String name) {
            return target instanceof Scope;
        }

        @Override
        public TypedValue read(EvaluationContext context, Object target, String name) {
            // A name nobody set is null, not an error: a template may test for a variable a
            // deployment's own version of the model would have carried.
            Object value = ((Scope) target).context().getVariable(name);
            return value == null ? TypedValue.NULL : new TypedValue(value);
        }

        @Override
        public boolean canWrite(EvaluationContext context, Object target, String name) {
            return false;
        }

        @Override
        public void write(EvaluationContext context, Object target, String name, Object newValue)
                throws AccessException {
            throw new AccessException("An email template cannot change anything");
        }
    }

    /** Reads the round-up's own properties, by their getters, and nothing else's. */
    private static final class ModelAccessor implements PropertyAccessor {

        static final ModelAccessor INSTANCE = new ModelAccessor();

        /** Getter by property name, per type, worked out once. */
        private static final Map<Class<?>, Map<String, Method>> GETTERS = new ConcurrentHashMap<>();

        @Override
        public Class<?>[] getSpecificTargetClasses() {
            return READABLE.toArray(Class<?>[]::new);
        }

        @Override
        public boolean canRead(EvaluationContext context, Object target, String name) {
            return target != null && getter(target.getClass(), name) != null;
        }

        @Override
        public TypedValue read(EvaluationContext context, Object target, String name) throws AccessException {
            Method getter = getter(target.getClass(), name);
            if (getter == null) {
                throw new AccessException("No property " + name);
            }
            try {
                Object value = getter.invoke(target);
                return value == null ? TypedValue.NULL : new TypedValue(value);
            } catch (IllegalAccessException | InvocationTargetException e) {
                throw new AccessException("Could not read " + name, e);
            }
        }

        @Override
        public boolean canWrite(EvaluationContext context, Object target, String name) {
            return false;
        }

        @Override
        public void write(EvaluationContext context, Object target, String name, Object newValue)
                throws AccessException {
            throw new AccessException("An email template cannot change anything");
        }

        private static Method getter(Class<?> type, String name) {
            if (!READABLE.contains(type)) {
                return null;
            }
            return GETTERS.computeIfAbsent(type, ModelAccessor::gettersOf).get(name);
        }

        /** The public, no-argument getters the type itself declares - so never getClass(). */
        private static Map<String, Method> gettersOf(Class<?> type) {
            Map<String, Method> getters = new HashMap<>();
            for (Method method : type.getDeclaredMethods()) {
                int modifiers = method.getModifiers();
                if (!Modifier.isPublic(modifiers) || Modifier.isStatic(modifiers)
                        || method.getParameterCount() > 0 || method.getReturnType() == void.class) {
                    continue;
                }
                String name = method.getName();
                String property = name.startsWith("get") && name.length() > 3 ? name.substring(3)
                        : name.startsWith("is") && name.length() > 2 ? name.substring(2)
                        : null;
                if (property != null) {
                    method.setAccessible(true);
                    getters.put(property.substring(0, 1).toLowerCase(Locale.ROOT) + property.substring(1), method);
                }
            }
            return Map.copyOf(getters);
        }
    }

    /** {@code #strings}' methods, and a collection's size; nothing else can be called. */
    private static final class Methods implements MethodResolver {

        static final Methods INSTANCE = new Methods();

        @Override
        public MethodExecutor resolve(
                EvaluationContext context, Object target, String name, List<TypeDescriptor> argumentTypes) {
            if (target instanceof SandboxStrings) {
                return switch (name) {
                    case "listJoin", "abbreviate" -> argumentTypes.size() == 2 ? new Call(name) : null;
                    case "isEmpty", "toUpperCase", "toLowerCase" -> argumentTypes.size() == 1 ? new Call(name) : null;
                    default -> null;
                };
            }
            if (target instanceof Collection<?> && argumentTypes.isEmpty()
                    && (name.equals("size") || name.equals("isEmpty"))) {
                return new Call(name);
            }
            return null;
        }
    }

    /** One allowed call, written out rather than found by reflection. */
    private record Call(String name) implements MethodExecutor {

        @Override
        public TypedValue execute(EvaluationContext context, Object target, Object... arguments) {
            Object value = switch (target) {
                case SandboxStrings strings -> switch (name) {
                    case "listJoin" -> strings.listJoin(arguments[0], arguments[1]);
                    case "abbreviate" -> strings.abbreviate(arguments[0], arguments[1]);
                    case "isEmpty" -> strings.isEmpty(arguments[0]);
                    case "toUpperCase" -> strings.toUpperCase(arguments[0]);
                    default -> strings.toLowerCase(arguments[0]);
                };
                case Collection<?> collection -> name.equals("size") ? collection.size() : collection.isEmpty();
                default -> throw new IllegalStateException("Not callable: " + name);
            };
            return new TypedValue(value);
        }
    }
}
