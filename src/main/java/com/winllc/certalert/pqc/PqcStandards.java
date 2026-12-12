package com.winllc.certalert.pqc;

import java.io.IOException;
import java.io.InputStream;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * The post-quantum standards, as published: which OIDs name which algorithms, which TLS
 * groups are which, and each framework's milestones. Read from {@code pqc/standards.yml}
 * (or the file {@code cert-alert.pqc.standards-file} names), where every value sits beside
 * the document it was read from, the date it was checked, and whether it could be verified.
 *
 * <p>Nothing here is decided in code. A date that guidance moves is a change to the data
 * file, and the application shows the status the file gives each value - "draft",
 * "unverified" - wherever it uses it.
 */
public final class PqcStandards {

    /** How far a value can be relied on. */
    public enum Status {
        VERIFIED("Verified"),
        DRAFT("Draft"),
        UNVERIFIED("Unverified");

        private final String label;

        Status(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        static Status of(Object value) {
            return value == null ? UNVERIFIED : valueOf(value.toString().trim().toUpperCase(Locale.ROOT));
        }
    }

    /** What an algorithm identifier names. */
    public enum AlgorithmKind {
        SIGNATURE, KEM, COMPOSITE_SIGNATURE
    }

    /** What a TLS key exchange group is. */
    public enum GroupKind {
        HYBRID, PQ, CLASSICAL, OBSOLETE
    }

    /** What happens to an algorithm on a milestone's date. */
    public enum Action {
        DEPRECATED, DISALLOWED, REQUIRED, INFORMATIONAL
    }

    /** Which certificates a milestone is about. */
    public enum Applies {
        CLASSICAL, TRANSITIONAL, PQ_UNAPPROVED
    }

    /** Which use of a key a milestone is about. */
    public enum Use {
        SIGNATURE, KEY_ESTABLISHMENT, ANY
    }

    /** Whether a milestone judges certificates, TLS endpoints, or both. */
    public enum Scope {
        CERTIFICATES, TLS, BOTH;

        public boolean certificates() {
            return this != TLS;
        }

        public boolean tls() {
            return this != CERTIFICATES;
        }
    }

    public record Source(String id, String title, String url, LocalDate checked, Status status, String note) {}

    /**
     * A post-quantum or composite algorithm identifier.
     *
     * @param category NIST security category, where the standard gives one
     * @param strength classical security strength in bits, where it does
     * @param pq for a composite, its post-quantum half
     * @param traditional for a composite, its traditional half
     */
    public record Algorithm(
            String oid,
            String name,
            String family,
            AlgorithmKind kind,
            Integer category,
            Integer strength,
            String pq,
            String traditional,
            String source,
            LocalDate checked,
            Status status) {

        public boolean composite() {
            return kind == AlgorithmKind.COMPOSITE_SIGNATURE;
        }
    }

    public record TlsGroup(
            int code,
            String name,
            GroupKind kind,
            String pq,
            String classical,
            boolean recommended,
            boolean test,
            String source,
            LocalDate checked,
            Status status,
            String note) {

        /** {@code X25519MLKEM768 (0x11EC)}. */
        public String display() {
            return "%s (0x%04X)".formatted(name, code);
        }

        public boolean quantumSafe() {
            return kind == GroupKind.HYBRID || kind == GroupKind.PQ;
        }
    }

    public record SignatureScheme(int code, String name, Status status) {}

    /**
     * A date in a framework.
     *
     * @param date the last day of the period the guidance names
     */
    public record Milestone(
            String id,
            String label,
            LocalDate date,
            Action action,
            Set<Applies> appliesTo,
            Use use,
            Scope scope,
            String source,
            LocalDate checked,
            Status status,
            String quote) {

        public Milestone withDate(LocalDate other) {
            return new Milestone(id, label, other, action, appliesTo, use, scope, source, checked, status, quote);
        }

        /** Whether it changes the standing of anything: the ones a certificate can miss. */
        public boolean binding() {
            return action == Action.DEPRECATED || action == Action.DISALLOWED;
        }
    }

    /**
     * What a framework asks of a TLS endpoint.
     *
     * @param accepted the groups that count as compliant key exchange
     * @param transitional post-quantum groups that count as progress but not as compliant
     * @param preferred what a server should pick when offered it first
     */
    public record TlsPolicy(List<String> accepted, List<String> transitional, List<String> preferred, Status status, String note) {}

    /**
     * A compliance framework.
     *
     * @param minimumClassicalStrength below this many bits of classical strength a key is
     *     not acceptable at all, quantum or not
     * @param minimumClassical per-family minimum key sizes, where the framework states sizes
     * @param approvedPq the post-quantum parameter sets it accepts; empty means every one
     */
    public record Framework(
            String id,
            String name,
            String description,
            String source,
            LocalDate checked,
            Status status,
            String note,
            Integer minimumClassicalStrength,
            Map<String, Integer> minimumClassical,
            String minimumClassicalNote,
            Set<String> approvedPq,
            TlsPolicy tls,
            List<Milestone> milestones) {

        public boolean approves(String pqName) {
            return approvedPq.isEmpty() || approvedPq.contains(pqName);
        }

        public Optional<Milestone> milestone(String milestoneId) {
            return milestones.stream().filter(m -> m.id().equals(milestoneId)).findFirst();
        }

        /** The worst status among the framework and its milestones: what the page warns of. */
        public Status weakestStatus() {
            Status weakest = status;
            for (Milestone milestone : milestones) {
                if (milestone.status().ordinal() > weakest.ordinal()) {
                    weakest = milestone.status();
                }
            }
            return weakest;
        }
    }

    private final String revision;
    private final Map<String, Source> sources;
    private final Map<String, Algorithm> algorithmsByOid;
    private final Map<String, Algorithm> algorithmsByName;
    private final Map<Integer, TlsGroup> groups;
    private final List<SignatureScheme> signatureSchemes;
    private final Map<String, Framework> frameworks;
    private final TreeMap<Integer, Integer> ifcStrength;
    private final TreeMap<Integer, Integer> eccStrength;
    private final Map<String, Integer> eddsaStrength;

    private PqcStandards(
            String revision,
            Map<String, Source> sources,
            List<Algorithm> algorithms,
            List<TlsGroup> groups,
            List<SignatureScheme> signatureSchemes,
            List<Framework> frameworks,
            TreeMap<Integer, Integer> ifcStrength,
            TreeMap<Integer, Integer> eccStrength,
            Map<String, Integer> eddsaStrength) {
        this.revision = revision;
        this.sources = sources;
        this.algorithmsByOid = new LinkedHashMap<>();
        this.algorithmsByName = new LinkedHashMap<>();
        for (Algorithm algorithm : algorithms) {
            algorithmsByOid.put(algorithm.oid(), algorithm);
            algorithmsByName.put(normalise(algorithm.name()), algorithm);
        }
        this.groups = new LinkedHashMap<>();
        groups.forEach(group -> this.groups.put(group.code(), group));
        this.signatureSchemes = List.copyOf(signatureSchemes);
        this.frameworks = new LinkedHashMap<>();
        frameworks.forEach(framework -> this.frameworks.put(framework.id(), framework));
        this.ifcStrength = ifcStrength;
        this.eccStrength = eccStrength;
        this.eddsaStrength = eddsaStrength;
    }

    /** The longest a framework's id may be (pqc_policy_setting.framework, VARCHAR(64), and others). */
    static final int MAX_FRAMEWORK_ID = 64;

    /** The bundled file, read once, for naming an algorithm a provider only knew by its OID. */
    private static final class Bundled {
        static final PqcStandards INSTANCE = bundled();
    }

    /** The standard name for a post-quantum or composite OID, from the bundled file. */
    public static Optional<String> bundledName(String oid) {
        return oid == null ? Optional.empty() : Bundled.INSTANCE.algorithm(oid).map(Algorithm::name);
    }

    /** The file shipped in the jar. */
    public static PqcStandards bundled() {
        try (InputStream in = PqcStandards.class.getResourceAsStream("/pqc/standards.yml")) {
            if (in == null) {
                throw new IllegalStateException("pqc/standards.yml is missing from the classpath");
            }
            return read(in);
        } catch (IOException e) {
            throw new IllegalStateException("Could not read pqc/standards.yml", e);
        }
    }

    /**
     * Reads a standards file.
     *
     * @throws IllegalArgumentException where a value is missing or not what it should be:
     *     a standards file that does not read is refused at start-up, not discovered later
     */
    @SuppressWarnings("unchecked")
    public static PqcStandards read(InputStream in) {
        Map<String, Object> root = new Yaml(new SafeConstructor(new LoaderOptions())).load(in);
        if (root == null) {
            throw new IllegalArgumentException("The standards file is empty");
        }
        Map<String, Source> sources = new LinkedHashMap<>();
        map(root, "sources").forEach((id, value) -> {
            Map<String, Object> source = (Map<String, Object>) value;
            sources.put(id, new Source(
                    id, text(source, "title"), text(source, "url"), date(source, "checked"),
                    Status.of(source.get("status")), optionalText(source, "note")));
        });

        List<Algorithm> algorithms = new ArrayList<>();
        for (Map<String, Object> entry : list(root, "algorithms")) {
            algorithms.add(new Algorithm(
                    text(entry, "oid"),
                    text(entry, "name"),
                    text(entry, "family"),
                    AlgorithmKind.valueOf(text(entry, "kind")),
                    integer(entry, "category"),
                    integer(entry, "strength"),
                    optionalText(entry, "pq"),
                    optionalText(entry, "traditional"),
                    known(sources, text(entry, "source")),
                    date(entry, "checked"),
                    Status.of(entry.get("status"))));
        }

        List<TlsGroup> groups = new ArrayList<>();
        for (Map<String, Object> entry : list(root, "tls-groups")) {
            groups.add(new TlsGroup(
                    integer(entry, "code"),
                    text(entry, "name"),
                    GroupKind.valueOf(text(entry, "kind")),
                    optionalText(entry, "pq"),
                    optionalText(entry, "classical"),
                    Boolean.TRUE.equals(entry.get("recommended")),
                    Boolean.TRUE.equals(entry.get("test")),
                    known(sources, text(entry, "source")),
                    date(entry, "checked"),
                    Status.of(entry.get("status")),
                    optionalText(entry, "note")));
        }

        List<SignatureScheme> schemes = new ArrayList<>();
        for (Map<String, Object> entry : list(root, "tls-signature-schemes")) {
            schemes.add(new SignatureScheme(integer(entry, "code"), text(entry, "name"), Status.of(entry.get("status"))));
        }

        Map<String, Object> strength = map(root, "classical-strength");
        // Keys read as numbers where they are numbers, so every key is taken as an Object.
        TreeMap<Integer, Integer> ifc = new TreeMap<>();
        ((Map<?, ?>) map(strength, "ifc-ffc")).forEach((size, bits) -> ifc.put(Integer.valueOf(size.toString()), ((Number) bits).intValue()));
        TreeMap<Integer, Integer> ecc = new TreeMap<>();
        ((Map<?, ?>) map(strength, "ecc")).forEach((size, bits) -> ecc.put(Integer.valueOf(size.toString()), ((Number) bits).intValue()));
        Map<String, Integer> eddsa = new LinkedHashMap<>();
        ((Map<?, ?>) map(strength, "eddsa")).forEach((name, bits) -> eddsa.put(name.toString().toLowerCase(Locale.ROOT), ((Number) bits).intValue()));

        List<Framework> frameworks = new ArrayList<>();
        for (Map<String, Object> entry : list(root, "frameworks")) {
            frameworks.add(framework(entry, sources, groups));
        }
        if (frameworks.isEmpty()) {
            throw new IllegalArgumentException("The standards file names no framework");
        }
        return new PqcStandards(
                text(root, "revision"), sources, algorithms, groups, schemes, frameworks, ifc, ecc, eddsa);
    }

    @SuppressWarnings("unchecked")
    private static Framework framework(Map<String, Object> entry, Map<String, Source> sources, List<TlsGroup> groups) {
        List<Milestone> milestones = new ArrayList<>();
        for (Map<String, Object> milestone : list(entry, "milestones")) {
            Set<Applies> applies = new LinkedHashSet<>();
            Object appliesTo = milestone.get("applies-to");
            if (appliesTo instanceof Collection<?> values) {
                values.forEach(value -> applies.add(Applies.valueOf(value.toString())));
            }
            milestones.add(new Milestone(
                    text(milestone, "id"),
                    text(milestone, "label"),
                    date(milestone, "date"),
                    Action.valueOf(text(milestone, "action")),
                    Set.copyOf(applies),
                    Use.valueOf(text(milestone, "use")),
                    Scope.valueOf(text(milestone, "scope")),
                    known(sources, text(milestone, "source")),
                    date(milestone, "checked"),
                    Status.of(milestone.get("status")),
                    optionalText(milestone, "quote")));
        }
        milestones.sort(java.util.Comparator.comparing(Milestone::date));

        Set<String> approved = new LinkedHashSet<>();
        Object approvedPq = entry.get("approved-pq");
        if (approvedPq instanceof Collection<?> values) {
            values.forEach(value -> approved.add(value.toString()));
        }
        Map<String, Integer> minimums = new LinkedHashMap<>();
        Object minimum = entry.get("minimum-classical");
        if (minimum instanceof Map<?, ?> sizes) {
            sizes.forEach((family, bits) -> minimums.put(family.toString().toUpperCase(Locale.ROOT), ((Number) bits).intValue()));
        }

        Map<String, Object> tls = entry.get("tls") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        Set<String> groupNames = new LinkedHashSet<>();
        groups.forEach(group -> groupNames.add(group.name()));
        TlsPolicy policy = new TlsPolicy(
                groupNames(tls, "accepted-groups", groupNames),
                groupNames(tls, "transitional-groups", groupNames),
                groupNames(tls, "preferred-groups", groupNames),
                tls.get("status") == null ? Status.of(entry.get("status")) : Status.of(tls.get("status")),
                optionalText(tls, "note"));

        return new Framework(
                frameworkId(entry),
                text(entry, "name"),
                text(entry, "description"),
                known(sources, text(entry, "source")),
                date(entry, "checked"),
                Status.of(entry.get("status")),
                optionalText(entry, "note"),
                integer(entry, "minimum-classical-strength"),
                Map.copyOf(minimums),
                optionalText(entry, "minimum-classical-note"),
                Set.copyOf(approved),
                policy,
                List.copyOf(milestones));
    }

    private static List<String> groupNames(Map<String, Object> tls, String key, Set<String> known) {
        Object value = tls.get(key);
        if (!(value instanceof Collection<?> names)) {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        for (Object name : names) {
            if (!known.contains(name.toString())) {
                throw new IllegalArgumentException("'" + name + "' is not a TLS group the standards file lists");
            }
            result.add(name.toString());
        }
        return List.copyOf(result);
    }

    // -------------------------------------------------------------------------------------
    // What the rest of the application asks
    // -------------------------------------------------------------------------------------

    public String revision() {
        return revision;
    }

    public Optional<Algorithm> algorithm(String oid) {
        return oid == null ? Optional.empty() : Optional.ofNullable(algorithmsByOid.get(oid.trim()));
    }

    /** By name, as a provider might spell it: {@code ML-DSA-65}, {@code mldsa65}, {@code ml-dsa-65}. */
    public Optional<Algorithm> algorithmNamed(String name) {
        return name == null ? Optional.empty() : Optional.ofNullable(algorithmsByName.get(normalise(name)));
    }

    public Collection<Algorithm> algorithms() {
        return algorithmsByOid.values();
    }

    public Optional<TlsGroup> group(int code) {
        return Optional.ofNullable(groups.get(code));
    }

    public Optional<TlsGroup> group(String name) {
        return groups.values().stream().filter(group -> group.name().equalsIgnoreCase(name)).findFirst();
    }

    public Collection<TlsGroup> groups() {
        return groups.values();
    }

    /** The post-quantum groups the endpoint test asks about one at a time, in the file's order. */
    public List<TlsGroup> testedGroups() {
        return groups.values().stream().filter(TlsGroup::test).toList();
    }

    public List<SignatureScheme> signatureSchemes() {
        return signatureSchemes;
    }

    public Collection<Framework> frameworks() {
        return frameworks.values();
    }

    public Optional<Framework> framework(String id) {
        return id == null ? Optional.empty() : Optional.ofNullable(frameworks.get(id));
    }

    public Collection<Source> sources() {
        return sources.values();
    }

    public Optional<Source> source(String id) {
        return Optional.ofNullable(sources.get(id));
    }

    /**
     * Classical security strength of an RSA, DSA or DH key of this size (SP 800-57 Part 1
     * Table 2): the row for the largest listed size it reaches, 0 below the smallest.
     */
    public int ifcStrength(int bits) {
        Map.Entry<Integer, Integer> row = ifcStrength.floorEntry(bits);
        return row == null ? 0 : row.getValue();
    }

    /** The same for an elliptic-curve key, by the size of its order (the field size, for the prime curves). */
    public int eccStrength(int bits) {
        Map.Entry<Integer, Integer> row = eccStrength.floorEntry(bits);
        return row == null ? 0 : row.getValue();
    }

    /** Ed25519 or Ed448; null for a name this does not know. */
    public Integer eddsaStrength(String curve) {
        return curve == null ? null : eddsaStrength.get(curve.toLowerCase(Locale.ROOT));
    }

    static String normalise(String name) {
        return name.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9+]", "");
    }

    // -------------------------------------------------------------------------------------
    // Reading YAML strictly
    // -------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Map<String, Object> parent, String key) {
        Object value = parent.get(key);
        if (!(value instanceof Map<?, ?>)) {
            throw new IllegalArgumentException("'" + key + "' is missing from the standards file");
        }
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> parent, String key) {
        Object value = parent.get(key);
        if (!(value instanceof List<?>)) {
            throw new IllegalArgumentException("'" + key + "' is missing from the standards file");
        }
        return (List<Map<String, Object>>) value;
    }

    private static String text(Map<String, Object> entry, String key) {
        Object value = entry.get(key);
        if (value == null || value.toString().isBlank()) {
            throw new IllegalArgumentException("'" + key + "' is missing from " + entry);
        }
        return value.toString().trim();
    }

    /**
     * A framework's id: kept in columns of {@value #MAX_FRAMEWORK_ID} characters, and the start
     * of the policy key every certificate is stamped with, which is cut to fit its own column
     * on the way in and compared whole. An id that would not fit failed every write naming it,
     * and had every walk classify every certificate again; refused here, at start-up, instead.
     */
    private static String frameworkId(Map<String, Object> entry) {
        String id = text(entry, "id");
        if (id.length() > MAX_FRAMEWORK_ID || !id.matches("[a-z0-9.-]+")) {
            throw new IllegalArgumentException("The framework id '%s' is not one: up to %d characters, of a-z, 0-9, '.' and '-'"
                    .formatted(id, MAX_FRAMEWORK_ID));
        }
        return id;
    }

    private static String optionalText(Map<String, Object> entry, String key) {
        Object value = entry.get(key);
        return value == null || value.toString().isBlank() ? null : value.toString().trim();
    }

    private static Integer integer(Map<String, Object> entry, String key) {
        Object value = entry.get(key);
        return value instanceof Number number ? Integer.valueOf(number.intValue()) : null;
    }

    private static LocalDate date(Map<String, Object> entry, String key) {
        try {
            return LocalDate.parse(text(entry, key));
        } catch (java.time.format.DateTimeParseException e) {
            throw new IllegalArgumentException("'" + key + "' is not a date in " + entry, e);
        }
    }

    private static String known(Map<String, Source> sources, String id) {
        if (!sources.containsKey(id)) {
            throw new IllegalArgumentException("'" + id + "' is not a source the standards file lists");
        }
        return id;
    }
}
