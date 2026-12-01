package passwordstrength;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Estimates how many guesses a smart attacker needs to crack a password.
 *
 * <p>Instead of counting character classes ("has a symbol, so it's strong"), it finds the
 * patterns people really use (common passwords, words, l33t, keyboard walks, repeats,
 * sequences, dates), then picks the cheapest way an attacker could build the password from them.
 */
public final class PasswordAnalyzer {
    /** Longer inputs are truncated for analysis; 128 chars is already far beyond cracking range. */
    static final int MAX_LENGTH = 128;

    // guesses/second for each attacker model
    private static final String[] SCENARIOS = {
            "online, throttled (100/hour)",
            "online, no throttling (10/s)",
            "offline, slow hash e.g. bcrypt (10k/s)",
            "offline, fast hash e.g. MD5 on GPUs (10B/s)"};
    private static final double[] RATES = {100.0 / 3600, 10, 1e4, 1e10};

    /** Guess thresholds for scores 1..4. */
    private static final double[] SCORE_LIMITS = {1e5, 1e9, 1e12, 1e16};
    private static final String[] LABELS = {"Very weak", "Weak", "Fair", "Strong", "Very strong"};

    private final Matchers matchers;
    private final boolean usesLeakList;
    private final Map<String, Double> unitCache = new HashMap<>();

    /** Built-in lists, plus the bundled RockYou top-100k list when it is on the classpath. */
    public PasswordAnalyzer() {
        this(Dictionaries.builtIn(true));
    }

    /** @param includeLeakList false to skip the bundled RockYou list (faster start, weaker coverage) */
    public PasswordAnalyzer(boolean includeLeakList) {
        this(Dictionaries.builtIn(includeLeakList));
    }

    /** Built-in lists plus an extra ranked password list (one per line, most common first). */
    public PasswordAnalyzer(Path extraPasswordList) throws IOException {
        this(Dictionaries.load(extraPasswordList, true));
    }

    public PasswordAnalyzer(Path extraPasswordList, boolean includeLeakList) throws IOException {
        this(Dictionaries.load(extraPasswordList, includeLeakList));
    }

    private PasswordAnalyzer(Dictionaries dictionaries) {
        this.matchers = new Matchers(dictionaries, this::unitGuesses);
        this.usesLeakList = dictionaries.hasLeakList;
    }

    /** True when the bundled RockYou list was found and loaded. */
    public boolean usesLeakList() {
        return usesLeakList;
    }

    public Result analyze(String password) {
        if (password == null || password.isEmpty()) {
            return new Result(0, LABELS[0], 1, 0, crackTimes(1), List.of(),
                    "Enter a password.", List.of(), 0);
        }
        String pw = password.length() > MAX_LENGTH ? password.substring(0, MAX_LENGTH) : password;
        Estimate est = estimate(pw);
        int score = score(est.guesses);
        List<String> suggestions = new ArrayList<>();
        String warning = feedback(password, est, score, suggestions);
        return new Result(score, LABELS[score], est.guesses, log2(est.guesses),
                crackTimes(est.guesses), est.sequence, warning, suggestions, password.length());
    }

    // ---------------------------------------------------------------- core estimate

    private record Estimate(double guesses, List<Match> sequence) {
    }

    private double unitGuesses(String unit) {
        synchronized (unitCache) {
            Double cached = unitCache.get(unit);
            if (cached != null) return cached;
        }
        double g = estimate(unit).guesses;
        synchronized (unitCache) {
            unitCache.put(unit, g);
        }
        return g;
    }

    /**
     * Dynamic programming over the password: for every end position and every number of
     * patterns used, remember the cheapest product of guesses (zxcvbn's approach).
     */
    @SuppressWarnings({"unchecked", "rawtypes"})
    private Estimate estimate(String pw) {
        int n = pw.length();
        double pool = cardinality(pw);

        List<Match>[] byEnd = new List[n];
        for (int k = 0; k < n; k++) byEnd[k] = new ArrayList<>();
        for (Match m : matchers.all(pw)) byEnd[m.j()].add(m);
        // brute force is always available, for any span
        for (int i = 0; i < n; i++) {
            for (int j = i; j < n; j++) {
                byEnd[j].add(new Match("bruteforce", i, j, pw.substring(i, j + 1),
                        Math.pow(pool, j - i + 1), 0, false));
            }
        }

        double[][] best = new double[n][n + 2];
        Match[][] back = new Match[n][n + 2];
        for (double[] row : best) Arrays.fill(row, Double.POSITIVE_INFINITY);

        for (int k = 0; k < n; k++) {
            for (Match m : byEnd[k]) {
                if (m.i() == 0) {
                    relax(best, back, k, 1, m.guesses(), m);
                } else {
                    for (int l = 1; l <= m.i(); l++) {
                        double prev = best[m.i() - 1][l];
                        if (prev != Double.POSITIVE_INFINITY) relax(best, back, k, l + 1, prev * m.guesses(), m);
                    }
                }
            }
        }

        // Penalise many-piece decompositions slightly: l! orderings plus a flat cost per extra piece.
        double bestTotal = Double.POSITIVE_INFINITY;
        int bestL = 1;
        double fact = 1;
        for (int l = 1; l <= n; l++) {
            fact *= l;
            double p = best[n - 1][l];
            if (p == Double.POSITIVE_INFINITY) continue;
            double total = fact * p + Math.pow(10000, l - 1);
            if (total < bestTotal) {
                bestTotal = total;
                bestL = l;
            }
        }

        List<Match> seq = new ArrayList<>();
        int k = n - 1, l = bestL;
        while (k >= 0 && l >= 1) {
            Match m = back[k][l];
            seq.add(m);
            k = m.i() - 1;
            l--;
        }
        Collections.reverse(seq);
        return new Estimate(bestTotal, seq);
    }

    private static void relax(double[][] best, Match[][] back, int k, int l, double value, Match m) {
        if (value < best[k][l]) {
            best[k][l] = value;
            back[k][l] = m;
        }
    }

    /** Size of the alphabet a brute-force attacker would need for this password. */
    static int cardinality(String pw) {
        boolean lower = false, upper = false, digit = false, symbol = false, other = false;
        for (int k = 0; k < pw.length(); k++) {
            char c = pw.charAt(k);
            if (c >= 'a' && c <= 'z') lower = true;
            else if (c >= 'A' && c <= 'Z') upper = true;
            else if (c >= '0' && c <= '9') digit = true;
            else if (c < 128) symbol = true;
            else other = true;
        }
        int size = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
        return Math.max(size, 10);
    }

    // ---------------------------------------------------------------- scoring + presentation

    static int score(double guesses) {
        int s = 0;
        for (double limit : SCORE_LIMITS) if (guesses >= limit) s++;
        return s;
    }

    private static double log2(double x) {
        return Math.log(Math.max(x, 1)) / Math.log(2);
    }

    private static Map<String, String> crackTimes(double guesses) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < SCENARIOS.length; i++) m.put(SCENARIOS[i], humanize(guesses / RATES[i]));
        return m;
    }

    static String humanize(double seconds) {
        if (Double.isInfinite(seconds)) return "effectively never";
        if (seconds < 1) return "instantly";
        double minute = 60, hour = 3600, day = 86400, month = day * 30.4, year = day * 365.25;
        if (seconds < minute) return plural(seconds, "second");
        if (seconds < hour) return plural(seconds / minute, "minute");
        if (seconds < day) return plural(seconds / hour, "hour");
        if (seconds < month) return plural(seconds / day, "day");
        if (seconds < year) return plural(seconds / month, "month");
        double years = seconds / year;
        if (years < 100) return plural(years, "year");
        if (years < 1e4) return "centuries";
        return String.format("~%.0e years", years);
    }

    private static String plural(double v, String unit) {
        long n = Math.round(v);
        return n + " " + unit + (n == 1 ? "" : "s");
    }

    private String feedback(String pw, Estimate est, int score, List<String> suggestions) {
        if (score >= 3) return "";
        String warning = "";

        // the pattern that contributes the most to cracking speed is the one worth talking about
        Match main = null;
        for (Match m : est.sequence) {
            if (m.pattern().equals("bruteforce")) continue;
            if (main == null || m.token().length() > main.token().length()) main = m;
        }
        if (main != null) {
            switch (main.pattern()) {
                case "password" -> {
                    warning = main.rank() <= 100 ? "This is one of the most commonly used passwords."
                            : main.rank() <= 10_000 ? "This is a very common password."
                            : "This is similar to a commonly used password.";
                    if (main.leet()) suggestions.add("Predictable substitutions like '@' for 'a' or '0' for 'o' barely help.");
                    if (Matchers.caseMultiplier(main.token()) > 1)
                        suggestions.add("Capitalising the first or last letter barely helps.");
                }
                case "word" -> {
                    warning = est.sequence.size() == 1 ? "A single word is easy to guess."
                            : "Common words are easy to guess, even with small tweaks.";
                    suggestions.add("Add more unrelated words: a passphrase of 4+ random words is both strong and memorable.");
                }
                case "spatial" -> {
                    warning = "Keyboard patterns like 'qwerty' or 'asdf' are easy to guess.";
                    suggestions.add("Avoid walking along the keyboard; random characters beat patterns.");
                }
                case "repeat" -> {
                    warning = "Repeats like 'aaa' or 'abcabc' are easy to guess.";
                    suggestions.add("Avoid repeated characters or words.");
                }
                case "sequence" -> {
                    warning = "Sequences like 'abc' or '6543' are easy to guess.";
                    suggestions.add("Avoid sequences of consecutive letters or numbers.");
                }
                case "year", "date" -> {
                    warning = "Years and dates are easy to guess.";
                    suggestions.add("Avoid dates and years, especially ones connected to you.");
                }
                default -> {
                }
            }
        }
        if (warning.isEmpty() && score < 3) warning = "This password is too short or too predictable.";
        if (pw.length() < 12) suggestions.add("Use at least 12 characters. Length matters more than special symbols.");
        suggestions.add("Let a password manager generate a unique random password for each site.");
        return warning;
    }
}
