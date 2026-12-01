package passwordstrength;

import java.util.List;
import java.util.function.Supplier;

/** Dependency-free test runner: `./build.sh test`. */
public final class Tests {
    private static int passed = 0, failed = 0;
    private static final PasswordAnalyzer A = new PasswordAnalyzer();

    public static void main(String[] args) {
        // --- the classics must be rejected
        atMost("password", 0);
        atMost("123456", 0);
        atMost("qwerty", 0);
        atMost("iloveyou", 0);

        // --- "looks complex" but is predictable
        atMost("P@ssw0rd!", 1);
        atMost("Password123!", 1);
        atMost("Summer2024!", 2);
        atMost("qwertyuiop", 1);
        atMost("1qaz2wsx", 1);
        atMost("abcdefgh", 1);
        atMost("aaaaaaaaaaaa", 1);
        atMost("abcabcabcabc", 1);
        atMost("25/12/1999", 1);
        atMost("19871987", 1);
        atMost("Wint3r#2024", 2);

        // --- genuinely strong
        atLeast("vK9#mQ2$xL7!pR4z", 4);
        atLeast("correct horse battery staple", 3);
        atLeast("purple-giraffe-lantern-tomato-47", 3);

        // --- pattern identification
        hasPattern("p4ssw0rd", "password");
        hasPattern("edcrfvtgb", "spatial");
        hasPattern("1993", "year");
        hasPattern("zzzzzz", "repeat");
        hasPattern("98765", "sequence");
        check("l33t flagged", () -> A.analyze("p@ssw0rd").patterns().stream().anyMatch(Match::leet));

        // --- properties
        check("longer random is stronger",
                () -> A.analyze("kX7#qP2$mZ9!vB4&wN").guesses() > A.analyze("kX7#qP2$").guesses());
        check("case tweak cheap", () -> A.analyze("Password").guesses() < 10 * A.analyze("password").guesses());
        check("score in range", () -> {
            for (String s : new String[]{"a", "ab", "abc", "Zx9!", "üñíçødé-pässwörd-12"}) {
                int sc = A.analyze(s).score();
                if (sc < 0 || sc > 4) return false;
            }
            return true;
        });
        check("empty is safe", () -> A.analyze("").score() == 0 && A.analyze(null).score() == 0);
        check("unicode is safe", () -> A.analyze("пароль123").length() == 9);
        check("very long input finishes", () -> {
            long t = System.currentTimeMillis();
            Result r = A.analyze("a".repeat(5000));
            Result r2 = A.analyze("ab1!".repeat(100));
            return System.currentTimeMillis() - t < 5000 && r.score() <= 1 && r2.score() <= 1;
        });
        check("weak password gets advice", () -> {
            Result r = A.analyze("password");
            return !r.warning().isEmpty() && !r.suggestions().isEmpty();
        });
        check("strong password gets no warning", () -> A.analyze("vK9#mQ2$xL7!pR4z").warning().isEmpty());
        check("crack times present", () -> A.analyze("password").crackTimes().size() == 4);

        // --- helpers
        check("sha1 vector", () -> BreachChecker.sha1Hex("password").equals("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"));
        check("humanize", () -> PasswordAnalyzer.humanize(0.2).equals("instantly")
                && PasswordAnalyzer.humanize(90).equals("2 minutes")
                && PasswordAnalyzer.humanize(1e15).startsWith("~"));
        check("binom", () -> Matchers.binom(5, 2) == 10);

        System.out.printf("%n%d passed, %d failed%n", passed, failed);
        if (failed > 0) System.exit(1);
    }

    private static void atMost(String pw, int max) {
        Result r = A.analyze(pw);
        check("\"" + pw + "\" score <= " + max + " (got " + r.score() + ")", () -> r.score() <= max);
    }

    private static void atLeast(String pw, int min) {
        Result r = A.analyze(pw);
        check("\"" + pw + "\" score >= " + min + " (got " + r.score() + ")", () -> r.score() >= min);
    }

    private static void hasPattern(String pw, String pattern) {
        List<Match> ms = A.analyze(pw).patterns();
        check("\"" + pw + "\" contains " + pattern + " " + ms.stream().map(Match::pattern).toList(),
                () -> ms.stream().anyMatch(m -> m.pattern().equals(pattern)));
    }

    private static void check(String name, Supplier<Boolean> test) {
        boolean ok;
        try {
            ok = test.get();
        } catch (RuntimeException e) {
            ok = false;
            name += " (threw " + e + ")";
        }
        if (ok) passed++;
        else failed++;
        System.out.println((ok ? "  ok    " : "  FAIL  ") + name);
    }
}
