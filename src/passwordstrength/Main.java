package passwordstrength;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

/** Command line front end. */
public final class Main {
    private static final String USAGE = """
            Usage:
              passwordstrength [check options] [password]     analyse a password
              passwordstrength generate [generate options]    create a strong password or passphrase

            Check options:
              --breach               also check Have I Been Pwned (sends only a 5-char hash prefix)
              --json                 machine-readable output
              --wordlist FILE        extra ranked list of common passwords (one per line, most common first)
              --no-leak-list         skip the bundled RockYou top-100k list

            Generate options:
              --passphrase           words instead of random characters
              --length N             characters for a password (default 20)
              --words N              words for a passphrase (default: enough for 60+ bits)
              --separator S          passphrase separator (default "-")
              --count N              how many to generate (default 1)

            With no password argument you are prompted (input hidden). Passing the password as an
            argument is convenient for testing but leaves it in your shell history. You can also pipe it:
              printf '%s' "$PW" | passwordstrength

            Exit code for checks: 0 = strong (score >= 3), 1 = weak, 2 = usage error.
            """;

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("generate")) {
            generate(args);
            return;
        }
        check(args);
    }

    // ---------------------------------------------------------------- check

    private static void check(String[] args) throws Exception {
        boolean breach = false, json = false, leakList = true;
        Path wordlist = null;
        String password = null;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "-h", "--help" -> {
                    System.out.print(USAGE);
                    return;
                }
                case "--breach" -> breach = true;
                case "--json" -> json = true;
                case "--no-leak-list" -> leakList = false;
                case "--wordlist" -> wordlist = Path.of(value(args, ++i, "--wordlist"));
                default -> {
                    if (args[i].startsWith("--")) fail("Unknown option " + args[i]);
                    password = args[i];
                }
            }
        }
        if (password == null) password = readPassword();

        PasswordAnalyzer analyzer = wordlist == null
                ? new PasswordAnalyzer(leakList)
                : new PasswordAnalyzer(wordlist, leakList);
        if (!json && !analyzer.usesLeakList() && wordlist == null) {
            System.err.println("(note: RockYou list not loaded; coverage is limited. See README.)");
        }
        Result r = analyzer.analyze(password);

        Long breachCount = null;
        String breachError = null;
        if (breach && !password.isEmpty()) {
            try {
                breachCount = BreachChecker.timesPwned(password);
            } catch (IOException e) {
                breachError = e.getMessage();
            }
        }

        if (json) {
            System.out.println(Json.result(r, breachCount));
        } else {
            print(r);
            if (breachCount != null) {
                System.out.println();
                System.out.println(breachCount > 0
                        ? "BREACHED: seen " + String.format(Locale.ROOT, "%,d", breachCount) + " times in known data breaches. Do not use it."
                        : "Not found in known data breaches.");
            }
        }
        if (breachError != null) System.err.println("Breach check failed: " + breachError);

        boolean strong = r.score() >= 3 && (breachCount == null || breachCount == 0);
        System.exit(strong ? 0 : 1); // lets scripts / CI gate on strength
    }

    // ---------------------------------------------------------------- generate

    private static void generate(String[] args) {
        boolean phrase = false;
        int length = 20, count = 1;
        Integer words = null;
        String separator = "-";

        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "-h", "--help" -> {
                    System.out.print(USAGE);
                    return;
                }
                case "--passphrase" -> phrase = true;
                case "--length" -> length = intValue(args, ++i, "--length");
                case "--words" -> {
                    words = intValue(args, ++i, "--words");
                    phrase = true;
                }
                case "--separator" -> separator = value(args, ++i, "--separator");
                case "--count" -> count = intValue(args, ++i, "--count");
                default -> fail("Unknown option " + args[i]);
            }
        }

        Generator gen = new Generator();
        PasswordAnalyzer analyzer = new PasswordAnalyzer();
        int wordCount = words != null ? words : gen.wordsFor(60);
        try {
            for (int n = 0; n < count; n++) {
                Generator.Generated g;
                Result r;
                do { // a random draw can, very rarely, land on something guessable: draw again
                    g = phrase ? gen.passphrase(wordCount, separator) : gen.password(length);
                    r = analyzer.analyze(g.value());
                } while (r.score() < 3 && (phrase ? wordCount >= 5 : length >= 12));
                System.out.println(g.value()); // secrets on stdout only, so `| pbcopy` works
                System.err.printf("  %.0f bits of entropy, score %d/4 %s%s%n", g.entropyBits(), r.score(), r.label(),
                        phrase ? " (" + wordCount + " words from a " + gen.vocabularySize() + "-word list)" : "");
            }
        } catch (IllegalArgumentException e) {
            fail(e.getMessage());
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String value(String[] args, int i, String flag) {
        if (i >= args.length) fail(flag + " needs a value");
        return args[i];
    }

    private static int intValue(String[] args, int i, String flag) {
        try {
            return Integer.parseInt(value(args, i, flag));
        } catch (NumberFormatException e) {
            fail(flag + " needs a number");
            return 0;
        }
    }

    private static String readPassword() throws IOException {
        Console console = System.console();
        if (console != null) {
            char[] chars = console.readPassword("Password: ");
            return chars == null ? "" : new String(chars);
        }
        String line = new BufferedReader(new InputStreamReader(System.in)).readLine();
        return line == null ? "" : line;
    }

    private static void fail(String msg) {
        System.err.println(msg);
        System.err.print(USAGE);
        System.exit(2);
    }

    private static void print(Result r) {
        String bar = "#".repeat(r.score() + 1) + "-".repeat(4 - r.score());
        System.out.printf("Strength : [%s] %d/4 %s%n", bar, r.score(), r.label());
        System.out.printf("Length   : %d characters%n", r.length());
        System.out.printf("Guesses  : ~10^%.1f (about %.0f bits)%n", Math.log10(Math.max(r.guesses(), 1)), r.entropyBits());
        System.out.println("Time to crack:");
        for (Map.Entry<String, String> e : r.crackTimes().entrySet()) {
            System.out.printf("  %-45s %s%n", e.getKey(), e.getValue());
        }
        if (!r.patterns().isEmpty()) {
            System.out.println("How an attacker would build it:");
            for (Match m : r.patterns()) {
                System.out.printf("  %-10s \"%s\"%s%n", m.pattern(), m.token(),
                        (m.leet() ? "  (l33t)" : "") + (m.rank() > 0 ? "  (rank " + m.rank() + ")" : ""));
            }
        }
        if (!r.warning().isEmpty()) System.out.println("\nWarning: " + r.warning());
        for (String s : r.suggestions()) System.out.println("  - " + s);
    }
}
