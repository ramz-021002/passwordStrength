package passwordstrength;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

/** Command line front end. */
public final class Main {
    /** Picked up automatically when present in the current directory. */
    private static final Path DEFAULT_WORDLIST = Path.of("wordlists", "rockyou-top-100k.txt");

    private static final String USAGE = """
            Usage: passwordstrength [options] [password]

              --breach           also check Have I Been Pwned (sends only a 5-char hash prefix)
              --wordlist FILE    extra ranked list of common passwords (one per line, most common first)
                                 (wordlists/rockyou-top-100k.txt is loaded automatically if present)
              --no-default-wordlist  ignore wordlists/rockyou-top-100k.txt
              -h, --help         show this help

            With no password argument you are prompted (input hidden). Passing the password as an
            argument is convenient for testing but leaves it in your shell history. You can also pipe it:
              printf '%s' "$PW" | passwordstrength
            """;

    public static void main(String[] args) throws Exception {
        boolean breach = false, noDefaultList = false;
        Path wordlist = null;
        String password = null;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "-h", "--help" -> {
                    System.out.print(USAGE);
                    return;
                }
                case "--breach" -> breach = true;
                case "--no-default-wordlist" -> noDefaultList = true;
                case "--wordlist" -> {
                    if (++i >= args.length) fail("--wordlist needs a file");
                    wordlist = Path.of(args[i]);
                }
                default -> {
                    if (args[i].startsWith("--")) fail("Unknown option " + args[i]);
                    password = args[i];
                }
            }
        }
        if (password == null) password = readPassword();

        if (wordlist == null && !noDefaultList && Files.isRegularFile(DEFAULT_WORDLIST)) {
            wordlist = DEFAULT_WORDLIST;
        }
        PasswordAnalyzer analyzer = wordlist == null ? new PasswordAnalyzer() : new PasswordAnalyzer(wordlist);
        System.err.println(wordlist == null
                ? "(using small built-in dictionary; see --wordlist)"
                : "(dictionary: built-in + " + wordlist + ")");
        Result r = analyzer.analyze(password);
        print(r);

        if (breach && !password.isEmpty()) {
            try {
                long n = BreachChecker.timesPwned(password);
                System.out.println();
                System.out.println(n > 0
                        ? "BREACHED: seen " + String.format(Locale.ROOT, "%,d", n) + " times in known data breaches. Do not use it."
                        : "Not found in known data breaches.");
            } catch (IOException e) {
                System.err.println("Breach check failed: " + e.getMessage());
            }
        }
        System.exit(r.score() >= 3 ? 0 : 1); // lets scripts / CI gate on strength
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
