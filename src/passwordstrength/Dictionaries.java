package passwordstrength;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Ranked word lists. Rank 1 = most common = guessed first by an attacker.
 * Built-in lists are small; point {@link #load(Path, boolean)} at a bigger list
 * (e.g. the top 100k of RockYou) for much better coverage.
 */
final class Dictionaries {
    final Map<String, Integer> passwords = new HashMap<>();
    final Map<String, Integer> words = new HashMap<>();
    int maxLen = 0;

    /** Bundled leaked-password list, copied onto the classpath by build.sh when present. */
    static final String LEAK_LIST = "rockyou-top-100k.txt";

    boolean hasLeakList = false;

    static Dictionaries builtIn() {
        return builtIn(true);
    }

    static Dictionaries builtIn(boolean includeLeakList) {
        Dictionaries d = new Dictionaries();
        try {
            d.readResource("common-passwords.txt", d.passwords);
            d.readResource("common-words.txt", d.words);
            if (includeLeakList && Dictionaries.class.getResource(LEAK_LIST) != null) {
                d.readResource(LEAK_LIST, d.passwords);
                d.hasLeakList = true;
            }
        } catch (IOException e) {
            throw new IllegalStateException("Cannot load built-in dictionaries", e);
        }
        d.updateMaxLen();
        return d;
    }

    /** Built-in lists plus an extra ranked password list (one entry per line, most common first). */
    static Dictionaries load(Path extraPasswords, boolean includeLeakList) throws IOException {
        Dictionaries d = builtIn(includeLeakList);
        try (BufferedReader r = Files.newBufferedReader(extraPasswords, StandardCharsets.UTF_8)) {
            d.readLines(r, d.passwords);
        }
        d.updateMaxLen();
        return d;
    }

    private void readResource(String name, Map<String, Integer> into) throws IOException {
        try (InputStream in = Dictionaries.class.getResourceAsStream(name)) {
            if (in == null) throw new IOException("Missing resource " + name);
            readLines(new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)), into);
        }
    }

    private void readLines(BufferedReader r, Map<String, Integer> into) throws IOException {
        String line;
        int rank = 0;
        while ((line = r.readLine()) != null) {
            line = line.strip().toLowerCase(Locale.ROOT);
            if (line.isEmpty() || line.startsWith("#")) continue;
            rank++;
            into.merge(line, rank, Math::min);
        }
    }

    private void updateMaxLen() {
        for (String s : passwords.keySet()) maxLen = Math.max(maxLen, s.length());
        for (String s : words.keySet()) maxLen = Math.max(maxLen, s.length());
    }
}
