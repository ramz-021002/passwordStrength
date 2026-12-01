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
 * Built-in lists are small; point {@link #load(Path)} at a bigger list
 * (e.g. the top 100k of RockYou) for much better coverage.
 */
final class Dictionaries {
    final Map<String, Integer> passwords = new HashMap<>();
    final Map<String, Integer> words = new HashMap<>();
    int maxLen = 0;

    static Dictionaries builtIn() {
        Dictionaries d = new Dictionaries();
        try {
            d.readResource("common-passwords.txt", d.passwords);
            d.readResource("common-words.txt", d.words);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot load built-in dictionaries", e);
        }
        d.updateMaxLen();
        return d;
    }

    /** Built-in lists plus an extra ranked password list (one entry per line, most common first). */
    static Dictionaries load(Path extraPasswords) throws IOException {
        Dictionaries d = builtIn();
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
