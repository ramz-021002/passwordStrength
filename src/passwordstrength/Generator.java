package passwordstrength;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Generates passwords and passphrases with a cryptographically secure RNG.
 * Entropy figures are exact for the generation method (not estimates).
 */
public final class Generator {
    private static final String LOWER = "abcdefghijklmnopqrstuvwxyz";
    private static final String UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGITS = "0123456789";
    private static final String SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
    private static final String ALL = LOWER + UPPER + DIGITS + SYMBOLS;

    private final SecureRandom rng;
    private final List<String> words;

    public Generator() {
        this(new SecureRandom());
    }

    Generator(SecureRandom rng) {
        this.rng = rng;
        this.words = loadWords();
    }

    /** A generated secret and the entropy of the process that produced it. */
    public record Generated(String value, double entropyBits) {
    }

    /**
     * Random characters drawn from letters, digits and symbols. Always contains at least one of
     * each class (rejection sampling, so the result stays uniform over all valid passwords).
     */
    public Generated password(int length) {
        if (length < 8) throw new IllegalArgumentException("length must be at least 8");
        while (true) {
            StringBuilder sb = new StringBuilder(length);
            for (int i = 0; i < length; i++) sb.append(ALL.charAt(rng.nextInt(ALL.length())));
            String s = sb.toString();
            if (containsAny(s, LOWER) && containsAny(s, UPPER) && containsAny(s, DIGITS) && containsAny(s, SYMBOLS)) {
                return new Generated(s, length * log2(ALL.length()));
            }
        }
    }

    /** Random words joined by a separator, e.g. "orange-figure-quickly-island-wheels-verb". */
    public Generated passphrase(int wordCount, String separator) {
        if (wordCount < 3) throw new IllegalArgumentException("use at least 3 words");
        List<String> picked = new ArrayList<>(wordCount);
        for (int i = 0; i < wordCount; i++) picked.add(words.get(rng.nextInt(words.size())));
        return new Generated(String.join(separator, picked), wordCount * log2(words.size()));
    }

    /** Fewest words that reach the requested entropy with this word list. */
    public int wordsFor(double targetBits) {
        return (int) Math.max(3, Math.ceil(targetBits / log2(words.size())));
    }

    public int vocabularySize() {
        return words.size();
    }

    private static boolean containsAny(String s, String chars) {
        for (int i = 0; i < s.length(); i++) if (chars.indexOf(s.charAt(i)) >= 0) return true;
        return false;
    }

    private static double log2(double x) {
        return Math.log(x) / Math.log(2);
    }

    /** Distinct, easy-to-type words (4-9 lowercase letters) from the built-in word list. */
    private static List<String> loadWords() {
        Set<String> set = new LinkedHashSet<>();
        try (InputStream in = Generator.class.getResourceAsStream("common-words.txt")) {
            if (in == null) throw new IllegalStateException("Missing resource common-words.txt");
            BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = r.readLine()) != null) {
                line = line.strip().toLowerCase(Locale.ROOT);
                if (line.matches("[a-z]{4,9}")) set.add(line);
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return List.copyOf(set);
    }
}
