package passwordstrength;

import java.time.Year;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.ToDoubleFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Detects human-predictable patterns and prices each one in "guesses". */
final class Matchers {
    private static final int REFERENCE_YEAR = Year.now().getValue();
    private static final int MIN_YEAR_DISTANCE = 20;
    /** Added to a word's rank: the built-in word list is a small sample of a real attacker vocabulary. */
    private static final int WORD_BASE_GUESSES = 5000;

    private static final Pattern SEP_DATE =
            Pattern.compile("(\\d{1,2})([ /\\\\_.-])(\\d{1,2})\\2(\\d{4}|\\d{2})");

    private static final Map<Character, String> LEET = new HashMap<>();
    static {
        String[] t = {"4a", "@a", "8b", "(c", "{c", "[c", "<c", "3e", "6g", "9g", "1il", "!i", "|il",
                "0o", "$s", "5s", "+t", "7tl", "%x", "2z"};
        for (String s : t) LEET.put(s.charAt(0), s.substring(1));
    }

    private final Dictionaries dict;
    private final ToDoubleFunction<String> unitGuesses;

    Matchers(Dictionaries dict, ToDoubleFunction<String> unitGuesses) {
        this.dict = dict;
        this.unitGuesses = unitGuesses;
    }

    List<Match> all(String pw) {
        List<Match> out = new ArrayList<>();
        dictionary(pw, out);
        spatial(pw, out);
        repeat(pw, out);
        sequence(pw, out);
        years(pw, out);
        dates(pw, out);
        return out;
    }

    // ---------------------------------------------------------------- dictionary (+ l33t, + case)

    private void dictionary(String pw, List<Match> out) {
        int n = pw.length();
        for (int i = 0; i < n; i++) {
            for (int j = i + 2; j < n && j - i + 1 <= dict.maxLen; j++) {
                String tok = pw.substring(i, j + 1);
                String lower = tok.toLowerCase(Locale.ROOT);
                lookup(tok, lower, i, j, false, 1.0, out);

                if (hasLeetChar(lower)) {
                    for (String variant : unleet(lower)) {
                        lookup(tok, variant, i, j, true, leetMultiplier(lower, variant), out);
                    }
                }
            }
        }
    }

    private void lookup(String tok, String candidate, int i, int j, boolean leet, double leetMult, List<Match> out) {
        Integer rank = dict.passwords.get(candidate);
        if (rank != null) {
            out.add(new Match("password", i, j, tok, rank * leetMult * caseMultiplier(tok), rank, leet));
        }
        rank = dict.words.get(candidate);
        if (rank != null) {
            out.add(new Match("word", i, j, tok, (WORD_BASE_GUESSES + rank) * leetMult * caseMultiplier(tok), rank, leet));
        }
    }

    private static boolean hasLeetChar(String s) {
        for (int k = 0; k < s.length(); k++) if (LEET.containsKey(s.charAt(k))) return true;
        return false;
    }

    /** All plausible un-l33ted spellings (every leet char replaced). Capped to stay cheap. */
    private static List<String> unleet(String s) {
        List<StringBuilder> acc = new ArrayList<>();
        acc.add(new StringBuilder());
        for (int k = 0; k < s.length(); k++) {
            char c = s.charAt(k);
            String options = LEET.get(c);
            if (options == null) {
                for (StringBuilder sb : acc) sb.append(c);
            } else if (options.length() == 1) {
                for (StringBuilder sb : acc) sb.append(options.charAt(0));
            } else {
                List<StringBuilder> next = new ArrayList<>();
                for (StringBuilder sb : acc) {
                    for (int o = 0; o < options.length(); o++) {
                        next.add(new StringBuilder(sb).append(options.charAt(o)));
                    }
                }
                acc = next.size() > 64 ? next.subList(0, 64) : next;
            }
        }
        List<String> res = new ArrayList<>();
        for (StringBuilder sb : acc) res.add(sb.toString());
        return res;
    }

    /** Extra guesses because the attacker must also try substitutions. */
    private static double leetMultiplier(String leeted, String plain) {
        Map<Character, int[]> perLetter = new HashMap<>(); // letter -> {substituted, unsubstituted}
        for (int k = 0; k < leeted.length(); k++) {
            char p = plain.charAt(k);
            int[] su = perLetter.computeIfAbsent(p, x -> new int[2]);
            if (leeted.charAt(k) != p) su[0]++;
            else su[1]++;
        }
        double mult = 1;
        for (int[] su : perLetter.values()) {
            if (su[0] == 0) continue;
            mult *= (su[1] == 0) ? 2 : sumBinom(su[0] + su[1], Math.min(su[0], su[1]));
        }
        return mult;
    }

    /** Extra guesses for capitalisation variants (Password, PASSWORD, pAsSwOrD). */
    static double caseMultiplier(String tok) {
        int upper = 0, lower = 0;
        for (int k = 0; k < tok.length(); k++) {
            char c = tok.charAt(k);
            if (Character.isUpperCase(c)) upper++;
            else if (Character.isLowerCase(c)) lower++;
        }
        if (upper == 0) return 1;
        boolean firstOnly = Character.isUpperCase(tok.charAt(0)) && upper == 1;
        boolean lastOnly = Character.isUpperCase(tok.charAt(tok.length() - 1)) && upper == 1;
        if (firstOnly || lastOnly || lower == 0) return 2;
        return sumBinom(upper + lower, Math.min(upper, lower));
    }

    // ---------------------------------------------------------------- keyboard walks

    private static final Map<Character, int[]> KEYS = new HashMap<>(); // char -> {row, col, shifted}
    static {
        String[] rows = {"`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./"};
        String[] shifted = {"~!@#$%^&*()_+", "QWERTYUIOP{}|", "ASDFGHJKL:\"", "ZXCVBNM<>?"};
        int[] colOffset = {-1, 0, 0, 0}; // the digit row is one key wider on the left
        for (int r = 0; r < rows.length; r++) {
            for (int c = 0; c < rows[r].length(); c++) {
                KEYS.put(rows[r].charAt(c), new int[]{r, c + colOffset[r], 0});
                KEYS.put(shifted[r].charAt(c), new int[]{r, c + colOffset[r], 1});
            }
        }
    }
    private static final int[][] NEIGHBOURS = {{0, -1}, {0, 1}, {-1, 0}, {-1, 1}, {1, -1}, {1, 0}};

    private static int direction(char a, char b) {
        int[] ka = KEYS.get(a), kb = KEYS.get(b);
        if (ka == null || kb == null) return -1;
        int dr = kb[0] - ka[0], dc = kb[1] - ka[1];
        for (int d = 0; d < NEIGHBOURS.length; d++) {
            if (NEIGHBOURS[d][0] == dr && NEIGHBOURS[d][1] == dc) return d;
        }
        return -1;
    }

    private void spatial(String pw, List<Match> out) {
        int n = pw.length();
        for (int i = 0; i < n - 2; i++) {
            if (!KEYS.containsKey(pw.charAt(i))) continue;
            int j = i + 1, turns = 0, lastDir = -2;
            int shifted = KEYS.get(pw.charAt(i))[2];
            while (j < n) {
                int d = direction(pw.charAt(j - 1), pw.charAt(j));
                if (d < 0) break;
                if (d != lastDir) {
                    turns++;
                    lastDir = d;
                }
                shifted += KEYS.get(pw.charAt(j))[2];
                j++;
            }
            int len = j - i;
            if (len >= 3) {
                out.add(new Match("spatial", i, j - 1, pw.substring(i, j), spatialGuesses(len, turns, shifted), 0, false));
            }
        }
    }

    private static double spatialGuesses(int len, int turns, int shifted) {
        final double startingPositions = 47, avgDegree = 4.6;
        double g = 0;
        for (int l = 2; l <= len; l++) {
            for (int t = 1; t <= Math.min(turns, l - 1); t++) {
                g += binom(l - 1, t - 1) * startingPositions * Math.pow(avgDegree, t - 1);
            }
        }
        if (shifted > 0) {
            int unshifted = len - shifted;
            g *= (unshifted == 0) ? 2 : sumBinom(len, Math.min(shifted, unshifted));
        }
        return g;
    }

    // ---------------------------------------------------------------- repeats (aaa, abcabc)

    private void repeat(String pw, List<Match> out) {
        int n = pw.length();
        for (int i = 0; i < n - 2; i++) {
            for (int len = 1; len <= (n - i) / 2; len++) {
                String unit = pw.substring(i, i + len);
                int count = 1;
                while (pw.startsWith(unit, i + count * len)) count++;
                if (count >= 2 && count * len >= 3) {
                    int end = i + count * len;
                    out.add(new Match("repeat", i, end - 1, pw.substring(i, end),
                            unitGuesses.applyAsDouble(unit) * count, 0, false));
                    break; // shortest period only
                }
            }
        }
    }

    // ---------------------------------------------------------------- sequences (abc, 135, 9876)

    private void sequence(String pw, List<Match> out) {
        int n = pw.length();
        for (int i = 0; i < n - 2; i++) {
            int delta = pw.charAt(i + 1) - pw.charAt(i);
            if (delta == 0 || Math.abs(delta) > 5) continue;
            int j = i + 1;
            while (j + 1 < n && pw.charAt(j + 1) - pw.charAt(j) == delta) j++;
            int len = j - i + 1;
            String tok = pw.substring(i, j + 1);
            if (len >= 3 && tok.matches("[a-z]+|[A-Z]+|[0-9]+")) {
                char first = tok.charAt(0);
                double base = "aAzZ019".indexOf(first) >= 0 ? 4 : Character.isDigit(first) ? 10 : 26;
                if (delta < 0) base *= 2;
                out.add(new Match("sequence", i, j, tok, base * len, 0, false));
            }
        }
    }

    // ---------------------------------------------------------------- years and dates

    private void years(String pw, List<Match> out) {
        for (int i = 0; i + 4 <= pw.length(); i++) {
            String s = pw.substring(i, i + 4);
            if (s.matches("(19|20)\\d\\d")) {
                out.add(new Match("year", i, i + 3, s, yearGuesses(Integer.parseInt(s)), 0, false));
            }
        }
    }

    private void dates(String pw, List<Match> out) {
        int n = pw.length();
        for (int i = 0; i < n; i++) {
            Matcher m = SEP_DATE.matcher(pw).region(i, n);
            if (m.lookingAt() && validDate(m.group(1), m.group(3), m.group(4))) {
                int year = expandYear(m.group(4));
                out.add(new Match("date", i, i + m.end() - m.start() - 1, m.group(),
                        365.0 * yearGuesses(year) * 4, 0, false));
            }
            for (int len : new int[]{6, 8}) {
                if (i + len > n) continue;
                String s = pw.substring(i, i + len);
                if (!s.chars().allMatch(Character::isDigit)) continue;
                Integer year = digitDateYear(s);
                if (year != null) {
                    out.add(new Match("date", i, i + len - 1, s, 365.0 * yearGuesses(year), 0, false));
                }
            }
        }
    }

    /** Try d-m-y, m-d-y and y-m-d splits of an unseparated digit string; return the year if any is a real date. */
    private static Integer digitDateYear(String s) {
        boolean eight = s.length() == 8;
        int yl = eight ? 4 : 2;
        String[][] splits = {
                {s.substring(0, 2), s.substring(2, 4), s.substring(4)},                       // d m y
                {s.substring(2, 4), s.substring(0, 2), s.substring(4)},                       // m d y
                {s.substring(yl + 2), s.substring(yl, yl + 2), s.substring(0, yl)}};          // y m d
        for (String[] dmy : splits) {
            if (validDate(dmy[0], dmy[1], dmy[2])) return expandYear(dmy[2]);
        }
        return null;
    }

    private static boolean validDate(String a, String b, String year) {
        int x = Integer.parseInt(a), y = Integer.parseInt(b);
        int yr = expandYear(year);
        boolean dm = x >= 1 && x <= 31 && y >= 1 && y <= 12;
        boolean md = y >= 1 && y <= 31 && x >= 1 && x <= 12;
        return (dm || md) && yr >= 1900 && yr <= 2099;
    }

    private static int expandYear(String y) {
        int v = Integer.parseInt(y);
        if (y.length() == 4) return v;
        return v > 50 ? 1900 + v : 2000 + v;
    }

    private static double yearGuesses(int year) {
        return Math.max(Math.abs(year - REFERENCE_YEAR), MIN_YEAR_DISTANCE);
    }

    // ---------------------------------------------------------------- combinatorics

    static double binom(int n, int k) {
        if (k < 0 || k > n) return 0;
        double r = 1;
        for (int d = 1; d <= k; d++) {
            r *= (double) (n - k + d) / d;
        }
        return r;
    }

    private static double sumBinom(int n, int maxK) {
        double s = 0;
        for (int k = 1; k <= maxK; k++) s += binom(n, k);
        return Math.max(s, 2);
    }
}
