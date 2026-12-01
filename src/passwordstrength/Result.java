package passwordstrength;

import java.util.List;
import java.util.Map;

/**
 * Outcome of analysing one password.
 *
 * @param score        0 (very weak) .. 4 (very strong)
 * @param label        human label for the score
 * @param guesses      estimated guesses needed by a smart attacker
 * @param entropyBits  log2(guesses): "effective" bits of strength
 * @param crackTimes   attack scenario -> human readable time
 * @param patterns     the cheapest decomposition of the password into patterns
 * @param warning      main reason it is weak (empty when score >= 3)
 * @param suggestions  concrete things to change
 * @param length       password length in characters
 */
public record Result(int score, String label, double guesses, double entropyBits,
                     Map<String, String> crackTimes, List<Match> patterns,
                     String warning, List<String> suggestions, int length) {
}
