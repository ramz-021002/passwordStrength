package passwordstrength;

/**
 * One recognisable pattern inside a password.
 *
 * @param pattern one of: password, word, spatial, repeat, sequence, year, date, bruteforce
 * @param i       start index (inclusive)
 * @param j       end index (inclusive)
 * @param token   the matched text
 * @param guesses estimated number of guesses an attacker needs to hit this pattern
 * @param rank    rank in the dictionary (password / word matches only, else 0)
 * @param leet    true if the match relied on l33t substitutions (p@ssw0rd)
 */
public record Match(String pattern, int i, int j, String token, double guesses, int rank, boolean leet) {
}
