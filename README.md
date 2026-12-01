# passwordStrength

A password strength estimator that thinks like an attacker, not like a "must contain a symbol" policy.

`P@ssw0rd!` passes most composition rules, but it is one of the first things a cracker tries.
`correct horse battery staple` has no digits or symbols and is far stronger. This tool scores both correctly.

## How it works

1. **Find the patterns people actually use**: common passwords, dictionary words, l33t substitutions
   (`p@ssw0rd`), capitalisation tricks, keyboard walks (`qwerty`, `1qaz2wsx`), repeats (`abcabc`),
   sequences (`1234`, `zyx`), years and dates (`25/12/1999`).
2. **Price each pattern in guesses**: rank in the dictionary, times the extra variants an attacker
   must try (case, substitutions, ...).
3. **Pick the cheapest decomposition** with dynamic programming (the approach popularised by zxcvbn).
   Anything not covered by a pattern is priced as brute force over the character set you used.
4. **Report** a 0-4 score, estimated bits, crack time under four attacker models, the pattern
   breakdown, and concrete advice.

Optionally (`--breach`) it checks the password against the Have I Been Pwned corpus with
k-anonymity: only the first 5 characters of its SHA-1 hash leave your machine.

| Score | Guesses needed | Meaning |
|-------|----------------|---------|
| 0 | < 10^5  | Very weak: falls to a throttled online attack |
| 1 | < 10^9  | Weak |
| 2 | < 10^12 | Fair |
| 3 | < 10^16 | Strong |
| 4 | >= 10^16 | Very strong |

## Use it

Requires Java 17+. No dependencies.

```bash
./build.sh jar                              # build passwordstrength.jar (works from any directory)
java -jar passwordstrength.jar              # prompts for a password (input hidden)
java -jar passwordstrength.jar --breach     # also check known breaches
java -jar passwordstrength.jar --json       # machine-readable output
printf '%s' "$PW" | java -jar passwordstrength.jar
```

Exit codes: `0` strong (score >= 3 and not breached), `1` weak, `2` usage error, so it can gate a
script or CI step. Passing the password as an argument works, but it ends up in your shell history.

During development: `./build.sh test` runs the tests and `./build.sh run [args]` runs the CLI.

### Generate a strong password

Checking is half the job; the other half is replacing a weak password with a strong one.

```bash
java -jar passwordstrength.jar generate                     # 20 random characters, ~130 bits
java -jar passwordstrength.jar generate --length 32
java -jar passwordstrength.jar generate --passphrase        # e.g. orange-figure-quickly-island-wheels-verb-cloud
java -jar passwordstrength.jar generate --words 8 --separator " " --count 5
java -jar passwordstrength.jar generate | pbcopy            # macOS: straight to the clipboard
```

Generation uses `SecureRandom`. The reported entropy is exact for the method (not an estimate), and
every result is double-checked by the analyzer. Random passwords always include lower, upper, digit
and symbol so they pass site rules. The secret goes to stdout and the details to stderr, so piping
copies only the password.

Passphrases draw from the built-in ~600-word list (about 9.2 bits per word), so 60 bits takes 7 words.
A larger list such as the EFF long wordlist (7,776 words, 12.9 bits per word) would need only 5.

### JSON output

```json
{"score":0,"label":"Very weak","length":9,"guessesLog10":4.12,"entropyBits":13.67,
 "crackTimes":{"online, throttled (100/hour)":"5 days", ...},
 "patterns":[{"pattern":"password","start":0,"end":7,"token":"P@ssw0rd","guessesLog10":1.2,"rank":2,"leet":true}, ...],
 "warning":"This is one of the most commonly used passwords.","suggestions":[...]}
```

### As a library

```java
PasswordAnalyzer analyzer = new PasswordAnalyzer();
Result r = analyzer.analyze("Summer2024!");
r.score();        // 1
r.warning();      // "Common words are easy to guess, even with small tweaks."
r.suggestions();  // ["Add more unrelated words: ...", ...]
r.crackTimes();   // scenario -> "3 hours", "centuries", ...

Generator gen = new Generator();
gen.password(20).value();                      // random characters
gen.passphrase(gen.wordsFor(60), "-").value(); // random words, >= 60 bits

long seen = BreachChecker.timesPwned("Summer2024!"); // optional, needs network
```

## Wordlists

The built-in lists (`src/passwordstrength/common-*.txt`) are a few hundred entries. On top of those,
`wordlists/rockyou-top-100k.txt` (the 100k most common entries of the public RockYou leak, about
800 KB) is bundled into the build and loaded automatically, including inside the jar. Source: SecLists
`Passwords/Leaked-Databases/rockyou.txt.tar.gz`. Use `--no-leak-list` to skip it.

To add your own ranked list (one entry per line, most common first):

```bash
java -jar passwordstrength.jar --wordlist ~/lists/top-1m.txt
```

## Limitations

- Dictionary coverage is only as good as the wordlist (see above). An unlisted word is priced as random.
- Keyboard walks assume a US QWERTY layout.
- Estimates assume the attacker knows the password was not generated by a targeted profile of you
  (name, pet, birthday). Do not use personal information in passwords.
- Passwords over 128 characters are truncated before analysis.

## Layout

```
src/passwordstrength/   analyzer, matchers, generator, CLI, JSON, breach checker, word lists
test/passwordstrength/  dependency-free tests
wordlists/              bundled RockYou top-100k list
.github/workflows/      CI: tests, jar build, smoke test
legacy/                 the original AES/DES/RSA demo code, kept for reference
```
