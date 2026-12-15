# Password Strength Analyzer

A Python command-line tool that rates password strength using length, complexity, pattern detection, entropy, estimated crack time, and an optional breach check against [Have I Been Pwned](https://haveibeenpwned.com/Passwords).

Built with the Python standard library only (pytest for tests).

![demo](docs/demo.png)

## Features

- **Length and complexity checks** using regex (lowercase, uppercase, digits, symbols)
- **Pattern detection:** repeated characters (`aaa`), sequences (`1234`, `abcd`, `qwer`), and "word + digits" endings
- **Common-password detection** against a 10,000-entry wordlist, including predictable tweaks such as `P@ssw0rd1` (leet speak, capitals, trailing digits)
- **Entropy estimate** (in bits) with pattern penalties applied
- **Crack-time estimate** assuming 10 billion guesses/second (offline attack on a fast hash)
- **Breach check (optional)** using the HIBP range API with k-anonymity: only the first 5 characters of the SHA-1 hash leave your machine
- **Batch mode** (`--file`) and **JSON output** (`--json`)
- Passwords are **masked in all output** and entered with hidden input (`getpass`)
- **31 unit tests** (pytest), with the network layer mocked

## Install

```bash
git clone https://github.com/Hritik200399100/password-strength-analyzer.git
cd password-strength-analyzer
pip install -r requirements.txt   # only needed for running tests
```

Requires Python 3.9+.

## Usage

Interactive (input is hidden):

```bash
python -m password_analyzer
```

Check a list of passwords from a file (one per line):

```bash
python -m password_analyzer --file passwords.txt
```

Add the breach check and JSON output:

```bash
python -m password_analyzer --file passwords.txt --check-breach --json
```

| Option | Description |
|---|---|
| `-f, --file PATH` | Analyze every password in a text file |
| `-b, --check-breach` | Also query Have I Been Pwned (needs internet) |
| `-w, --wordlist PATH` | Use a custom common-password wordlist |
| `--json` | Machine-readable output (passwords masked) |

Passwords are intentionally **not** accepted as command-line arguments, because they would be saved in your shell history.

### Example output

```
p*******
  [###-----------------] 17/100 -> VERY WEAK
  Entropy: 13.3 bits | Estimated crack time: instantly
  - This is one of the most common passwords. Attackers try it first!
```

## How scoring works

1. **Naive entropy** = `length x log2(character pool size)`.
2. **Penalties** reduce it for patterns an attacker would try first:
   - Exact match in the wordlist: entropy drops to `log2(wordlist size)` (about 13 bits).
   - Wordlist word with tweaks (leet speak, trailing digits/symbols): about 23 bits.
   - Repeats, sequences, and word+digits patterns: bits subtracted.
3. **Score** = effective entropy / 80 bits, capped at 100.
4. **Crack time** = half the keyspace / guesses per second.

| Score | Rating |
|---|---|
| 0-29 | VERY WEAK |
| 30-49 | WEAK |
| 50-69 | MEDIUM |
| 70-89 | STRONG |
| 90-100 | VERY STRONG |

## Privacy: how the breach check works

The tool hashes the password with SHA-1 locally and sends only the first 5 hex characters to the API. The API returns all hash suffixes that share that prefix, and the comparison happens on your machine. The password and its full hash are never transmitted. Requests also use the `Add-Padding` header so response sizes don't leak information.

## Run the tests

```bash
python -m pytest -v
```

## Project structure

```
password_analyzer/
  analyzer.py   # scoring, entropy, patterns, crack time
  hibp.py       # k-anonymity breach lookup
  cli.py        # argparse command-line interface
  data/         # 10k most common passwords (SecLists)
tests/
  test_analyzer.py
```

## Limitations

- Entropy is an **estimate**, not a guarantee. A password that isn't in the wordlist but is still guessable (for example, a famous phrase or a misspelled dictionary word with tweaks, like `Tr0ub4dor&3`) can score higher than it deserves.
- The wordlist covers common passwords only; it does not include full dictionaries, names, or dates.
- Crack-time figures depend entirely on the assumed attacker speed and ignore slow hashes like bcrypt or Argon2.
- For real security, use a password manager and generate long, random, unique passwords.

## Ideas for future work

- Larger dictionaries and name/date detection
- Passphrase support (word-based entropy)
- Configurable attacker profiles (online vs. offline, bcrypt vs. MD5)
- Packaging for `pip install`

## Credits

Common-password list from [SecLists](https://github.com/danielmiessler/SecLists) (MIT). Breach data via [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) by Troy Hunt.

## License

MIT
