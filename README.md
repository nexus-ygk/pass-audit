# Pass Audit

**Defensive password auditing for _your own_ passwords.**
One file, Python standard library only, no install, no dependencies.

by **w8eyzzz** · [github.com/nexus-ygk](https://github.com/nexus-ygk) · MIT License

**Latest release: [v1.1.0](https://github.com/nexus-ygk/pass-audit/releases/latest)** · [What's new](CHANGELOG.md)

```
  ___               _          _ _ _
 | _ \__ _ ______  /_\ _  _ __| (_) |_
 |  _/ _` (_-<_-< / _ \ || / _` | |  _|
 |_| \__,_/__/__//_/ \_\_,_\__,_|_|\__|
```

---

## What it does

| Command    | What it does |
|------------|--------------|
| `check`    | Checks one password against **Have I Been Pwned – Pwned Passwords** (≈ 1 billion breached passwords) using k-anonymity, then runs a full strength analysis. The password is read with `getpass`, so it's never echoed, never logged, and never written to disk. |
| `strength` | Offline strength analysis only. Nothing leaves your machine. |
| `audit`    | Audits a password-manager **CSV export** (Bitwarden, Chrome/Brave, Firefox, 1Password, LastPass, KeePass/KeePassXC, Proton Pass, auto-detected). Flags **breached**, **weak**, **reused**, **similar** (same password with only the digits/symbols changed) and **personal** (contains the site name or your username) passwords, gives each entry a **risk score** and tells you what to **fix first**. Never prints a password. Table, `--json`, or a Markdown to-do checklist. |
| `generate` | Strong random passwords or diceware-style passphrases, built with Python's `secrets` module (a CSPRNG). |

Strength analysis covers:

- length, character classes, pool size and naive entropy
- a **pattern-aware entropy estimate** that finds and discounts:
  - the ~200 most common passwords (built in), including **leetspeak** variants (`P@ssw0rd`)
  - dictionary words (1,296-word embedded list), plain or leet
  - keyboard walks (`qwerty`, `asdf`, `1qaz2wsx`, `zxcvbn`, number-pad rows)
  - sequences (`abcd`, `1234`, `9876`, `aceg`)
  - repeats (`aaaa`, `abcabc`)
  - years and dates (`1999`, `2024`, `07/04/1990`)
  - **personal info**: the site name or your username inside the password (`--context` for `check`/`strength`, automatic in `audit`)
- estimated crack time for an **offline attack at 10 billion guesses/second** (a fast-hash GPU rig) and an **online attack at 100 guesses/hour** (a rate-limited login form)
- a **score from 0 to 4** with warnings and concrete suggestions

## Why

Most account takeovers don't involve clever hacking. Attackers take passwords that leaked from one site and try them on others (credential stuffing), or they guess the obvious ones. If you know which of your passwords are **breached**, **weak** or **reused**, you know exactly what to change first. Pass Audit tells you that without sending your passwords anywhere.

> ⚠️ **Use it only on passwords you own.** It's a defensive tool for checking your own credentials and exports.

## How k-anonymity keeps your password private

Pass Audit never sends your password, or even its full hash, over the network.

1. Your password is hashed locally with SHA-1:
   `password123` → `CBFDAC6008F9CAB4083784CBD1874F76618D2A97`
2. Only the **first 5 hex characters** (`CBFDA`) are sent to
   `https://api.pwnedpasswords.com/range/CBFDA`
3. The API returns **every** breached hash suffix that starts with that prefix (usually 800–1,000 of them) with breach counts.
4. Pass Audit looks for the remaining 35 characters **locally**.

The server can't tell which of those ~1,000 hashes (or none of them) you were checking. Each prefix is shared by a huge number of possible passwords. Pass Audit also sends the `Add-Padding: true` header, so the API pads every response with fake zero-count entries. That way even the **size** of the response doesn't give anything away to someone watching your network. Padding entries are discarded.

In `audit` mode, each unique password is looked up once and prefixes are cached. Reuse is detected by comparing SHA-256 digests held in memory, so the tool never needs to keep or compare plaintext.

`--no-network` turns off all network access. Breach columns then show `n/a` and everything else still works.

## Download

Get the newest version from **[Releases](https://github.com/nexus-ygk/pass-audit/releases/latest)**: download **Source code (zip)**, unzip it, open a terminal in the folder and run `python3 pass_audit.py --help`. Or clone it:

## Requirements

- Python **3.8+**
- Nothing else. Works on Linux, macOS and Windows.

```bash
git clone https://github.com/nexus-ygk/pass-audit.git
cd pass-audit
python3 pass_audit.py --help
```

## Usage

```
pass_audit.py [--no-network] [--no-color] [--json] COMMAND ...

  check       breach check (k-anonymity) + strength analysis
  strength    offline strength analysis only
  audit       audit a password-manager CSV export
  generate    generate passwords or passphrases
```

Global flags can go before or after the command. Colour turns off automatically when output isn't a terminal, or when `NO_COLOR` is set.

### Check a password

```bash
python3 pass_audit.py check          # hidden prompt
python3 pass_audit.py check --json   # machine-readable
python3 pass_audit.py --no-network check   # strength only, no API call
python3 pass_audit.py check --context github --context w8eyzzz   # also look for these words
```

`--stdin` reads the password from standard input, for scripting with a password manager CLI, e.g. `bw get password github | python3 pass_audit.py check --stdin`. Don't type a password into a shell command, because it ends up in your shell history.

Example (`password123`, live API result from December 2026):

```
Have I Been Pwned
  PWNED: seen 2,266,677 times in data breaches. Change it everywhere.
  only the SHA-1 prefix 'CBFDA' was sent (k-anonymity)

Strength
  Score:                 0/4 Very weak
  Length:                11
  Character classes:     lowercase, digits
  Estimated entropy:     ~7.1 bits  (naive 56.9 bits)
  Crack time offline:    instantly  @ 10B guesses/s
  Crack time online:     40 minutes  @ 100 guesses/hour
  Patterns found:
    - common password (11 chars, ~7.1 bits)
  ! Seen in data breaches - attackers try it first.
  ! This is one of the ~200 most common passwords.
  > Never use it anywhere. Generate a random passphrase instead.
```

Pattern output shows the **kind** and **length** of each match, never the matched text.

### Audit a password-manager export

1. Export your vault to CSV:
   - **Bitwarden:** Tools → Export vault → `.csv`
   - **Chrome / Brave:** Settings → Passwords → ⋮ → Export passwords
   - **1Password:** File → Export → CSV
   - **LastPass:** Advanced options → Export
2. Run the audit:

```bash
python3 pass_audit.py audit export.csv
python3 pass_audit.py audit export.csv --only-issues
python3 pass_audit.py audit export.csv --json > report.json
python3 pass_audit.py audit export.csv --no-network --weak-threshold 3
python3 pass_audit.py audit export.csv --sort risk                 # most urgent first
python3 pass_audit.py audit export.csv --markdown todo.md          # checklist, no passwords
```

| Issue | Meaning |
|---|---|
| `breached` | Found in Have I Been Pwned. Change it first. |
| `weak` | Strength score at or below `--weak-threshold` (default 2). |
| `reused` | The exact same password is used on another entry. |
| `similar` | A *different* password with the same core, e.g. `Summer2024!` and `summer2025`. Attackers try these variations. |
| `personal` | Contains the site name or your username (e.g. `github123` on GitHub). |

The **Risk** column (0-100) combines these: breaches weigh most, then reuse, similarity, weakness and personal info. `--sort risk` orders the table by it, and the table always ends with a **Fix first** line naming the three most urgent entries.

3. **Delete the CSV right away.** It has every password in plain text. Pass Audit reminds you every time.

Example using the included `sample_export.csv` (fake data, live API):

```
Pass Audit - sample_export.csv (Chrome/Brave export)

Row  Risk  Site                     Username                   Strength         Breached     Reused  Issues
-----------------------------------------------------------------------------------------------------------
2    81    example.com              demo.user@example.com      0 Very weak      2,266,677x   -       breached, weak
3    72    Fake Bank                demo.user                  0 Very weak      3,664x       -       breached, weak
4    73    Game Forum               w8eyzzz_demo               0 Very weak      9,125x       -       breached, weak
5    16    Mail (demo)              demo.user@example.com      4 Very strong    no           x2      reused
6    16    Shop (demo)              demo.user@example.com      4 Very strong    no           x2      reused
7    0     Cloud Notes              demo.user                  4 Very strong    no           -       OK
8    0     Code Host                nexus-demo                 4 Very strong    no           -       OK
9    82    Router                   admin                      0 Very weak      42,267,808x  -       breached, weak
10   74    Streaming                demo.user@example.com      0 Very weak      17,932x      -       breached, weak

9 entries | 5 breached | 5 weak | 2 reused (1 groups) | 0 similar | 0 personal | 2 OK
Fix first: Router (row 9, risk 82), example.com (row 2, risk 81), Streaming (row 10, risk 74)

WARNING: 'sample_export.csv' contains ALL your passwords in plain text.
         Delete it now (and empty the trash) ...
```

Rows without a password (secure notes, cards, identities) are skipped. JSON output has site, username, score, breach count, reuse count, similar count, risk and issues for each entry, and **no password field**. Site names taken from URLs never include `user:password@` credentials embedded in the URL.

Exit codes: `0` = no issues, `1` = something was flagged (handy in scripts and CI), `2` = input error.

### Generate passwords and passphrases

```bash
python3 pass_audit.py generate                 # 20 chars, all classes  (~129 bits)
python3 pass_audit.py generate -l 32 -n 5      # five 32-char passwords
python3 pass_audit.py generate --no-symbols --no-ambiguous
python3 pass_audit.py generate -p              # 7-word passphrase  (~72 bits)
python3 pass_audit.py generate -p -w 8 -c --number -s .
```

```
atk#hvocLLMnXGzUov/7
slice-wad-duct-mango-mull-swore
Ditzy.City.Derby.Truck.Palm.Kept.Self.44
```

Passwords always include every enabled character class. Passphrases use the embedded EFF Short Wordlist (1,296 words, ≈10.3 bits per word). The entropy of each result is printed to stderr, so piping stdout gives you only the secret.

## How scores work

The analyzer splits the password into the cheapest set of guessable pieces (common passwords, words, walks, sequences, repeats, years). Everything left over is costed as brute force over the character pool. The result is roughly the number of bits an attacker with a good wordlist and rules would need.

| Score | Label       | Estimated entropy |
|------:|-------------|-------------------|
| 0     | Very weak   | < 28 bits, or a common or breached password |
| 1     | Weak        | 28–40 bits (and anything shorter than 8 chars) |
| 2     | Fair        | 40–60 bits |
| 3     | Strong      | 60–75 bits (max for passwords shorter than 12) |
| 4     | Very strong | ≥ 75 bits |

It's an **estimate**, not a guarantee. A password made from your own personal details (pet's name, street, team) can look random to the tool and still be easy for someone who knows you. Random generation beats cleverness.

## Privacy and safety notes

- Passwords are never printed, logged, cached to disk or sent anywhere. Only a 5-character SHA-1 prefix goes to the network.
- `getpass` reads input without echoing it.
- Python can't reliably wipe strings from memory. Pass Audit drops references as soon as it can, but run it on a machine you trust.
- `.gitignore` ignores `*.csv` (except the sample) so you don't commit an export by accident.

## Running the tests

```bash
python3 -m unittest -v test_pass_audit
```

51 tests, no network needed (the API is mocked). They cover hashing and k-anonymity, padding handling, pattern detection, scoring, CSV format detection, reuse and breach flagging, a check that no password ever appears in output, and the generators.

## Files

```
pass_audit.py        the tool (single file, stdlib only)
test_pass_audit.py   unit tests (unittest, offline)
sample_export.csv    fake Chrome/Brave-style export for demos
README.md            this file
CHANGELOG.md         release notes
LICENSE              MIT
.gitignore
```

## Credits

- Breach data: [Have I Been Pwned – Pwned Passwords](https://haveibeenpwned.com/Passwords) by Troy Hunt (range API, k-anonymity model).
- Passphrase wordlist: [EFF Short Wordlist #1](https://www.eff.org/dice), © Electronic Frontier Foundation, CC BY 3.0 US.

## License

MIT © 2026 w8eyzzz. See [LICENSE](LICENSE).
