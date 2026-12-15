# Changelog

All notable changes to Pass Audit are documented here. The project uses [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-15

### Added
- **Similar-password detection.** `audit` now flags passwords that are *different* but share the same core, like `Summer2024!` and `summer2025`, the kind of "bump the number" change attackers try first. New `similar` issue and `similar_count` field. Only in-memory hashes are compared; plaintext is never stored.
- **Personal-info detection.** The strength analyzer now spots the site name or username inside a password (`github123` on GitHub) and scores it accordingly. Automatic in `audit`; use `--context WORD` (repeatable) with `check` and `strength`.
- **Risk score and "Fix first".** Each audit entry gets a 0-100 risk score (breaches > reuse > similarity > weakness > personal info). New `--sort risk|site|row` option, a Risk column in the table, and a "Fix first" line with the three most urgent entries.
- **Markdown checklist.** `audit --markdown todo.md` writes a shareable to-do list of what to change, highest risk first. It contains no passwords.
- **More export formats recognised:** Firefox, KeePass/KeePassXC and Proton Pass (KeePass exports were previously mislabelled as 1Password).

### Fixed
- **Crash on long passwords.** Analysing or generating a password longer than ~150 random characters raised `OverflowError` (e.g. `generate -l 300`). Guess counts are now capped, so crack time shows "longer than 1,000 centuries" and JSON stays valid.
- **Credentials in URLs could be shown.** When an entry had no name, the site label came from the URL and kept any `user:password@` part (`https://bob:secret@host`). It is now stripped, along with query strings.

## [1.0.0] - 2026

- First release: `check` (Have I Been Pwned k-anonymity + strength), `strength`, `audit` for Bitwarden / Chrome / 1Password / LastPass CSV exports, and `generate` for passwords and passphrases.
