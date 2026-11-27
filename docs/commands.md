# Command Reference

[Back to User Guide](README.md)

Master passwords are always requested via a masked prompt (or piped via `stdin`). Run bare `vp` or omit required arguments for interactive prompts (`Shift+Tab` goes back, `Del` clears a field in the site editor, `Esc` exits).

## Password, TOTP & Field Lookup

```text
vp <address> [username|email] [flags]
```

Automatically applies any bound ruleset, rotation salt, saved legacy password, and expiration check stored for `<address>` (and optional case-sensitive `[username|email]`). Copies the result to the clipboard by default.

| Flag | Short | Description |
| --- | --- | --- |
| `--ruleset <name>` | `-r` | Override the ruleset for this derivation only. |
| `--rotate`, `--rot` | | Generate a new rotation salt (deletes any saved legacy password), reset expiry timer, and copy the new derived password. |
| `--expires <duration>` | `-e` | Set or update rotation interval (`14d`, `6w`, `2mo`, `1y`). |
| `--username` | `-u` | Pull stored username. |
| `--email` | `-m` | Pull stored email. |
| `--note` | `-n` | Pull stored note. |
| `--recovery` | `-c` | Pull stored 2FA recovery codes. |
| `--totp` | `-t` | Generate live TOTP code and show remaining validity seconds. |
| `--info` | `-i` | Display all stored site metadata. |
| `--print` | `-p` | Print the result to `stdout`. |
| `--store <path>` | | Override store path (default `~/.voidpass/store`; also supports `VOIDPASS_STORE` / `VOIDPASS_HOME`). |

Passing a single field flag (`-u`, `-m`, `-n`, `-c`, `-t`) copies it to the clipboard (or prints it with `-p`). Passing multiple field flags prints labeled lines to `stdout`.

If a password is past its expiration interval, `vp` still returns it and prints a reminder to `stderr`.

### Examples

```bash
vp example.com admin
vp example.com admin -p
vp example.com admin --rotate --expires 90d
vp example.com admin -u
vp example.com admin -t -p
vp example.com admin --info
```

## Quick Generation

```text
vp generate [-l <N>] [-p]              # alias: gen
```

Generates a random alphanumeric password without requiring a master password or local store. Copies to the clipboard by default (`-l` / `--length` defaults to `12`, `-p` / `--print` prints to `stdout`).

## Rulesets

```text
vp create ruleset <name> [flags]
vp get ruleset <name>
vp list rulesets                       # alias: ls
vp update ruleset <name> [flags]
vp delete ruleset <name> [--force]     # alias: rm
```

| Flag | Short | Description |
| --- | --- | --- |
| `--length <N>` | `-l` | Exact password length (`>= 1`). |
| `--charset <preset\|chars>` | `-c` | Allowed characters (preset name or literal string). |
| `--same-char-max <N:set>` | `-s` | Repeatable. Cap repeats of any single character in a set (`N` alone applies to the full charset). |
| `--at-least <N:set>` | `-a` | Repeatable. Require at least `N` characters from a class or literal string. |
| `--at-most <N:set>` | `-x` | Repeatable. Allow at most `N` characters from a class or literal string. |
| `--force` | | Skip reference confirmation on `update`, or delete referenced ruleset on `delete` (reverting sites to default). |

## Sites

```text
vp create site <address> [username|email] [flags]
vp get site <address> [username|email]
vp update site <address> [username|email] [flags]
vp delete site <address> [username|email]     # alias: rm
```

There is no `vp list sites` command because VoidPass never stores plaintext site addresses on disk.

| Flag | Short | Description |
| --- | --- | --- |
| `--name <label>` | | Display label for the site profile (never affects password generation). |
| `--ruleset <name>` | `-r` | Bind a named ruleset to the site. |
| `--expires <duration>` | `-e` | Set rotation interval (`14d`, `6w`, `2mo`, `1y`). |
| `--username <text>` | `-u` | Store account username (seeded into password derivation). |
| `--email <text>` | `-m` | Store account email address (seeded into password derivation). |
| `--note <text>` | `-n` | Store or replace note (use `@path/to/file` to read from a file). |
| `--recovery <codes>` | `-c` | Store 2FA recovery codes (comma-separated or repeatable). |
| `--totp <secret>` | `-t` | Store a Base32 TOTP secret or `otpauth://` URI (queried with `vp <address> [username|email] -t`). |
| `--save-password` | | Save an existing password for this site (warns and prompts with masked input). Returned instead of deriving until rotated. |

At least one of `--name`, `--username`, or `--email` must be set when saving a site profile.

Extra flags on `update site`:

- `--append-note <text>` / `--clear-note`
- `--add-recovery <codes>` / `--clear-recovery`
- `--clear-name` / `--clear-username` / `--clear-email` / `--clear-totp`
- `--clear-ruleset` / `--clear-expires` / `--clear-saved-password`

If `update site` changes anything that can affect password generation (username, email, or bound ruleset), VoidPass prompts you to save the current password, continue (copying the previous password to your clipboard immediately), or cancel.

`delete site` overwrites the site row with chaff and reverts the site to stateless derivation.

## Export, Import & Store

```text
vp export [address...] [-o <path>] [--rulesets-only]
vp import <file> [--overwrite]
vp store
```

- `vp export` saves a full export to `./vpstore` in your current directory when `-o` is omitted.
- Any `-o` path without a file extension is treated as a directory (creating missing directories automatically and writing `vpstore` inside). Provide a file extension (e.g. `-o backups/work.vp`) to choose a custom filename.
- `vp export example.com other.com -o backups` exports only those sites to `./backups/vpstore`, padded with fresh chaff.
- `vp export --rulesets-only` exports only named rulesets to `./vpstore`.
- `vp import <file>` merges rows by keeping newer rotations, and prompts on ruleset conflicts unless `--overwrite` is passed.
- `vp store` opens your local store location in the system file explorer.

## Duration Formats

`d` (days), `w` (weeks), `mo` (months), `y` (years). Examples: `14d`, `6w`, `3mo`, `1y`.
