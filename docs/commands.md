# Command Reference

[Back to User Guide](README.md)

Master passwords are always requested via a masked prompt (or piped via `stdin`). Run bare `vp` or omit required arguments for interactive prompts (`Shift+Tab` goes back, `Del` clears a field in the profile editor, `Esc` exits).

## Password, TOTP & Field Lookup

```text
vp <profile> [label|username|email] [flags]
```

`<profile>` can be a web address (domain, URL, IP, or `localhost`), a plain profile name (such as `Steam` or `"Home Wi-Fi"`), or the encrypted label (`--label`) of a stored profile.

Automatically applies any bound ruleset, rotation salt, saved legacy password, and expiration check stored for `<profile>` (and optional case-sensitive `[label|username|email]`). Copies the result to the clipboard by default.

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
| `--info` | `-i` | Display all stored profile metadata. |
| `--print` | `-p` | Print the result to `stdout`. |
| `--store <path>` | | Override store path (default `~/.voidpass/store`; also supports `VOIDPASS_STORE` / `VOIDPASS_HOME`). |

Passing a single field flag (`-u`, `-m`, `-n`, `-c`, `-t`) copies it to the clipboard (or prints it with `-p`). Passing multiple field flags prints labeled lines to `stdout`.

If a password is past its expiration interval, `vp` still returns it and prints a reminder to `stderr`.

### Examples

```bash
vp example.com admin
vp "Home Wi-Fi"
vp "Bank Personal" -p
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
| `--length <N>` | `-l` | Exact password length (`>= 1`). When omitted on `create ruleset`, inferred as the smallest satisfiable length from `--at-least` constraints. |
| `--charset <preset\|chars>` | `-c` | Allowed characters (preset name or literal string). When omitted on `create ruleset`, inferred from `--at-least` constraints. |
| `--same-char-max <N:set>` | `-s` | Repeatable. Cap repeats of any single character in a set (`N` alone applies to the full charset). |
| `--at-least <N:set>` | `-a` | Repeatable. Require at least `N` characters from a class or literal string. |
| `--at-most <N:set>` | `-x` | Repeatable. Allow at most `N` characters from a class or literal string. |
| `--force` | | Skip reference confirmation on `update`, or delete referenced ruleset on `delete` (reverting profiles to default). |

## Profiles

```text
vp create profile <profile> [username|email] [flags]
vp get profile <profile> [label|username|email]
vp list profiles [-p]                                # alias: ls
vp update profile <profile> [label|username|email] [flags]
vp delete profile <profile> [label|username|email]     # alias: rm
```

`vp list profiles` prompts for your master password and decrypts stored profiles in memory. In interactive terminals, start typing to filter and press `Enter` to copy the selected profile's password (add `-p` to also print it). When piped or non-interactive, it prints each profile on its own line.

| Flag | Short | Description |
| --- | --- | --- |
| `--label <text>` | | Optional display and lookup label for the profile (never affects password generation). |
| `--ruleset <name>` | `-r` | Bind a named ruleset to the profile. |
| `--expires <duration>` | `-e` | Set rotation interval (`14d`, `6w`, `2mo`, `1y`). |
| `--username <text>` | `-u` | Store account username (seeded into password derivation). |
| `--email <text>` | `-m` | Store account email address (seeded into password derivation). |
| `--note <text>` | `-n` | Store or replace note (use `@path/to/file` to read from a file). |
| `--recovery <codes>` | `-c` | Store 2FA recovery codes (comma-separated or repeatable). |
| `--totp <secret>` | `-t` | Store a Base32 TOTP secret or `otpauth://` URI (queried with `vp <profile> [label|username|email] -t`). |
| `--save-password` | | Save an existing password for this profile (warns and prompts with masked input). Returned instead of deriving until rotated. |

Extra flags on `update profile`:

- `--append-note <text>` / `--clear-note`
- `--add-recovery <codes>` / `--clear-recovery`
- `--clear-label` / `--clear-username` / `--clear-email` / `--clear-totp`
- `--clear-ruleset` / `--clear-expires` / `--clear-saved-password`

If `update profile` changes anything that can affect password generation (username, email, or bound ruleset), VoidPass prompts you to save the current password, continue (copying the previous password to your clipboard immediately), or cancel.

`delete profile` lets you multi-select profiles when more than one matches a target, overwriting their rows (and any continuation chunks) with chaff.

## Export, Import & Store

```text
vp export [directory]
vp import <file> [--overwrite]
vp update master
vp store
```

- `vp export` saves your store to `./vpstore` in your current directory.
- `vp export ./backups` creates missing directories automatically and saves to `./backups/vpstore` (include a file extension such as `vp export ./backups/work.vp` to specify a custom filename).
- `vp import <file>` auto-detects VoidPass store backups (merging newer rotations and prompting on ruleset conflicts unless `--overwrite` is passed) as well as unencrypted exports from major password managers and browsers.
- `vp update master` changes your VoidPass master password, saving current derived passwords into the store to preserve them and re-encrypting every profile under a fresh salt. Rotate profiles afterward to clear saved passwords from disk.
- `vp store` opens your local store location in the system file explorer.

## Version

```text
vp version
vp -v
vp --version
```

Prints the installed VoidPass version (for example, `VoidPass v1.0.0`).

## Duration Formats

`d` (days), `w` (weeks), `mo` (months), `y` (years). Examples: `14d`, `6w`, `3mo`, `1y`.
