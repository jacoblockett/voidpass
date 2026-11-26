# Command Reference

[Back to User Guide](README.md)

Omit any required argument (or run bare `vp`) to be prompted interactively.

## Password & TOTP Lookup

```text
vp <address> <master_password> [flags]
```

Automatically applies any bound ruleset, rotation salt, and expiration check stored for `<address>`. Copies the result to the clipboard by default.

| Flag | Short | Description |
| --- | --- | --- |
| `--ruleset <name>` | `-r` | Override the ruleset for this lookup only. |
| `--rotate`, `--rot` | | Generate a new rotation salt, reset expiry timer, and copy the new password. |
| `--expires <duration>` | `-e` | Set or update rotation interval (`14d`, `6w`, `2mo`, `1y`). |
| `--totp` | `-t` | Generate the site's live TOTP code instead of a password and show how long it stays valid. |
| `--info` | `-i` | Display stored site metadata (bound ruleset, expiry, username, email, notes, recovery codes). |
| `--print` | `-p` | Print the password (or TOTP code with `-t`) to `stdout`. |
| `--store <path>` | | Override store path (default `~/.voidpass/store.vpdb`; also supports `VOIDPASS_STORE` / `VOIDPASS_HOME`). |

If a password is past its expiration interval, `vp` still derives and copies it and prints a reminder to `stderr`.

### Examples

```bash
vp github.com <master_password>
vp github.com <master_password> -p
vp github.com <master_password> --rotate --expires 90d
vp github.com <master_password> -t
vp github.com <master_password> -t -p
vp github.com <master_password> --info
```

## Rulesets

```text
vp create ruleset <name> [flags]
vp get ruleset <name>
vp list rulesets                                    # alias: ls
vp update ruleset <name> <master_password> [flags]
vp delete ruleset <name> <master_password> [--force] # alias: rm
```

| Flag | Short | Description |
| --- | --- | --- |
| `--length <N>` | `-l` | Exact password length (`>= 1`). |
| `--charset <preset\|chars>` | `-c` | Allowed characters (preset name or literal string). |
| `--same-char-max <N>` | `-s` | Max repeats of any single character (`0` = unlimited). |
| `--at-least <N:set>` | `-a` | Repeatable. Require at least `N` characters from a class or literal string. |
| `--at-most <N:set>` | `-x` | Repeatable. Allow at most `N` characters from a class or literal string. |
| `--ban <chars>` | `-b` | Exclude specific characters (shorthand for `--at-most 0:<chars>`). |
| `--force` | | Skip reference warning on `update`, or delete referenced ruleset on `delete` (reverting sites to default). |

## Sites

```text
vp create site <address> <master_password> [flags]
vp get site <address> <master_password>
vp update site <address> <master_password> [flags]
vp delete site <address> <master_password>          # alias: rm
```

There is no `vp list sites` command because VoidPass never stores plaintext site addresses on disk.

| Flag | Short | Description |
| --- | --- | --- |
| `--ruleset <name>` | `-r` | Bind a named ruleset to `<address>`. |
| `--expires <duration>` | `-e` | Set rotation interval (`14d`, `6w`, `2mo`, `1y`). |
| `--username <text>` | `-u` | Store account username. |
| `--email <text>` | `-m` | Store account email address. |
| `--note <text>` | `-n` | Store or replace note (use `@path/to/file` to read from a file). |
| `--recovery <codes>` | `-c` | Store 2FA recovery codes (comma-separated or repeatable). |
| `--totp <secret>` | `-t` | Store a Base32 TOTP secret or `otpauth://` URI (queried with `vp <address> <master_password> -t`). |

Extra flags on `update site`:

- `--append-note <text>` / `--clear-note`
- `--add-recovery <codes>` / `--clear-recovery`
- `--clear-username` / `--clear-email` / `--clear-totp`
- `--clear-ruleset` / `--clear-expires`

`delete site` overwrites the site row with chaff and reverts `<address>` to stateless derivation.

## Export & Import

```text
vp export [address...] [-o <file>] [--rulesets-only]
vp import <file> [--overwrite]
```

- `vp export` writes the full store (to `stdout` if `-o` is omitted).
- `vp export github.com proton.me -o subset.vpdb` exports only those sites, padded with fresh chaff.
- `vp export --rulesets-only -o rulesets.vpdb` exports only named rulesets.
- `vp import <file>` merges rows by keeping newer rotations, and prompts on ruleset conflicts unless `--overwrite` is passed.

## Duration Formats

`d` (days), `w` (weeks), `mo` (months), `y` (years). Examples: `14d`, `6w`, `3mo`, `1y`.
