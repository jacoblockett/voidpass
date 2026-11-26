# Command Reference

[← Back to User Guide TOC](README.md)

VoidPass keeps everyday password derivation fast at the root command (`vp`) and organizes stateful operations under consistent `verb noun` subcommands (`create`, `get`, `list`, `update`, `delete`), plus `export` and `import`.

Whenever a required argument is omitted—including running bare `vp`—VoidPass opens an interactive terminal prompt to collect it.

---

## Root Derivation (`vp`)

```text
vp [address] [master_password] [flags]
```

Derives the password for `<address>`, copies it to the clipboard, and keeps terminal output clean.

- If no arguments are passed (`vp`), launches an interactive prompt to enter a target address or jump to site/ruleset management.
- If no local recipe exists for `<address>`, VoidPass runs purely statelessly using the built-in default ruleset and writes zero files to disk.
- If a local recipe exists, VoidPass automatically applies its bound ruleset, rotation salt (`rot_salt`), and expiration check.

### Flags

| Flag | Short | Description |
| --- | --- | --- |
| `--ruleset <name>` | `-r` | Override the ruleset for this derivation only (falls back to bound ruleset or built-in default when omitted). |
| `--rotate`, `--rot` | | Generate a new `rot_salt` on disk (covertly initializing site state if none exists), reset the rotation timestamp to now, and derive/copy the new password. |
| `--expires <duration>` | `-e` | Set or update the password rotation interval (for example, `14d`, `6w`, `2mo`, `1y`). Covertly initializes site state if none exists without changing the derived password. |
| `--info` | `-i` | Decrypt and display stored site metadata (bound ruleset, rotation/expiration status, notes, 2FA recovery codes, and live TOTP code if configured). |
| `--print` | `-p` | Write the derived password to `stdout` instead of (or alongside) copying to the clipboard. |

### Expiration Warnings

When a site has an expiration interval configured and `now > rotated_at + expires_duration`, `vp <address>` **does not block derivation**. It still computes and copies your current password so you are never locked out, and prints a warning to `stderr`:

```text
Warning: password for github.com expired 6 days ago. Rotate with: vp github.com --rotate
```

### Examples

```bash
# Stateless derivation (prompts for master password)
vp github.com

# Interactive mode (prompts for address or action)
vp

# Print derived password to stdout
vp github.com -p

# One-off derivation using an existing named ruleset
vp legacy.example.com -r legacy-bank

# Rotate password and set a 90-day reminder
vp github.com --rotate --expires 90d

# Inspect notes, recovery codes, and live TOTP code
vp github.com --info
```

---

## Ruleset Management

Rulesets are named, reusable constraint profiles stored in your local store and bound to sites by reference.

```text
vp create ruleset [name] [constraint_flags...]
vp get ruleset [name]
vp list rulesets                              # alias: vp ls rulesets
vp update ruleset [name] [constraint_flags...]
vp delete ruleset [name] [--force]            # alias: vp rm ruleset [name]
```

### Constraint Flags (`create ruleset` & `update ruleset`)

| Flag | Short | Value / Format | Description |
| --- | --- | --- | --- |
| `--min-length` | `-m` | `<int>` | Minimum password length (`>= 1`). |
| `--max-length` | `-M` | `<int>` | Maximum password length (`>= min-length`). |
| `--length` | `-l` | `<int>` | Shorthand to set both `--min-length` and `--max-length` to the same exact length. |
| `--charset` | `-c` | `<preset\|chars>` | Allowed character pool: preset name (`alnum-symbols`, `alnum`, `alpha`, `upper`, `lower`, `numeric`) or a custom string of characters. |
| `--same-char-max` | `-s` | `<int>` | Maximum times any single character may appear (`0` = unlimited). |
| `--at-least` | `-a` | `<N>:<class\|chars>` | Repeatable. Require at least `N` characters (`N >= 1`) from a character class or custom character set. |
| `--at-most` | `-x` | `<N>:<class\|chars>` | Repeatable. Allow at most `N` characters (`N >= 0`) from a character class or custom character set. `0:<chars>` bans those characters. |
| `--ban` | `-b` | `<chars>` | Shorthand for `--at-most 0:<chars>`; excludes specific characters from the allowed pool. |

### Update & Delete Safeguards

- **`vp update ruleset <name>`:** Because sites bind to rulesets by reference, changing a ruleset's constraints changes the passwords derived for every site referencing it. VoidPass warns and asks for confirmation when active site records reference `<name>`.
- **`vp delete ruleset <name>`:** Warns and aborts if active site records reference `<name>`. Pass `--force` to delete the ruleset anyway and revert all referencing sites back to the built-in default ruleset.
- **Constraint validation:** Before saving, VoidPass verifies that your length bounds, character set, repetition cap, and at-least/at-most constraints are mutually satisfiable.

See [Rulesets & Password Constraints](rulesets.md) for detailed rules, preset definitions, and examples.

---

## Site Data Management

Manage site recipes and optional encrypted data (notes, 2FA recovery codes, and TOTP seeds).

```text
vp create site [address] [flags]
vp get site [address]
vp update site [address] [flags]
vp delete site [address]                      # alias: vp rm site [address]
```

> **Note:** There is intentionally **no `vp list sites` command**. Plaintext site addresses are never stored on disk; see [Blind Indexing](security-and-storage.md#blind-indexing--why-there-is-no-list-sites) for why.

### Flags for `create site` and `update site`

| Flag | Short | Description |
| --- | --- | --- |
| `--ruleset <name>` | `-r` | Bind an existing named ruleset to `<address>`. |
| `--expires <duration>` | `-e` | Set or update the rotation interval (e.g., `90d`, `3mo`, `1y`). |
| `--note <text>` | `-n` | Attach or replace encrypted site notes. Prefix with `@` (e.g., `--note @notes.txt`) to read content from a file. |
| `--recovery <codes>` | `-c` | Store 2FA recovery codes. Accepts comma-separated values or repeatable `-c` flags. |
| `--totp <secret>` | `-t` | Store an optional TOTP base32 secret or `otpauth://` URI so `vp get site <address>` and `vp <address> --info` can render live 6-digit codes. |

### Additive & Cleanup Flags (`update site` only)

| Flag | Description |
| --- | --- |
| `--append-note <text>` | Append text (or `@path/to/file`) to the existing note instead of replacing it. |
| `--clear-note` | Remove stored notes from the site envelope. |
| `--add-recovery <codes>` | Append additional recovery codes without erasing existing ones. |
| `--clear-recovery` | Remove all stored 2FA recovery codes. |
| `--clear-totp` | Remove the stored TOTP secret. |
| `--clear-ruleset` | Unbind the custom ruleset and fall back to the built-in default ruleset. |
| `--clear-expires` | Remove the expiration interval for the site. |

### Deleting a Site (`delete site` / `rm site`)

`vp delete site <address>` wipes the site's blind row and replaces it with fresh chaff data. Afterwards, `<address>` reverts to pure stateless derivation (using the built-in default ruleset with no `rot_salt`).

---

## Portability (`export` & `import`)

```text
vp export [address...] [flags]
vp import [file] [flags]
```

### `vp export`

| Flag | Short | Description |
| --- | --- | --- |
| `--out <file>` | `-o` | Output file path. Writes to `stdout` when omitted. |
| `--rulesets-only` | | Export only named ruleset definitions (no site rows). |

- With **no `<address>` arguments**, exports the entire store (header, all shuffled rows + chaff, and named rulesets).
- With **one or more `<address>` arguments** (e.g., `vp export github.com proton.me -o subset.vpdb`), exports only those matching rows padded with freshly generated chaff rows so account count remains hidden.

### `vp import`

| Flag | Description |
| --- | --- |
| `--overwrite` | Force incoming rows and rulesets to win on timestamp or name conflicts. |

- Merges incoming site rows blindly by `lookup_id`, keeping the newer row based on `rotated_at` timestamps without decrypting site addresses.
- Imports non-conflicting named rulesets (and resolves conflicts via prompt or `--overwrite`).

See [Export, Import & Multi-Device Sync](export-and-sync.md) for workflows and examples.

---

## Duration Formats

Expiration flags (`-e, --expires`) accept compact human-readable durations:

| Suffix | Unit | Examples |
| --- | --- | --- |
| `d` | Days | `14d`, `30d`, `90d` |
| `w` | Weeks | `2w`, `6w` |
| `mo` | Months | `2mo`, `3mo`, `6mo` |
| `y` | Years | `1y`, `2y` |

---

**Next:** [Rulesets & Password Constraints →](rulesets.md)
