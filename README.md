# VoidPass

VoidPass (`vp`) is a cross-platform, semi-stateless command-line password manager written in Go.

It derives strong, deterministic passwords on the fly from your master password and a site address—so you can recover passwords on any machine with zero files on disk. When a site imposes quirky password rules, requires periodic rotation, or needs space for notes and 2FA backup data, VoidPass lets you opt in to an obfuscated local store without ever saving a single password to disk.

## Key Features

- **Stateless by default:** Generate the same password for any address on any machine using only your master password—zero files required.
- **No passwords on disk:** Derived passwords are never stored anywhere, not even encrypted.
- **Rich rule-based generation:** Define reusable constraint profiles (length bounds, custom character sets, banned characters, per-character repetition caps, and minimum/maximum character-class counts) and bind them to sites.
- **Obfuscated local state:** Optional site recipes, rotation salts, notes, 2FA recovery codes, and TOTP seeds are stored using Argon2id, HKDF-SHA256, XChaCha20-Poly1305, blind indexing, fixed-size encrypted envelopes, and chaff rows to minimize your on-disk footprint.
- **Interactive terminal prompts:** Omit a required argument—or run bare `vp`—and VoidPass smoothly prompts for what it needs in the terminal.
- **Portable export & blind merge:** Export your entire store, selected sites, or rulesets alone, and merge stores across devices without exposing site names.

## Installation

### From Releases

Download the latest prebuilt binary for Linux, macOS, or Windows from the [GitHub Releases](https://github.com/jacoblockett/voidpass/releases) page and place `vp` (or `vp.exe`) on your `PATH`.

### With Go

Requires Go 1.25 or newer:

```bash
go install github.com/jacoblockett/voidpass/cmd/vp@latest
```

### Build from Source

```bash
git clone https://github.com/jacoblockett/voidpass.git
cd voidpass
go build -o vp ./cmd/vp
```

## Quick Start

### Derive a Password (Stateless)

Pass any site address to `vp`:

```bash
vp github.com
```

VoidPass prompts for your master password with hidden input, derives your password using the built-in default ruleset (12 printable ASCII characters with at least one uppercase letter, lowercase letter, digit, and symbol), copies it directly to your clipboard, and leaves zero files on disk.

You can also run bare `vp` with no arguments to launch an interactive prompt for the target address or action:

```bash
vp
```

Print the password instead of (or in addition to) copying it:

```bash
vp github.com --print
```

### Rotate a Password or Track Expiration

When you need a fresh password for a site or want expiration reminders, VoidPass covertly initializes local state for that site:

```bash
# Generate a new password for github.com by rotating its salt
vp github.com --rotate

# Warn on stderr if the password is older than 90 days
vp github.com --expires 90d
```

### Create and Bind a Custom Ruleset

For sites with strict password policies, create a named ruleset and bind it to the site:

```bash
vp create ruleset legacy-bank \
  --min-length 8 \
  --max-length 16 \
  --charset alnum-symbols \
  --at-least 1:upper \
  --at-least 1:digit \
  --ban '"\<>' \
  --same-char-max 2

vp create site bank.example.com --ruleset legacy-bank --expires 90d
```

Future calls to `vp bank.example.com` automatically apply the `legacy-bank` ruleset.

### Store Optional Site Data

Attach encrypted notes, 2FA recovery codes, or a TOTP seed to a site recipe, then inspect them anytime:

```bash
vp update site github.com \
  --note "Primary personal account" \
  --recovery "AAAA-1111,BBBB-2222" \
  --totp "otpauth://totp/GitHub:you?secret=JBSWY3DPEHPK3PXP"

vp github.com --info
```

### Export and Sync

```bash
# Export your entire store
vp export -o backup.vpdb

# Merge a backup into another machine's store
vp import backup.vpdb
```

## Documentation

For complete command references, ruleset syntax, interactive workflows, security details, and syncing guides, see the **[User Guide Table of Contents](docs/README.md)**.

## License

VoidPass is released under the [MIT License](LICENSE).
