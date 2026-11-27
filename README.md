# VoidPass

VoidPass (`vp`) is a cross-platform, semi-stateless command-line password manager written in Go.

It derives passwords on the fly from your master password, site address, and optional username or email without saving derived passwords to disk. When a site needs custom rules, rotation, expiration reminders, or stored account details (profile name, username, email, notes, 2FA recovery codes, TOTP, or an optional legacy password), VoidPass stores an obfuscated local site profile in `~/.voidpass/store`.

## Features

- **Stateless by default:** Recover passwords anywhere with just your master password and zero files.
- **No passwords on disk:** Derived passwords are never stored.
- **Multiple profiles per site:** Differentiate multiple accounts on the same site (such as `admin` and `user@example.com`) using case-sensitive usernames/emails seeded into password derivation, plus optional profile labels.
- **Custom rulesets:** Reusable rules for exact length, character sets, per-charset repetition caps, and minimum/maximum character counts.
- **Quick password generator:** Run `vp generate` for a fast random alphanumeric password without a master password or store.
- **Optional encrypted site data:** Store profile names, usernames, emails, notes, 2FA recovery codes, and TOTP seeds with unlimited per-site storage.
- **Interactive terminal UI:** Run bare `vp` or omit required arguments for guided prompts (`Shift+Tab` goes back, `Esc` exits).
- **Portable export and merge:** Export your store and merge cleanly across devices.

## Install

### Prebuilt Release Archive

Download the archive for your OS and architecture from [Releases](https://github.com/jacoblockett/voidpass/releases) and follow [INSTALLATION_INSTRUCTIONS.md](INSTALLATION_INSTRUCTIONS.md) (also included inside each archive).

Each archive contains `vp` (or `vp.exe`), a local installer (`install.bat` on Windows, `install.sh` on macOS/Linux), `INSTALLATION_INSTRUCTIONS.md`, and `LICENSE`. You can also run `vp` directly as a portable binary without installing it.

### With Go

Requires Go 1.25 or newer:

```bash
go install github.com/jacoblockett/voidpass/cmd/vp@latest
```

### From Source

```bash
git clone https://github.com/jacoblockett/voidpass.git
cd voidpass
go build -o vp ./cmd/vp
```

## Quick Start

Derive a password (VoidPass always prompts for your master password with hidden input so it never touches shell history):

```bash
vp example.com
vp example.com admin          # optional: include a case-sensitive username or email
vp example.com admin -p       # print to stdout instead of only copying
```

Run bare `vp` for the interactive menu:

```bash
vp
```

Rotate a password or add an expiration reminder:

```bash
vp example.com admin --rotate
vp example.com admin --expires 90d
```

Create a custom ruleset and bind it to a site (applied automatically on future lookups):

```bash
vp create ruleset bank -l 16 -c alnum-symbols -a 1:upper -a 1:numeric -s 2:alnum-symbols
vp create site bank.example.com -r bank -u jsmith -m j@example.com
```

Pull individual site fields, a live TOTP code, or all metadata:

```bash
vp example.com admin -u       # username
vp example.com admin -m       # email
vp example.com admin -t       # live TOTP code + remaining seconds
vp example.com admin --info   # all stored metadata
```

Export and import your local store:

```bash
vp export
vp import vpstore
```

## Documentation

See the **[User Guide](docs/README.md)** for full command usage, rulesets, security notes, and syncing.

## License

[MIT](LICENSE)
