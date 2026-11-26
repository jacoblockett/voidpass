# VoidPass

VoidPass (`vp`) is a cross-platform, semi-stateless command-line password manager written in Go.

It derives passwords on the fly from your master password and a site address, without ever saving derived passwords to disk. When a site needs custom password rules, rotation, expiration reminders, or stored account details (username, email, notes, 2FA recovery codes, TOTP), VoidPass saves an obfuscated local recipe in `~/.voidpass/store.vpdb`.

## Features

- **Stateless by default:** Recover passwords anywhere with just your master password and zero files.
- **No passwords on disk:** Derived passwords are never stored, not even encrypted.
- **Custom rulesets:** Reusable rules for exact length, character sets, repetition caps, and minimum/maximum character counts.
- **Optional encrypted site data:** Store usernames, emails, notes, 2FA recovery codes, and TOTP seeds.
- **Interactive prompts:** Omit any required argument (or run bare `vp`) to be prompted in the terminal.
- **Portable export and merge:** Export full stores, selected sites, or rulesets alone, and merge across devices.

## Install

### Prebuilt Binary

Download the binary for Linux, macOS, or Windows from [Releases](https://github.com/jacoblockett/voidpass/releases) and add `vp` to your `PATH`.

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

Derive a password and copy it to your clipboard (touches zero files if no local recipe exists):

```bash
vp github.com <master_password>
```

Print the password to `stdout` instead of only copying it:

```bash
vp github.com <master_password> -p
```

Omit `<master_password>` (or run bare `vp`) for an interactive terminal prompt:

```bash
vp github.com
vp
```

Rotate a password or add an expiration reminder:

```bash
vp github.com <master_password> --rotate
vp github.com <master_password> --expires 90d
```

Create a custom ruleset and bind it to a site (applied automatically on future lookups):

```bash
vp create ruleset bank -l 16 -c alnum-symbols -a 1:upper -a 1:numeric -b '"\<>' -s 2
vp create site bank.example.com <master_password> -r bank -u jsmith -m j@example.com
```

Query a site's metadata or live TOTP code:

```bash
vp github.com <master_password> --info
vp github.com <master_password> -t
```

Export and import your local store:

```bash
vp export -o backup.vpdb
vp import backup.vpdb
```

## Documentation

See the **[User Guide](docs/README.md)** for full command usage, rulesets, security notes, and syncing.

## License

[MIT](LICENSE)
