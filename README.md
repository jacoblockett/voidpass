# VoidPass

VoidPass is a cross-platform, semi-stateless command-line password manager written in Go.

It derives passwords on the fly from your master password, profile name (a web address or plain name like `Steam` or `"Home Wi-Fi"`), and optional username or email without saving derived passwords to disk. When a profile needs custom rules, rotation, expiration reminders, or stored account details (name label, username, email, notes, 2FA recovery codes, TOTP, or an optional legacy password), VoidPass stores an obfuscated local profile in `~/.voidpass/store`.

## Features

- **Stateless by default:** Recover passwords anywhere with just your master password and zero files.
- **No passwords on disk:** Derived passwords are never stored.
- **Flexible profiles:** Use web addresses (auto-normalized from full browser URLs) or plain names (`Steam`, `"Home Wi-Fi"`), differentiate multiple accounts with case-sensitive usernames or emails, and query stored profiles by either their address or encrypted name.
- **Custom rulesets:** Reusable rules for exact length, character sets, per-charset repetition caps, and minimum/maximum character counts.
- **Quick password generator:** Run `vp generate` for a fast random alphanumeric password without a master password or store.
- **Optional encrypted profile data:** Store names, usernames, emails, notes, 2FA recovery codes, and TOTP seeds with unlimited per-profile storage.
- **Interactive terminal UI:** Run bare `vp` or omit required arguments for guided prompts.
- **Portable export and merge:** Export your store and merge cleanly across devices, or import from major password managers.

## Install

### Prebuilt Release Archive

Download the archive for your OS and architecture from [Releases](https://github.com/jacoblockett/voidpass/releases) and follow [INSTALLATION_INSTRUCTIONS.md](INSTALLATION_INSTRUCTIONS.md) (also included inside each archive).

### With Go

Requires Go 1.25 or newer:

```bash
go install github.com/jacoblockett/voidpass/cmd/vp@latest
```

### From Source

```bash
git clone https://github.com/jacoblockett/voidpass.git
cd voidpass
go install ./cmd/vp
```

Or build a local binary in the current directory with `go build -o vp ./cmd/vp` and run `./vp`.

<details>
<summary><code>vp</code> not found after <code>go install</code>?</summary>

`go install` puts `vp` in Go's bin folder (`~/go/bin`), which is separate from where the `go` compiler lives. Add it to your `PATH`:

**zsh**
```sh
echo 'export PATH="$(go env GOPATH)/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

**bash** (use `~/.bash_profile` on macOS)
```sh
echo 'export PATH="$(go env GOPATH)/bin:$PATH"' >> ~/.bashrc && source ~/.bashrc
```

**fish**
```fish
fish_add_path (go env GOPATH)/bin
```

**Windows (PowerShell)**
```powershell
$p = [Environment]::GetEnvironmentVariable("Path", "User").TrimEnd(';')
[Environment]::SetEnvironmentVariable("Path", "$p;$(go env GOPATH)\bin", "User")
```
Open a new terminal afterward.

</details>

## Quick Start

Derive a password (VoidPass always prompts for your master password with hidden input so it never touches shell history):

```bash
vp example.com
vp "Home Wi-Fi"
vp example.com admin          # specify a profile name, username, or email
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

Create a custom ruleset and bind it to a profile (applied automatically on future lookups):

```bash
vp create ruleset bank -l 16 -c alnum-symbols -a 1:upper -a 1:numeric -s 2:alnum-symbols
vp create profile bank.example.com --name "Bank Personal" -r bank -u jsmith -m j@example.com
```

Pull individual profile fields, a live TOTP code, or all metadata:

```bash
vp example.com admin -u       # username
vp example.com admin -m       # email
vp example.com admin -t       # live TOTP code + remaining seconds
vp example.com admin --info   # all stored metadata
```

Export, import, or update your master password:

```bash
vp list profiles              # browse and filter stored profiles (Enter copies password)
vp export
vp import vpstore
vp update master
```

## Documentation

See the **[User Guide](docs/README.md)** for full command usage, rulesets, security notes, and syncing.

## License

[MIT](LICENSE)
