# Getting Started

[Back to User Guide](README.md)

## Installation

Download the archive for your OS and architecture from [GitHub Releases](https://github.com/jacoblockett/voidpass/releases), extract it, and follow [INSTALLATION_INSTRUCTIONS.md](../INSTALLATION_INSTRUCTIONS.md) (included inside the archive).

You can also run the extracted `vp` / `vp.exe` binary directly as a portable executable, or install with Go (`go install github.com/jacoblockett/voidpass/cmd/vp@latest`).

## Stateless vs. Local State

- **Stateless (default):** Running `vp example.com`, `vp "Home Wi-Fi"`, or `vp example.com admin` prompts for your master password with hidden input, derives your password, copies it to the clipboard, and writes zero files to disk.
- **Local profiles (opt-in):** VoidPass only creates `~/.voidpass/store` when you rotate (`--rotate`), set an expiry (`--expires`), create a ruleset, or save profile data (`create profile` / `update profile`). Adding a label name, note, recovery code, TOTP seed, or expiry never changes an unrotated profile's password.

## Multiple Profiles & Dual Lookup

You can pass an optional case-sensitive `[name|username|email]` after the profile target:

```bash
vp zoom.us studio1
vp zoom.us studio2@example.com
```

- For stored profiles, the second argument matches against a profile's label name, username, or email. In pure stateless mode (no stored profile), pass your username or email directly.
- Username and email are mixed case-sensitively into password derivation, so `studio1`, `studio2`, and `Studio1` all produce different passwords even in pure stateless mode.
- Label `name` (`--name`) is a display and lookup label only and never enters password derivation.
- If a stored profile has both a web address and a label name (for example, `bank.example.com` with `--name "Bank Personal"`), you can query, rotate, update, or delete it by either `vp bank.example.com` or `vp "Bank Personal"`. Both resolve to the exact same row and derive the exact same password.
- If you look up a profile without specifying a secondary identifier, VoidPass only asks which profile to use when needed.
- If you update anything that can affect password generation (username, email, or bound ruleset), VoidPass warns you first and lets you either save the current password to the profile, continue (copying the previous password to your clipboard immediately), or cancel.

## Built-In Default Ruleset

Profiles without a bound ruleset use this fixed default:

- **Length:** 12 characters
- **Characters:** 94 printable ASCII characters (`A-Z`, `a-z`, `0-9`, and symbols)
- **Required:** at least 1 uppercase, 1 lowercase, 1 digit, and 1 symbol

## Profile Normalization

The first argument `<profile>` accepts either a web address (domain, URL, IP address, or `localhost`) or a plain profile name (such as `Steam` or `"Home Wi-Fi"`):

- **Web addresses:** Scheme (`http://`, `https://`), default ports (`:80`, `:443`), leading `www.`, query strings, fragments, and trailing slashes are stripped. Hostnames are lowercased; non-`www` subdomains and paths are kept.
- **Plain profile names:** Surrounding whitespace is trimmed, internal spaces are collapsed to a single space, and text is lowercased.
- **Reserved command names:** Top-level `vp` subcommands (`create`, `get`, `list`, `ls`, `update`, `delete`, `rm`, `export`, `import`, `generate`, `gen`, `store`, `help`, `version`) and inputs starting with `-` cannot be used as profile targets so CLI subcommands remain unambiguous.

| Input | Normalized Key |
| --- | --- |
| `https://www.example.com/` | `example.com` |
| `EXAMPLE.COM` | `example.com` |
| `https://admin.example.com` | `admin.example.com` |
| `https://www.example.com/login/?ref=nav` | `example.com/login` |
| `Steam` | `steam` |
| `"  Home   Wi-Fi "` | `home wi-fi` |

## Interactive Prompts & Stdin

Master passwords are never passed as command-line arguments. VoidPass always prompts with hidden input in interactive terminals, or reads from `stdin` when piped:

```bash
printf '%s' "$MASTER_PASSWORD" | vp example.com admin
```

Run bare `vp` (or omit any required argument) to use the interactive menu. Press `Shift+Tab` to go back, `Del` to clear a highlighted field or constraint in the profile and ruleset editors, and `Esc` to exit.
