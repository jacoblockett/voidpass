# Getting Started

[Back to User Guide](README.md)

## Installation

Download the archive for your OS and architecture from [GitHub Releases](https://github.com/jacoblockett/voidpass/releases), extract it, and follow [INSTALLATION_INSTRUCTIONS.md](../INSTALLATION_INSTRUCTIONS.md) (included inside the archive).

You can also run the extracted `vp` / `vp.exe` binary directly as a portable executable, or install with Go (`go install github.com/jacoblockett/voidpass/cmd/vp@latest`).

## Stateless vs. Local State

- **Stateless (default):** Running `vp example.com` (or `vp example.com admin`) prompts for your master password with hidden input, derives your password, copies it to the clipboard, and writes zero files to disk.
- **Local site profiles (opt-in):** VoidPass only creates `~/.voidpass/store` when you rotate (`--rotate`), set an expiry (`--expires`), create a ruleset, or save site data (`create site` / `update site`). Adding a profile name, note, recovery code, TOTP seed, or expiry never changes an unrotated site's password.

## Multiple Site Profiles

You can pass an optional case-sensitive `[profile|username|email]` after the site address:

```bash
vp zoom.us studio1
vp zoom.us studio2@example.com
```

- For stored profiles, the identifier matches against a profile's name, username, or email. In pure stateless mode (no stored profile), pass your username or email directly.
- Username and email are mixed case-sensitively into password derivation, so `studio1`, `studio2`, and `Studio1` all produce different passwords even in pure stateless mode.
- For stored site profiles, at least one of `name`, `username`, or `email` must be set. Password derivation uses `username` and `email` (never `name`, which is a display label only).
- If you look up a site without specifying an identifier, VoidPass only asks which profile to use when needed.
- If you update anything that can affect password generation (username, email, or bound ruleset), VoidPass warns you first and lets you either save the current password to the site, continue (copying the previous password to your clipboard immediately), or cancel.

## Built-In Default Ruleset

Sites without a bound ruleset use this fixed default:

- **Length:** 12 characters
- **Characters:** 94 printable ASCII characters (`A-Z`, `a-z`, `0-9`, and symbols)
- **Required:** at least 1 uppercase, 1 lowercase, 1 digit, and 1 symbol

## Address Normalization

Addresses are normalized before derivation or lookup so full browser URLs collapse cleanly while subdomains and paths stay separate:

- Scheme (`http://`, `https://`), default ports (`:80`, `:443`), leading `www.`, query strings, fragments, and trailing slashes are stripped.
- Hostnames must be a valid domain name, IP address, or `localhost` (with optional port). Hostnames are lowercased; non-`www` subdomains and paths are kept.

| Input | Normalized Key |
| --- | --- |
| `https://www.example.com/` | `example.com` |
| `EXAMPLE.COM` | `example.com` |
| `https://admin.example.com` | `admin.example.com` |
| `https://www.example.com/login/?ref=nav` | `example.com/login` |

## Interactive Prompts & Stdin

Master passwords are never passed as command-line arguments. VoidPass always prompts with hidden input in interactive terminals, or reads from `stdin` when piped:

```bash
printf '%s' "$MASTER_PASSWORD" | vp example.com admin
```

Run bare `vp` (or omit any required argument) to use the interactive menu. Press `Shift+Tab` to go back, `Del` to clear a highlighted field or constraint in the site and ruleset editors, and `Esc` to exit.
