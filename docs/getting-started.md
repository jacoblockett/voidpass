# Getting Started

[Back to User Guide](README.md)

## Stateless vs. Local State

- **Stateless (default):** Running `vp example.com` (or `vp example.com admin`) prompts for your master password with hidden input, derives your password, copies it to the clipboard, and writes zero files to disk.
- **Local recipes (opt-in):** VoidPass only creates `~/.voidpass/store` when you rotate (`--rotate`), set an expiry (`--expires`), create a ruleset, or save site data (`create site` / `update site`). Adding a note, recovery code, TOTP seed, or expiry never changes an unrotated site's password.

## Multiple Accounts (Username or Email)

You can pass an optional case-sensitive `[username|email]` after the site address:

```bash
vp zoom.us studio1
vp zoom.us studio2@example.com
```

- The account identifier is mixed into the password derivation seed, so `studio1`, `studio2`, and `Studio1` all produce different passwords even in pure stateless mode.
- For stored sites, VoidPass uses `username` as the account seed when set, otherwise `email`. Each `(address, account)` pair gets its own independent recipe in `~/.voidpass/store`.
- If you look up a site without specifying an account, VoidPass only asks which account to use when multiple accounts are stored for that site.
- If you update a site's username or email in a way that changes its password seed, VoidPass warns you first and lets you either save the current password to the site, continue (copying the previous password to your clipboard immediately), or cancel.

## Built-In Default Ruleset

Sites without a bound ruleset use this fixed default:

- **Length:** 12 characters
- **Characters:** 94 printable ASCII characters (`A-Z`, `a-z`, `0-9`, and symbols)
- **Required:** at least 1 uppercase, 1 lowercase, 1 digit, and 1 symbol

## Address Normalization

Addresses are normalized before derivation or lookup so full browser URLs collapse cleanly while subdomains and paths stay separate:

- Scheme (`http://`, `https://`), default ports (`:80`, `:443`), leading `www.`, query strings, fragments, and trailing slashes are stripped.
- Hostnames are lowercased. Non-`www` subdomains and paths are kept.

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

Run bare `vp` (or omit any required argument) to use the interactive menu. Press `Shift+Tab` to go back, `Del` to clear a highlighted field in the site editor, and `Esc` to exit.
