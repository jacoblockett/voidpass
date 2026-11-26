# Getting Started

[Back to User Guide](README.md)

## Stateless vs. Local State

- **Stateless (default):** Running `vp github.com <master_password>` derives a password from your master password and `github.com`, copies it to your clipboard, and writes nothing to disk. You get the same password on any machine with zero files.
- **Local recipes (opt-in):** VoidPass only creates `~/.voidpass/store.vpdb` when you rotate a password (`--rotate`), set an expiry (`--expires`), create a ruleset, or save site data (`create site` / `update site`). Adding a note, username, email, or expiry never changes an unrotated site's password.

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
| `https://www.github.com/` | `github.com` |
| `GITHUB.COM` | `github.com` |
| `https://admin.github.com` | `admin.github.com` |
| `https://www.github.com/login/?ref=nav` | `github.com/login` |

## Interactive Prompts & Stdin

If you omit any required argument (such as `<master_password>`, `<address>`, or a ruleset name), or run bare `vp`, VoidPass opens an interactive terminal prompt.

You can also pipe your master password over `stdin` when omitting it from the command line:

```bash
printf '%s' "$MASTER_PASSWORD" | vp github.com
```
