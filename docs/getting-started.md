# Getting Started & Core Concepts

[← Back to User Guide TOC](README.md)

VoidPass is designed around a simple idea: **most of your accounts should require zero stored state**, and the accounts that do need custom rules, rotation, or 2FA notes should leave as small and opaque a footprint on disk as possible.

## How Semi-Stateless Password Generation Works

When you run:

```bash
vp github.com
```

VoidPass follows two paths seamlessly:

1. **Pure Stateless Mode (no local recipe exists):**
   - VoidPass normalizes `github.com`, derives a deterministic password from your master password and the normalized address using the built-in default ruleset, and copies it to your clipboard.
   - **Zero files are created or modified.** You can run `vp github.com` on a brand-new computer with nothing but your master password and get the exact same password.
2. **Stateful Recipe Mode (opt-in local state exists):**
   - Local state is only created when you explicitly opt in—for example, by rotating a password (`--rotate`), setting an expiration interval (`--expires`), binding a custom ruleset (`--ruleset`), or storing notes, recovery codes, or a TOTP seed (`create site` / `update site`).
   - Even when a site recipe exists on disk, **your password is still derived on the fly and never saved to disk**. Adding a note or expiration timer to an existing stateless site does not change its derived password.

## The Built-In Default Ruleset

When no custom ruleset is bound to a site (and no `-r, --ruleset` override is passed), VoidPass always uses its permanent built-in default ruleset:

| Setting | Default Value |
| --- | --- |
| Length | `12` characters (`min = 12`, `max = 12`) |
| Character set | Printable ASCII: uppercase (`A-Z`), lowercase (`a-z`), digits (`0-9`), and standard symbols (94 characters) |
| Required classes | At least `1` uppercase, `1` lowercase, `1` digit, and `1` symbol |
| Max same character | Unlimited (`0`) |

Because this default is permanently fixed, any account derived under the default ruleset can always be recovered on any device without a local store file.

## Address Normalization

Every `<address>` you pass to VoidPass goes through a deterministic 5-step normalizer before derivation or lookup. This lets you paste full URLs from your browser while keeping subdomains and distinct paths separate:

1. **Ensure parseable scheme:** Trims whitespace and temporarily prepends `https://` when no scheme (`://`) is present.
2. **Normalize host:** Lowercases the hostname, strips default ports (`:80` and `:443`), and strips a leading `www.` prefix only. Non-`www` subdomains such as `admin.` or `mail.` are preserved.
3. **Strip transient URL parts:** Discards query strings (`?next=...`) and fragments (`#login`).
4. **Normalize path:** Cleans dot-segments (`..`, `.`) and removes trailing slashes so `/` becomes empty while `/login/` becomes `/login`.
5. **Reassemble key:** Combines `host + path`.

### Normalization Examples

| What You Type | Canonical Key Used by VoidPass |
| --- | --- |
| `https://github.com` | `github.com` |
| `http://www.github.com/` | `github.com` |
| `GITHUB.COM` | `github.com` |
| `https://admin.github.com` | `admin.github.com` |
| `https://www.github.com/login/?ref=nav#top` | `github.com/login` |
| `https://intranet.corp:8443/app/` | `intranet.corp:8443/app` |

> **Tip:** Notice that `github.com`, `admin.github.com`, and `github.com/login` each produce distinct canonical keys—useful when you maintain separate logins on different subdomains or paths of the same host.

## Interactive Prompts

VoidPass uses interactive terminal forms whenever required input is omitted:

- **Running bare `vp`:** Launches an interactive prompt asking for the target site address, with an option to jump straight into site or ruleset management.
- **Missing required arguments on any subcommand:** Running commands such as `vp create ruleset`, `vp update site`, `vp delete ruleset`, or `vp import` without their required arguments opens guided prompts to collect the missing fields (name, address, constraints, file path, confirmation, etc.).
- **Missing master password:** Whenever a master password is not passed explicitly or piped via `stdin`, VoidPass displays a masked terminal prompt.

You can mix flags and interactive prompts freely—pass the flags you already know and let VoidPass prompt for the rest.

## Master Password Input & Clipboard Safety

VoidPass supports three ways to provide your master password:

1. **Interactive hidden prompt (recommended):**
   ```bash
   vp github.com
   ```
   Your master password never appears on screen or in your shell history.
2. **Standard input (`stdin`) pipe:**
   ```bash
   printf '%s' "$MASTER_PW" | vp github.com
   ```
   Handy for scripts or password-agent wrappers without exposing the password in command arguments (`ps`).
3. **Positional argument (fastest, lowest shell-history hygiene):**
   ```bash
   vp github.com "my-master-password"
   ```
   Use with caution: most shells record command arguments in history files unless prefixed with a space or disabled.

By default, `vp <address>` copies the derived password directly to your system clipboard and clears sensitive terminal output. Pass `-p` / `--print` if you want the derived password written to `stdout`.

---

**Next:** [Command Reference →](commands.md)
