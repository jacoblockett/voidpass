# Rulesets & Password Constraints

[← Back to User Guide TOC](README.md)

Many websites enforce conflicting or eccentric password rules—banning specific symbols, capping length at 16 characters, limiting repeated characters, or demanding exact mixes of digits and uppercase letters. VoidPass carries forward a fine-grained constraint solver inspired by Imcrypt, adapted for deterministic derivation.

---

## Built-In Default vs. Custom Rulesets

Every site without a bound ruleset uses the permanent built-in default ruleset:

- **Length:** `12` characters (`--min-length 12 --max-length 12`)
- **Character set:** `alnum-symbols` (all 94 printable ASCII characters)
- **At-least constraints:**
  - `1:upper` (at least 1 uppercase letter)
  - `1:lower` (at least 1 lowercase letter)
  - `1:numeric` (at least 1 digit)
  - `1:symbols` (at least 1 symbol)
- **Max same character:** unlimited (`0`)

When a site requires different rules, create a named ruleset with `vp create ruleset` and bind it to the site.

---

## Character Sets & Presets

The base `--charset` defines the **allowed pool** of characters. No character outside `--charset` can ever appear in a generated password.

### Built-In Presets

You can pass a preset name or any literal string of characters to `--charset`:

| Preset Name | Characters Included |
| --- | --- |
| `alnum-symbols` | `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789` + `` `~!@#$%^&*()-_=+[{]}\|;:'",<.>/? `` (94 printable ASCII characters) |
| `alnum` | `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789` |
| `alpha` | `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz` |
| `upper` | `ABCDEFGHIJKLMNOPQRSTUVWXYZ` |
| `lower` | `abcdefghijklmnopqrstuvwxyz` |
| `numeric` | `0123456789` |
| `symbols` | `` `~!@#$%^&*()-_=+[{]}\|;:'",<.>/? `` (usable in `--at-least` / `--at-most` or `--charset`) |

You can also provide any custom string directly:

```bash
vp create ruleset hex-key --length 32 --charset "0123456789abcdef"
```

Duplicate characters in custom charsets are automatically deduplicated.

---

## Constraint Types

VoidPass supports four constraint mechanisms that can be combined freely within any ruleset:

### 1. Length Bounds (`--min-length`, `--max-length`, `--length`)

- `--min-length` and `--max-length` must be whole numbers `>= 1`, with `min-length <= max-length`.
- `--length N` sets both minimum and maximum to `N`.
- When `min-length < max-length`, VoidPass chooses a length within `[min-length, max-length]` deterministically from the site's derivation key.

### 2. Per-Character Repetition Cap (`--same-char-max`)

Limits how many times **any single character** may appear anywhere in the password.

- `0` (default) means unlimited.
- `--same-char-max 1` guarantees every character in the password is unique.
- `--same-char-max 2` prevents any single character from appearing 3 or more times.

### 3. Minimum Character Counts (`--at-least <N>:<class|chars>`)

Repeatable flag requiring **at least `N` characters** (`N >= 1`) drawn from a named character class (`upper`, `lower`, `numeric`, `alpha`, `alnum`, `symbols`) or any custom character string.

```bash
# Require at least 2 uppercase letters, 2 digits, and 1 of !@#$%
vp create ruleset strict-corp \
  --length 16 \
  --charset alnum-symbols \
  --at-least 2:upper \
  --at-least 2:numeric \
  --at-least '1:!@#$%'
```

Every character in an `--at-least` subset must be permitted by the ruleset's `--charset`. Overlapping `--at-least` constraints are solved jointly so minimal character budgets satisfy all constraints simultaneously.

### 4. Maximum Character Counts & Banned Characters (`--at-most <N>:<class|chars>` and `--ban <chars>`)

Repeatable flag limiting the password to **at most `N` characters** (`N >= 0`) from a named class or custom character string.

- Setting `N = 0` completely forbids those characters.
- `--ban <chars>` is a readable shorthand for `--at-most 0:<chars>`.

```bash
# Allow at most 2 symbols total, and ban ambiguous characters O, 0, l, 1, I
vp create ruleset readable \
  --length 16 \
  --charset alnum-symbols \
  --at-least 1:upper \
  --at-least 1:lower \
  --at-least 1:numeric \
  --at-most 2:symbols \
  --ban "O0l1I"
```

### Constraint Conflict Detection

Before saving a ruleset, VoidPass validates that all constraints can be satisfied simultaneously. For example, VoidPass rejects rulesets where:

- `min-length > max-length`, or either is `< 1`.
- An `--at-least` set requires characters excluded by `--charset` or `--ban`.
- Combined `--at-least` minimums exceed `--max-length`, exceed an `--at-most` ceiling, or violate `--same-char-max`.

---

## Binding, Updating, and Deleting Rulesets

Rulesets are stored as named profiles and **bound to sites by reference**:

1. **Create a ruleset:**
   ```bash
   vp create ruleset banking --min-length 10 --max-length 16 --charset alnum --at-least 2:upper --at-least 2:numeric
   ```
2. **Inspect or list rulesets:**
   ```bash
   vp list rulesets
   vp get ruleset banking
   ```
3. **Bind to a site:**
   ```bash
   vp create site mybank.com --ruleset banking
   # or update an existing site
   vp update site mybank.com --ruleset banking
   ```
4. **One-off override without saving state:**
   ```bash
   vp mybank.com --ruleset banking
   ```
5. **Updating a referenced ruleset:**
   Because bound sites reference the ruleset by name, editing a ruleset with `vp update ruleset <name>` changes the derived passwords for every site bound to it. VoidPass warns you when active site records reference that ruleset and asks for confirmation before saving.
6. **Deleting a ruleset:**
   `vp delete ruleset <name>` aborts with a warning if any site currently references `<name>`. Pass `--force` to delete it anyway; affected sites automatically fall back to the built-in default ruleset.

> **Interactive creation:** Running `vp create ruleset` or `vp update ruleset` without flags opens a step-by-step interactive form to choose length, character set presets, repetition caps, and at-least/at-most rules.

---

## Practical Ruleset Recipes

### Legacy Bank (No Quotes or Angle Brackets, Max 16 Chars)

```bash
vp create ruleset bank-legacy \
  --min-length 10 \
  --max-length 16 \
  --charset alnum-symbols \
  --at-least 1:upper \
  --at-least 1:lower \
  --at-least 1:numeric \
  --at-least 1:symbols \
  --ban "\"'<>\\\`" \
  --same-char-max 2
```

### High-Security 24-Character Password

```bash
vp create ruleset strong-24 \
  --length 24 \
  --charset alnum-symbols \
  --at-least 2:upper \
  --at-least 2:lower \
  --at-least 2:numeric \
  --at-least 2:symbols
```

### Alphanumeric-Only Enterprise Portal

```bash
vp create ruleset corp-alnum \
  --length 16 \
  --charset alnum \
  --at-least 2:upper \
  --at-least 2:lower \
  --at-least 2:numeric \
  --same-char-max 3
```

### 6-Digit Numeric PIN

```bash
vp create ruleset pin-6 \
  --length 6 \
  --charset numeric \
  --same-char-max 2
```

---

**Next:** [Security, Cryptography & Local Storage →](security-and-storage.md)
