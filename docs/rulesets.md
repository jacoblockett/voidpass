# Rulesets

[Back to User Guide](README.md)

Rulesets are named password policies bound to profiles by reference. Once bound, VoidPass applies the ruleset automatically whenever you look up that profile.

## Character Set Presets

Use a preset name or any custom string with `-c` / `--charset`, `-s` / `--same-char-max`, `-a` / `--at-least`, or `-x` / `--at-most`:

| Preset | Characters |
| --- | --- |
| `alnum-symbols` | `A-Z`, `a-z`, `0-9`, and standard ASCII symbols (94 chars) |
| `alnum` | `A-Z`, `a-z`, `0-9` |
| `alpha` | `A-Z`, `a-z` |
| `upper` | `A-Z` |
| `lower` | `a-z` |
| `numeric` | `0-9` |
| `symbols` | `` `~!@#$%^&*()-_=+[{]}\|;:'",<.>/? `` |

## Constraint Rules

- **Exact length (`-l`, `--length`):** Whole number `>= 1`. If omitted during `create ruleset` when `at-least` constraints are present, VoidPass infers the smallest satisfiable length.
- **Same-character max (`-s`, `--same-char-max <N>:<preset|chars>`):** Repeatable. Max times any single character from that set may appear (passing `-s <N>` applies to the full allowed charset).
- **At least (`-a`, `--at-least <N>:<preset|chars>`):** Repeatable. Require at least `N` characters from a set. When `-c` / `--charset` is omitted during `create ruleset`, VoidPass infers the minimal union of characters from your `at-least` constraints.
- **At most (`-x`, `--at-most <N>:<preset|chars>`):** Repeatable. Allow at most `N` characters from a set.

VoidPass validates that constraints do not conflict before saving. If no `at-least` constraints are present, both length and charset must be set explicitly. You can also create a new ruleset on the fly from the interactive profile editor's `Ruleset` selector.

## Updating & Deleting Referenced Rulesets

- **Updating** a ruleset changes the derived password for every profile bound to it. VoidPass warns and asks for confirmation if profiles reference it (skip with `--force`).
- **Deleting** a ruleset aborts if profiles still reference it. Pass `--force` to delete it anyway and revert those profiles to the built-in default ruleset.

## Examples

Legacy bank (16 chars, no quotes or angle brackets, max 2 repeats):

```bash
vp create ruleset bank-legacy \
  -l 16 -c alnum-symbols \
  -a 1:upper -a 1:lower -a 1:numeric -a 1:symbols \
  -x "0:\"'<>\\\`" -s 2:alnum-symbols
```

Strong 24-character password:

```bash
vp create ruleset strong-24 \
  -l 24 -c alnum-symbols \
  -a 2:upper -a 2:lower -a 2:numeric -a 2:symbols
```

6-digit PIN (no digit repeated more than twice):

```bash
vp create ruleset pin-6 -l 6 -c numeric -s 2:numeric
```
