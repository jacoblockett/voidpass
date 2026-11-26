# Export, Import & Multi-Device Sync

[← Back to User Guide TOC](README.md)

VoidPass stores are self-contained and machine-independent—there are no hardware-bound peppers or OS keychain locks preventing you from moving your state between Linux, macOS, and Windows.

---

## Full Store Backups

To export your entire local store (header, all shuffled rows including chaff, and all named rulesets):

```bash
vp export -o voidpass-backup.vpdb
```

If you omit `-o` / `--out`, VoidPass writes the export stream directly to `stdout`, making it easy to pipe into standard tools:

```bash
vp export | gzip > voidpass-backup.vpdb.gz
```

The export format uses the exact same self-contained binary structure as the local store: a plaintext header (`schema_version`, `global_salt`, and Argon2id parameters) followed by shuffled uniform rows and named ruleset definitions.

---

## Selective Exports with Chaff Padding

If you want to transfer recipes for only a subset of accounts (for example, moving only work accounts to a work laptop), pass one or more site addresses to `vp export`:

```bash
vp export github.com gitlab.company.com jira.company.com -o work.vpdb
```

- VoidPass normalizes each address, computes its `lookup_id`, and extracts only those matching rows along with any referenced rulesets.
- To preserve plausible deniability over how many accounts are inside the file, VoidPass pads the selective export with freshly generated chaff rows and shuffles the output.

---

## Sharing Rulesets Only

To export only your named ruleset definitions (without any site rows or envelopes):

```bash
vp export --rulesets-only -o rulesets.vpdb
```

This is useful when bootstrapping a new machine or sharing site password policies without transferring personal rotation salts or notes.

---

## Blind Merging & Conflict Resolution

Use `vp import` to merge an export file into your local store:

```bash
vp import voidpass-backup.vpdb
```

### How Blind Merge Works

1. VoidPass matches incoming site rows against your local store strictly by `lookup_id`—without needing to know or decrypt the underlying site addresses.
2. **Non-matching rows** (new sites and chaff) are merged cleanly into the store.
3. **Matching `lookup_id` rows** are resolved using their `rotated_at` timestamps: the newer row wins automatically so a recent password rotation is not overwritten by an older backup.
4. **Named rulesets** are imported if they do not already exist locally; if a ruleset with the same name has different constraints, VoidPass prompts you to resolve the conflict.

### Forcing Incoming Data to Win

Pass `--overwrite` to let incoming rows and rulesets unconditionally replace local entries on timestamp or name conflicts:

```bash
vp import voidpass-backup.vpdb --overwrite
```

---

## Multi-Device Workflows

### Pure Stateless (Zero Sync)

If an account has never been rotated, uses the built-in default ruleset, and has no attached notes or 2FA secrets, you don't need to sync anything at all—just run `vp <address>` on any device.

### Periodic Sync Across Devices

When you use custom rulesets, rotations, or encrypted notes across multiple machines:

1. **Export from Machine A:**
   ```bash
   vp export -o sync.vpdb
   ```
2. **Transfer `sync.vpdb`** over your preferred channel (USB drive, cloud folder, `scp`, Syncthing, etc.). Even if the file is exposed in transit, it contains zero passwords, zero plaintext domain names, fixed-size encrypted envelopes, and chaff rows.
3. **Merge on Machine B:**
   ```bash
   vp import sync.vpdb
   ```
4. **Export back if Machine B had newer rotations:**
   Because `vp import` merges by `lookup_id` and keeps the latest `rotated_at`, you can safely run bidirectional exports and imports without clobbering newer rotations on either device.

---

[← Return to User Guide TOC](README.md)
