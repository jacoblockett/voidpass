# Export & Sync

[Back to User Guide](README.md)

VoidPass stores are portable across Linux, macOS, and Windows with no machine-specific lock-in.

## Export

```bash
# Full store backup
vp export -o backup

# Selected sites only (padded with fresh chaff)
vp export example.com corp.example.com -o work

# Named rulesets only (no site rows)
vp export --rulesets-only -o rulesets
```

Omit `-o` to save directly to `./vpstore` in your current working directory. Any `-o` path without a file extension is treated as a directory (creating missing directories and writing `vpstore` inside); include a file extension to set a custom filename.

Run `vp store` to open your local store in the system file explorer.

## Import & Merge

```bash
vp import backup
```

- On a new machine with no existing store, `vp import` initializes your store from the backup so future syncs merge cleanly.
- On an existing store, `vp import` merges matching rows by keeping whichever rotation is newer and prompts on conflicting rulesets.
- Pass `--overwrite` to force incoming rows and rulesets to win all conflicts.

## Multi-Device Sync

1. Export on Machine A: `vp export -o sync`
2. Copy `sync` to Machine B (USB, cloud drive, Syncthing, `scp`).
3. Merge on Machine B: `vp import sync`

Stateless accounts (unrotated, default ruleset, no attached site data) need no syncing at all.
