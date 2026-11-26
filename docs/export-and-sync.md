# Export & Sync

[Back to User Guide](README.md)

VoidPass stores are portable across Linux, macOS, and Windows with no machine-specific lock-in.

## Export

```bash
# Full store backup
vp export -o backup.vpdb

# Selected sites only (padded with fresh chaff)
vp export github.com gitlab.com -o work.vpdb

# Named rulesets only (no site rows)
vp export --rulesets-only -o rulesets.vpdb
```

Omit `-o` to write to `stdout`.

## Import & Merge

```bash
vp import backup.vpdb
```

- On a new machine with no existing store, `vp import` initializes your store from the backup so future syncs merge cleanly.
- On an existing store, `vp import` merges matching rows by keeping whichever rotation is newer and prompts on conflicting rulesets.
- Pass `--overwrite` to force incoming rows and rulesets to win all conflicts.

## Multi-Device Sync

1. Export on Machine A: `vp export -o sync.vpdb`
2. Copy `sync.vpdb` to Machine B (USB, cloud drive, Syncthing, `scp`).
3. Merge on Machine B: `vp import sync.vpdb`

Stateless accounts (unrotated, default ruleset, no attached site data) need no syncing at all.
