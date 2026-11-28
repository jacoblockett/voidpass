# Export & Sync

[Back to User Guide](README.md)

VoidPass stores are portable across Linux, macOS, and Windows with no machine-specific lock-in.

## Export

```bash
# Export to ./vpstore in current directory
vp export

# Export to ./backups/vpstore (creates missing directories automatically)
vp export ./backups

# Export with a custom filename (include a file extension)
vp export ./backups/work.vp
```

Run `vp store` to open your local store in the system file explorer.

## Import & Merge

```bash
vp import vpstore
```

- On a new machine with no existing store, `vp import` initializes your store from the backup so future syncs merge cleanly.
- On an existing store (even one initialized independently on another machine), `vp import` merges matching rows by keeping whichever rotation is newer and prompts on conflicting rulesets.
- Pass `--overwrite` to force incoming rows and rulesets to win all conflicts.

## Multi-Device Sync

1. Export on Machine A: `vp export`
2. Copy `vpstore` to Machine B (USB, cloud drive, Syncthing, `scp`).
3. Merge on Machine B: `vp import vpstore`

Stateless accounts (unrotated, default ruleset, no attached site data) need no syncing at all.
