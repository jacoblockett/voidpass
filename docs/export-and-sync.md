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
- On an existing store, `vp import` merges matching rows by keeping whichever rotation is newer and prompts on conflicting rulesets. Stores initialized independently on separate machines merge seamlessly as well.
- Pass `--overwrite` to force incoming rows and rulesets to win all conflicts.

## Importing from Another Password Manager

`vp import <file>` automatically detects native VoidPass backups as well as unencrypted exports from other password managers:

- 1Password
- Apple Passwords / Safari
- Bitwarden
- Chrome / Edge / Brave / Opera
- Dashlane
- Firefox
- Generic CSV
- Imcrypt
- KeePass / KeePassXC
- LastPass
- NordPass
- Proton Pass

VoidPass retains the profile address or name (URL-less logins use their title as the profile name), label name, username, email, saved password, note, and TOTP, appending non-metadata extra columns to the note. For Imcrypt exports, custom rulesets and password expiration intervals are also imported and bound automatically. Any items that cannot be imported are written to `vp_import_failed.csv` in the same directory as the source file. Because imported logins store fixed passwords on disk, rotate them with `vp <profile> --rotate` as soon as possible and delete the unencrypted export file when finished.

## Multi-Device Sync

1. Export on Machine A: `vp export`
2. Copy `vpstore` to Machine B (USB, cloud drive, Syncthing, `scp`).
3. Merge on Machine B: `vp import vpstore`

Stateless profiles (unrotated, default ruleset, no attached profile data) need no syncing at all.
