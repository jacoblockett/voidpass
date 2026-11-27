# Security & Storage

[Back to User Guide](README.md)

## What Stays Off Disk

- **Derived passwords** are never saved to disk, not even encrypted.
- **Optional saved passwords:** If you explicitly opt in with `--save-password` to store a pre-existing password for a site, VoidPass warns you first, encrypts it inside the site's fixed-size envelope, and deletes it automatically if you later run `--rotate`.
- **Plaintext site addresses** are never written to disk. Because sites are indexed with one-way keyed hashes, there is no `vp list sites` command.
- **No machine-specific keys:** Any machine with your master password and store (or export file) can unlock your data.

## Local Store

When you opt in to local state, VoidPass writes a self-contained binary file to `~/.voidpass/store` (for example, `C:\Users\<you>\.voidpass\store` on Windows).

- **Encryption:** Uses Argon2id for key derivation, HKDF-SHA256 for per-purpose keys, and XChaCha20-Poly1305 for authenticated encryption.
- **Stateless compatibility:** Stateless password derivation is independent of the local store's salt, so zero-file recovery always matches local state and adding a profile name, note, recovery codes, TOTP, or expiry never changes an unrotated password.
- **Anti-forensics & unlimited storage:** Every row (real, continuation chunk, or decoy) is a uniform fixed size with a fixed-size encrypted envelope, padded with 500 decoy chaff rows on init, randomly mutated (5 to 10% of chaff) on writes, and shuffled before saving. Large site payloads are compressed (`flate`) and chained across uniform continuation rows linked by encrypted pointers so storage per site is unlimited without leaking size.

## Practical Tips

- Use a long, unique master password that you do not reuse anywhere else.
- Master passwords are always entered via masked prompts (never CLI arguments) so they stay out of shell history and process lists.
- Back up your store with `vp export` if you rely on rotated passwords, custom rulesets, saved passwords, notes, or 2FA data.
