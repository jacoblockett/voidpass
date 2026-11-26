# Security & Storage

[Back to User Guide](README.md)

## What Stays Off Disk

- **Derived passwords** are never saved to disk, not even encrypted.
- **Plaintext site addresses** are never written to disk. Because sites are indexed with one-way keyed hashes, there is no `vp list sites` command.
- **No machine-specific keys:** Any machine with your master password and store (or export file) can unlock your data.

## Local Store

When you opt in to local state, VoidPass writes a self-contained binary file to `~/.voidpass/store.vpdb` (for example, `C:\Users\<you>\.voidpass\store.vpdb` on Windows).

- **Encryption:** Uses Argon2id for key derivation, HKDF-SHA256 for per-purpose keys, and XChaCha20-Poly1305 for authenticated encryption.
- **Stateless compatibility:** Stateless password derivation is independent of the local store's salt, so zero-file recovery always matches local state and adding site notes or expiration dates never changes an unrotated password.
- **Anti-forensics:** Every row (real or decoy) is a uniform fixed size with a fixed-size encrypted envelope, padded with 500 decoy chaff rows on init, randomly mutated (5 to 10% of chaff) on writes, and shuffled before saving.

## Practical Tips

- Use a long, unique master password that you do not reuse anywhere else.
- If you want to keep your master password out of shell history, omit it from the command line so VoidPass prompts with hidden input, or pipe it via `stdin`.
- Back up your store with `vp export -o backup.vpdb` if you rely on rotated passwords, custom rulesets, notes, or 2FA recovery data.
