# Security, Cryptography & Local Storage

[← Back to User Guide TOC](README.md)

VoidPass is built to minimize what an attacker can learn even if they obtain a complete copy of your local store—or even multiple snapshots of your local store over time.

---

## Zero Passwords on Disk

- **Derived passwords are never saved to disk**, not even in encrypted form.
- **No machine-specific device key or pepper is used.** Any machine with your master password and your store (or export file) can unlock your state, and any machine with only your master password can recover stateless accounts with zero files.
- **Default local store path:** When you opt in to local state, VoidPass writes a self-contained flat binary store to `~/.voidpass/store.vpdb` (for example, `C:\Users\<you>\.voidpass\store.vpdb` on Windows). You can override the path with `--store <path>`, `VOIDPASS_STORE`, or `VOIDPASS_HOME`.
- On disk, VoidPass only stores **recipes and optional secondary data**: blind lookup IDs, rotation salts, timestamps, named ruleset bindings, and fixed-size encrypted envelopes holding optional expiration settings, notes, 2FA recovery codes, and TOTP seeds.

---

## Key Hierarchy & Stateless Portability

VoidPass uses **Argon2id** for memory-hard master key derivation, **HKDF-SHA256** for domain-separated subkeys, and **XChaCha20-Poly1305** for authenticated encryption.

To guarantee that zero-file stateless recovery **always** produces the exact same password as a machine with a local store, VoidPass separates stateless password derivation from the local store's random `global_salt`:

### 1. Password Derivation (`K_derive`)

- Derived using Argon2id with a fixed public domain-separation salt (`voidpass:v1`), combined via HKDF-SHA256 with the normalized site address, the active ruleset, and the site's `rot_salt` (if rotated).
- Because `K_derive` does not depend on the local store's random `global_salt`:
  - Recovering a stateless site on a new machine with zero files always yields the identical password.
  - Creating local state for an existing site (such as adding a note, TOTP seed, or expiration interval) **never changes its derived password** until you explicitly run `--rotate` or change its ruleset.

### 2. Local Store Keys (`K_lookup`, `K_vault`, `K_row`)

When a local store exists, its plaintext header contains a per-store random `global_salt` and Argon2id parameters (`memory`, `iterations`, `threads`):

```text
store_master_key = Argon2id(master_password, global_salt, memory, iterations, threads)
K_lookup         = HKDF-SHA256(store_master_key, info="voidpass:lookup")
K_vault          = HKDF-SHA256(store_master_key, info="voidpass:vault")
K_row            = HMAC-SHA256(K_vault, lookup_id)
```

- `K_lookup` computes blind row lookup IDs.
- `K_vault` derives a unique symmetric encryption key `K_row` for every row on demand.

---

## Blind Indexing & Why There Is No `list sites`

Plaintext domain names and site addresses are **never written to disk**.

Instead, each site row is indexed by a 32-byte blind identifier:

```text
lookup_id = HMAC-SHA256(K_lookup, normalized_address)
```

When you run `vp github.com`, VoidPass hashes `github.com` with `K_lookup` and looks up the matching 32-byte `lookup_id`.

**Why is there no `vp list sites` command?**  
Because `HMAC-SHA256` is one-way, neither VoidPass nor an attacker inspecting the database file can enumerate which websites exist in your store. You supply the site address you want to access; the store never reveals your account inventory.

---

## Fixed-Size Encrypted Envelopes

Every row in the store—whether it is an empty recipe, a site packed with notes and 2FA recovery codes, or a decoy chaff row—has the **exact same schema and byte footprint**:

| Field | Size / Type | Purpose |
| --- | --- | --- |
| `lookup_id` | 32 bytes | `HMAC-SHA256(K_lookup, normalized_address)` (or random bytes on chaff rows). |
| `rot_salt` | 16 bytes | Random rotation salt mixed into password derivation. Overwritten on `--rotate`. |
| `rotated_at` | `int64` | Unix timestamp tracking credential age and import conflict resolution. |
| `ruleset` | string | Bound named ruleset reference (chaff rows use plausible ruleset names). |
| `nonce` | 24 bytes | Random XChaCha20 nonce. |
| `envelope` | 1,040 bytes | Fixed-size XChaCha20-Poly1305 ciphertext containing optional `expires_duration`, notes, 2FA recovery codes, and TOTP seed. |

### Anti-Length-Leak Padding

To prevent large notes or recovery code lists from revealing which rows are real accounts:

1. Optional fields (`expires_duration`, `notes`, `recovery_codes`, `totp_secret`) are serialized into a compact payload (an empty payload when unused).
2. A 2-byte big-endian `uint16` length prefix is prepended, followed by the serialized payload, and the remainder is padded with cryptographically random bytes to **exactly 1,024 bytes**.
3. The 1,024-byte block is encrypted with **XChaCha20-Poly1305** using `K_row` and `nonce`, with `lookup_id` bound as Associated Data (AAD) to prevent ciphertext swapping between rows.
4. Adding the 16-byte Poly1305 authentication tag yields a uniform **1,040-byte envelope** on every row.

---

## Chaff Rows & Snapshot Anti-Forensics

Even with blind indexing and fixed-size envelopes, an adversary comparing two copies of a database over time might try to spot which rows changed. VoidPass defends against this with three layers:

1. **Initial chaff seeding:** When your local store is initialized, VoidPass populates it with a pool of decoy chaff rows (e.g., 500 rows) using cryptographically random `lookup_id`, `rot_salt`, `nonce`, and `envelope` bytes paired with jittered historical `rotated_at` timestamps and plausible ruleset names.
2. **Snapshot diff mitigation:** Whenever a real row is created, updated, rotated, or exported, VoidPass randomly mutates 5–10% of existing chaff rows (refreshing their `rotated_at`, `nonce`, and `envelope`). Diffing snapshots across time cannot isolate which row belongs to a real account.
3. **Order randomization:** Rows are never persisted or exported in insertion order; row order is shuffled on writes and exports.

---

## Operational Security Tips

- **Choose a high-entropy master password:** Because stateless derivation and local encryption rely directly on your master password, use a long, unique passphrase (e.g., 5–6+ random words) that you never reuse anywhere else.
- **Avoid passing your master password as a CLI argument:** Let VoidPass prompt for it with hidden input (`vp github.com`) so it never lands in shell history or process listings.
- **Keep your store backed up:** While pure stateless accounts need no files, any rotated password (`--rotate`), custom ruleset binding, note, or 2FA recovery code depends on your local store or an export backup.
- **Mind your clipboard:** Remember that passwords copied to your clipboard can be read by other local applications until overwritten or cleared.

---

**Next:** [Export, Import & Multi-Device Sync →](export-and-sync.md)
