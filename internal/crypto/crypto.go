package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	SaltSize               = 16
	LookupIDSize           = 32
	RotSaltSize            = 16
	NonceSize              = chacha20poly1305.NonceSizeX // 24 bytes
	EnvelopePlaintextSize  = 1024
	EnvelopeCiphertextSize = EnvelopePlaintextSize + chacha20poly1305.Overhead // 1040 bytes
	MaxEnvelopePayloadSize = EnvelopePlaintextSize - 2                         // 1022 bytes
)

// StatelessSalt is VoidPass's fixed public domain-separation salt for
// zero-file deterministic password derivation.
var StatelessSalt = []byte("voidpass:stateless:v1")

// Argon2Params configures Argon2id key derivation.
type Argon2Params struct {
	Memory     uint32 // KiB
	Iterations uint32
	Threads    uint8
}

// DefaultArgon2Params returns production Argon2id parameters (64 MiB, 3 iters, 4 threads).
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Memory:     64 * 1024,
		Iterations: 3,
		Threads:    4,
	}
}

// DeriveStatelessMasterKey computes the root derivation key using VoidPass's
// fixed public stateless salt so zero-file recovery always matches local state.
func DeriveStatelessMasterKey(masterPassword string) []byte {
	p := DefaultArgon2Params()
	return argon2.IDKey([]byte(masterPassword), StatelessSalt, p.Iterations, p.Memory, p.Threads, 32)
}

// DerivePasswordSeed derives a 32-byte deterministic seed for password generation
// from the stateless root key, normalized site address, optional rotation salt
// (nil when unrotated), and canonical ruleset representation.
func DerivePasswordSeed(masterPassword, normalizedAddress string, rotSalt []byte, canonicalRuleset string) ([]byte, error) {
	root := DeriveStatelessMasterKey(masterPassword)
	return DerivePasswordSeedFromRoot(root, normalizedAddress, rotSalt, canonicalRuleset)
}

// DerivePasswordSeedFromRoot avoids rerunning Argon2id when the stateless root
// key is already derived in memory.
func DerivePasswordSeedFromRoot(statelessRoot []byte, normalizedAddress string, rotSalt []byte, canonicalRuleset string) ([]byte, error) {
	kDerive, err := hkdf.Key(sha256.New, statelessRoot, nil, "voidpass:derive", 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf derive key: %w", err)
	}
	info := "voidpass:site:" + normalizedAddress + "\x00" + canonicalRuleset
	seed, err := hkdf.Key(sha256.New, kDerive, rotSalt, info, 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf site seed: %w", err)
	}
	return seed, nil
}

// StoreKeys holds domain-separated keys derived from a store's global_salt.
type StoreKeys struct {
	KLookup [32]byte
	KVault  [32]byte
}

// DeriveStoreKeys derives K_lookup and K_vault from masterPassword and globalSalt.
func DeriveStoreKeys(masterPassword string, globalSalt []byte, params Argon2Params) (*StoreKeys, error) {
	if len(globalSalt) != SaltSize {
		return nil, fmt.Errorf("invalid global salt length %d (want %d)", len(globalSalt), SaltSize)
	}
	if params.Memory == 0 || params.Iterations == 0 || params.Threads == 0 {
		return nil, fmt.Errorf("invalid argon2 parameters")
	}

	master := argon2.IDKey([]byte(masterPassword), globalSalt, params.Iterations, params.Memory, params.Threads, 32)
	kLookup, err := hkdf.Key(sha256.New, master, nil, "voidpass:lookup", 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf lookup key: %w", err)
	}
	kVault, err := hkdf.Key(sha256.New, master, nil, "voidpass:vault", 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf vault key: %w", err)
	}

	var keys StoreKeys
	copy(keys.KLookup[:], kLookup)
	copy(keys.KVault[:], kVault)
	return &keys, nil
}

// LookupID computes the 32-byte blind index HMAC-SHA256(K_lookup, normalizedAddress).
func (k *StoreKeys) LookupID(normalizedAddress string) [LookupIDSize]byte {
	mac := hmac.New(sha256.New, k.KLookup[:])
	mac.Write([]byte(normalizedAddress))
	var out [LookupIDSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// RowKey computes the per-row symmetric encryption key HMAC-SHA256(K_vault, lookupID).
func (k *StoreKeys) RowKey(lookupID [LookupIDSize]byte) [32]byte {
	mac := hmac.New(sha256.New, k.KVault[:])
	mac.Write(lookupID[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// SiteTag computes a one-way 128-bit keyed tag for normalizedAddress stored
// inside encrypted envelopes so site-first profile discovery works without
// storing site addresses or correlating rows on disk.
func (k *StoreKeys) SiteTag(normalizedAddress string) string {
	mac := hmac.New(sha256.New, k.KLookup[:])
	mac.Write([]byte("voidpass:sitetag:"))
	mac.Write([]byte(normalizedAddress))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// EnvelopePayload holds optional encrypted per-site data stored inside each
// row's fixed 1,040-byte envelope. Plaintext site addresses are never stored.
type EnvelopePayload struct {
	SiteTag       string   `json:"st,omitempty"`
	Rotated       bool     `json:"r,omitempty"`
	Expires       string   `json:"e,omitempty"`
	Name          string   `json:"nm,omitempty"`
	Username      string   `json:"u,omitempty"`
	Email         string   `json:"m,omitempty"`
	Note          string   `json:"n,omitempty"`
	RecoveryCodes []string `json:"c,omitempty"`
	TOTP          string   `json:"t,omitempty"`
	SavedPassword string   `json:"p,omitempty"`
}

// SealEnvelope serializes payload, pads it with random bytes to exactly 1,024
// bytes, and authenticates/encrypts it with XChaCha20-Poly1305 using lookupID as AAD.
func SealEnvelope(payload EnvelopePayload, rowKey [32]byte, nonce [NonceSize]byte, lookupID [LookupIDSize]byte) ([EnvelopeCiphertextSize]byte, error) {
	var out [EnvelopeCiphertextSize]byte

	raw, err := json.Marshal(payload)
	if err != nil {
		return out, fmt.Errorf("marshal envelope payload: %w", err)
	}
	if len(raw) > MaxEnvelopePayloadSize {
		return out, fmt.Errorf("site data exceeds fixed envelope limit (%d bytes > %d max)", len(raw), MaxEnvelopePayloadSize)
	}

	var block [EnvelopePlaintextSize]byte
	binary.BigEndian.PutUint16(block[:2], uint16(len(raw)))
	copy(block[2:], raw)
	if _, err := rand.Read(block[2+len(raw):]); err != nil {
		return out, fmt.Errorf("pad envelope: %w", err)
	}

	aead, err := chacha20poly1305.NewX(rowKey[:])
	if err != nil {
		return out, fmt.Errorf("init xchacha20poly1305: %w", err)
	}
	sealed := aead.Seal(nil, nonce[:], block[:], lookupID[:])
	if len(sealed) != EnvelopeCiphertextSize {
		return out, fmt.Errorf("unexpected ciphertext length %d", len(sealed))
	}
	copy(out[:], sealed)
	return out, nil
}

// ErrEnvelopeAuth indicates Poly1305 authentication failure (wrong key, chaff row, or tamper).
var ErrEnvelopeAuth = errors.New("envelope authentication failed")

// OpenEnvelope decrypts and verifies a fixed-size 1,040-byte envelope.
func OpenEnvelope(ciphertext [EnvelopeCiphertextSize]byte, rowKey [32]byte, nonce [NonceSize]byte, lookupID [LookupIDSize]byte) (EnvelopePayload, error) {
	aead, err := chacha20poly1305.NewX(rowKey[:])
	if err != nil {
		return EnvelopePayload{}, fmt.Errorf("init xchacha20poly1305: %w", err)
	}
	plain, err := aead.Open(nil, nonce[:], ciphertext[:], lookupID[:])
	if err != nil {
		return EnvelopePayload{}, ErrEnvelopeAuth
	}
	if len(plain) != EnvelopePlaintextSize {
		return EnvelopePayload{}, fmt.Errorf("corrupt envelope plaintext size %d", len(plain))
	}

	payloadLen := int(binary.BigEndian.Uint16(plain[:2]))
	if payloadLen > MaxEnvelopePayloadSize {
		return EnvelopePayload{}, fmt.Errorf("corrupt envelope payload length %d", payloadLen)
	}

	var p EnvelopePayload
	if err := json.Unmarshal(plain[2:2+payloadLen], &p); err != nil {
		return EnvelopePayload{}, fmt.Errorf("unmarshal envelope payload: %w", err)
	}
	return p, nil
}

// RandomBytes fills b with cryptographically secure random bytes.
func RandomBytes(b []byte) error {
	_, err := rand.Read(b)
	return err
}
