package crypto

import (
	"bytes"
	"compress/flate"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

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

	frameMagicV1       byte = 0x01
	flagCompressed     byte = 1 << 0
	flagHasNext        byte = 1 << 1
	flagContinuation   byte = 1 << 2
	frameHeaderSize         = 2
	frameNextHeaderLen      = frameHeaderSize + LookupIDSize // 34 bytes
	MaxSingleChunkData      = MaxEnvelopePayloadSize - frameHeaderSize    // 1020 bytes
	MaxLinkedChunkData      = MaxEnvelopePayloadSize - frameNextHeaderLen // 988 bytes
	maxInflateBytes         = 16 << 20                                    // 16 MiB safety cap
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
// from the stateless root key, normalized profile target, optional rotation salt
// (nil when unrotated), and canonical ruleset representation.
func DerivePasswordSeed(masterPassword, normalizedTarget string, rotSalt []byte, canonicalRuleset string) ([]byte, error) {
	root := DeriveStatelessMasterKey(masterPassword)
	return DerivePasswordSeedFromRoot(root, normalizedTarget, rotSalt, canonicalRuleset)
}

// DerivePasswordSeedFromRoot avoids rerunning Argon2id when the stateless root
// key is already derived in memory.
func DerivePasswordSeedFromRoot(statelessRoot []byte, normalizedTarget string, rotSalt []byte, canonicalRuleset string) ([]byte, error) {
	kDerive, err := hkdf.Key(sha256.New, statelessRoot, nil, "voidpass:derive", 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf derive key: %w", err)
	}
	info := "voidpass:site:" + normalizedTarget + "\x00" + canonicalRuleset
	seed, err := hkdf.Key(sha256.New, kDerive, rotSalt, info, 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf profile seed: %w", err)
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

// ProfileTag computes a one-way 128-bit keyed tag for normalizedTarget stored
// inside encrypted envelopes so profile discovery works without storing
// plaintext indices or correlating rows on disk.
func (k *StoreKeys) ProfileTag(normalizedTarget string) string {
	mac := hmac.New(sha256.New, k.KLookup[:])
	mac.Write([]byte("voidpass:sitetag:"))
	mac.Write([]byte(normalizedTarget))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// EnvelopePayload holds optional encrypted per-profile data stored inside each
// row's fixed 1,040-byte XChaCha20-Poly1305 envelope.
type EnvelopePayload struct {
	SiteTag       string   `json:"st,omitempty"`
	Target        string   `json:"tg,omitempty"`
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

// EnvelopeFrame represents one fixed-size 1,040-byte encrypted row envelope.
// Small payloads fit in one frame; larger payloads compress and chain across
// continuation rows linked by encrypted NextID pointers.
type EnvelopeFrame struct {
	LegacyJSON     bool
	Compressed     bool
	HasNext        bool
	IsContinuation bool
	NextID         [LookupIDSize]byte
	Data           []byte
}

// EncodePayloadChunks serializes payload to JSON, applies flate compression
// whenever it shrinks the stream, and splits the result into chunk slices sized
// for fixed 1,024-byte row envelopes.
func EncodePayloadChunks(payload EnvelopePayload) ([][]byte, bool, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, false, fmt.Errorf("marshal envelope payload: %w", err)
	}

	stream := raw
	compressed := false
	var buf bytes.Buffer
	if w, err := flate.NewWriter(&buf, flate.DefaultCompression); err == nil {
		if _, err := w.Write(raw); err == nil && w.Close() == nil && buf.Len() < len(raw) {
			stream = buf.Bytes()
			compressed = true
		}
	}

	if len(stream) <= MaxSingleChunkData {
		return [][]byte{stream}, compressed, nil
	}

	var chunks [][]byte
	for rem := stream; len(rem) > 0; {
		if len(rem) <= MaxSingleChunkData {
			chunks = append(chunks, rem)
			break
		}
		chunks = append(chunks, rem[:MaxLinkedChunkData])
		rem = rem[MaxLinkedChunkData:]
	}
	return chunks, compressed, nil
}

// DecodePayloadStream inflates (if compressed) and unmarshals a reassembled
// envelope payload byte stream.
func DecodePayloadStream(stream []byte, compressed bool) (EnvelopePayload, error) {
	raw := stream
	if compressed {
		r := flate.NewReader(bytes.NewReader(stream))
		defer r.Close()
		var err error
		raw, err = io.ReadAll(io.LimitReader(r, maxInflateBytes+1))
		if err != nil {
			return EnvelopePayload{}, fmt.Errorf("decompress envelope payload: %w", err)
		}
		if len(raw) > maxInflateBytes {
			return EnvelopePayload{}, fmt.Errorf("envelope payload exceeds safety limit")
		}
	}
	var p EnvelopePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return EnvelopePayload{}, fmt.Errorf("unmarshal envelope payload: %w", err)
	}
	return p, nil
}

func sealRawBytes(raw []byte, rowKey [32]byte, nonce [NonceSize]byte, lookupID [LookupIDSize]byte) ([EnvelopeCiphertextSize]byte, error) {
	var out [EnvelopeCiphertextSize]byte
	if len(raw) > MaxEnvelopePayloadSize {
		return out, fmt.Errorf("envelope frame exceeds fixed limit (%d bytes > %d max)", len(raw), MaxEnvelopePayloadSize)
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

// SealEnvelopeFrame encodes frame into a padded 1,040-byte XChaCha20-Poly1305 envelope.
func SealEnvelopeFrame(frame EnvelopeFrame, rowKey [32]byte, nonce [NonceSize]byte, lookupID [LookupIDSize]byte) ([EnvelopeCiphertextSize]byte, error) {
	var flags byte
	if frame.Compressed {
		flags |= flagCompressed
	}
	if frame.HasNext {
		flags |= flagHasNext
	}
	if frame.IsContinuation {
		flags |= flagContinuation
	}

	hdrLen := frameHeaderSize
	if frame.HasNext {
		hdrLen = frameNextHeaderLen
	}
	raw := make([]byte, hdrLen+len(frame.Data))
	raw[0] = frameMagicV1
	raw[1] = flags
	if frame.HasNext {
		copy(raw[2:frameNextHeaderLen], frame.NextID[:])
	}
	copy(raw[hdrLen:], frame.Data)
	return sealRawBytes(raw, rowKey, nonce, lookupID)
}

// SealEnvelope serializes a single-row payload, pads it to 1,024 bytes, and
// encrypts it with XChaCha20-Poly1305 using lookupID as AAD.
func SealEnvelope(payload EnvelopePayload, rowKey [32]byte, nonce [NonceSize]byte, lookupID [LookupIDSize]byte) ([EnvelopeCiphertextSize]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return [EnvelopeCiphertextSize]byte{}, fmt.Errorf("marshal envelope payload: %w", err)
	}
	return sealRawBytes(raw, rowKey, nonce, lookupID)
}

// ErrEnvelopeAuth indicates Poly1305 authentication failure (wrong key, chaff row, or tamper).
var ErrEnvelopeAuth = errors.New("envelope authentication failed")

// OpenEnvelopeFrame decrypts and verifies a fixed-size 1,040-byte envelope into
// an EnvelopeFrame (supporting both legacy JSON rows and v1 compressed/chunked frames).
func OpenEnvelopeFrame(ciphertext [EnvelopeCiphertextSize]byte, rowKey [32]byte, nonce [NonceSize]byte, lookupID [LookupIDSize]byte) (EnvelopeFrame, error) {
	aead, err := chacha20poly1305.NewX(rowKey[:])
	if err != nil {
		return EnvelopeFrame{}, fmt.Errorf("init xchacha20poly1305: %w", err)
	}
	plain, err := aead.Open(nil, nonce[:], ciphertext[:], lookupID[:])
	if err != nil {
		return EnvelopeFrame{}, ErrEnvelopeAuth
	}
	if len(plain) != EnvelopePlaintextSize {
		return EnvelopeFrame{}, fmt.Errorf("corrupt envelope plaintext size %d", len(plain))
	}

	payloadLen := int(binary.BigEndian.Uint16(plain[:2]))
	if payloadLen == 0 || payloadLen > MaxEnvelopePayloadSize {
		return EnvelopeFrame{}, fmt.Errorf("corrupt envelope payload length %d", payloadLen)
	}

	raw := plain[2 : 2+payloadLen]
	if raw[0] == '{' {
		data := make([]byte, len(raw))
		copy(data, raw)
		return EnvelopeFrame{LegacyJSON: true, Data: data}, nil
	}
	if raw[0] != frameMagicV1 || len(raw) < frameHeaderSize {
		return EnvelopeFrame{}, fmt.Errorf("corrupt envelope frame header")
	}

	flags := raw[1]
	frame := EnvelopeFrame{
		Compressed:     (flags & flagCompressed) != 0,
		HasNext:        (flags & flagHasNext) != 0,
		IsContinuation: (flags & flagContinuation) != 0,
	}
	hdrLen := frameHeaderSize
	if frame.HasNext {
		if len(raw) < frameNextHeaderLen {
			return EnvelopeFrame{}, fmt.Errorf("corrupt linked envelope frame")
		}
		copy(frame.NextID[:], raw[2:frameNextHeaderLen])
		hdrLen = frameNextHeaderLen
	}
	frame.Data = make([]byte, len(raw)-hdrLen)
	copy(frame.Data, raw[hdrLen:])
	return frame, nil
}

// OpenEnvelope decrypts and verifies a single-row 1,040-byte envelope.
func OpenEnvelope(ciphertext [EnvelopeCiphertextSize]byte, rowKey [32]byte, nonce [NonceSize]byte, lookupID [LookupIDSize]byte) (EnvelopePayload, error) {
	frame, err := OpenEnvelopeFrame(ciphertext, rowKey, nonce, lookupID)
	if err != nil {
		return EnvelopePayload{}, err
	}
	if frame.HasNext || frame.IsContinuation {
		return EnvelopePayload{}, fmt.Errorf("multi-chunk envelope requires chain assembly")
	}
	return DecodePayloadStream(frame.Data, frame.Compressed)
}

// RandomBytes fills b with cryptographically secure random bytes.
func RandomBytes(b []byte) error {
	_, err := rand.Read(b)
	return err
}
