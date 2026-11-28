package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestStatelessSeedDeterminismAndDomainSeparation(t *testing.T) {
	s1, err := DerivePasswordSeed("correct-horse", "github.com", nil, `{"l":12}`)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := DerivePasswordSeed("correct-horse", "github.com", nil, `{"l":12}`)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s1, s2) {
		t.Fatalf("stateless seeds must match for identical inputs")
	}

	sDiffSite, _ := DerivePasswordSeed("correct-horse", "gitlab.com", nil, `{"l":12}`)
	if bytes.Equal(s1, sDiffSite) {
		t.Fatalf("different profiles must yield different seeds")
	}

	rotSalt := []byte("0123456789abcdef")
	sRotated, _ := DerivePasswordSeed("correct-horse", "github.com", rotSalt, `{"l":12}`)
	if bytes.Equal(s1, sRotated) {
		t.Fatalf("rotated salt must yield a different seed")
	}

	sDiffRule, _ := DerivePasswordSeed("correct-horse", "github.com", nil, `{"l":16}`)
	if bytes.Equal(s1, sDiffRule) {
		t.Fatalf("different ruleset must yield a different seed")
	}
}

func TestStoreKeysAndEnvelopeRoundTrip(t *testing.T) {
	var salt [SaltSize]byte
	_ = RandomBytes(salt[:])

	// Fast params for unit tests
	params := Argon2Params{Memory: 8 * 1024, Iterations: 1, Threads: 1}
	keys, err := DeriveStoreKeys("master-pw", salt[:], params)
	if err != nil {
		t.Fatal(err)
	}

	lid := keys.LookupID("github.com")
	rowKey := keys.RowKey(lid)

	var nonce [NonceSize]byte
	_ = RandomBytes(nonce[:])

	want := EnvelopePayload{
		Rotated:       true,
		Expires:       "90d",
		Note:          "primary account",
		RecoveryCodes: []string{"AAAA-1111", "BBBB-2222"},
		TOTP:          "JBSWY3DPEHPK3PXP",
	}

	ct, err := SealEnvelope(want, rowKey, nonce, lid)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != EnvelopeCiphertextSize {
		t.Fatalf("ciphertext size = %d, want %d", len(ct), EnvelopeCiphertextSize)
	}

	got, err := OpenEnvelope(ct, rowKey, nonce, lid)
	if err != nil {
		t.Fatalf("OpenEnvelope failed: %v", err)
	}
	if got.Note != want.Note || got.Expires != want.Expires || got.TOTP != want.TOTP || !got.Rotated || len(got.RecoveryCodes) != 2 {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, want)
	}

	// Swapping lookup_id (AAD) must fail authentication
	otherLID := keys.LookupID("gitlab.com")
	if _, err := OpenEnvelope(ct, rowKey, nonce, otherLID); !errors.Is(err, ErrEnvelopeAuth) {
		t.Fatalf("expected ErrEnvelopeAuth on AAD mismatch, got %v", err)
	}

	// Flipping a ciphertext byte must fail authentication
	tampered := ct
	tampered[100] ^= 0xff
	if _, err := OpenEnvelope(tampered, rowKey, nonce, lid); !errors.Is(err, ErrEnvelopeAuth) {
		t.Fatalf("expected ErrEnvelopeAuth on tampered ciphertext, got %v", err)
	}

	// Oversized payload must be rejected cleanly
	huge := EnvelopePayload{Note: string(bytes.Repeat([]byte("A"), MaxEnvelopePayloadSize))}
	if _, err := SealEnvelope(huge, rowKey, nonce, lid); err == nil {
		t.Fatalf("expected error on oversized envelope payload")
	}
}
