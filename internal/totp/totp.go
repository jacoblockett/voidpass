package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config holds parsed RFC 6238 TOTP parameters.
type Config struct {
	Secret    []byte
	Digits    int
	Period    int64
	Algorithm string // SHA1, SHA256, SHA512
}

// Parse accepts either a raw Base32 secret (spaces/hyphens tolerated) or an
// otpauth://totp/... URI.
func Parse(input string) (Config, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return Config{}, fmt.Errorf("TOTP secret cannot be empty")
	}

	cfg := Config{
		Digits:    6,
		Period:    30,
		Algorithm: "SHA1",
	}

	rawSecret := s
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return Config{}, fmt.Errorf("invalid otpauth URI: %w", err)
		}
		if strings.ToLower(u.Host) != "totp" {
			return Config{}, fmt.Errorf("unsupported otpauth type %q (expected totp)", u.Host)
		}
		q := u.Query()
		rawSecret = q.Get("secret")
		if rawSecret == "" {
			return Config{}, fmt.Errorf("otpauth URI missing secret parameter")
		}
		if d := q.Get("digits"); d != "" {
			n, err := strconv.Atoi(d)
			if err != nil || n < 6 || n > 10 {
				return Config{}, fmt.Errorf("invalid TOTP digits %q", d)
			}
			cfg.Digits = n
		}
		if p := q.Get("period"); p != "" {
			n, err := strconv.ParseInt(p, 10, 64)
			if err != nil || n < 1 {
				return Config{}, fmt.Errorf("invalid TOTP period %q", p)
			}
			cfg.Period = n
		}
		if alg := q.Get("algorithm"); alg != "" {
			alg = strings.ToUpper(alg)
			if alg != "SHA1" && alg != "SHA256" && alg != "SHA512" {
				return Config{}, fmt.Errorf("unsupported TOTP algorithm %q", alg)
			}
			cfg.Algorithm = alg
		}
	}

	cleaned := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(rawSecret))
	cleaned = strings.TrimRight(cleaned, "=")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil || len(secret) == 0 {
		return Config{}, fmt.Errorf("invalid base32 TOTP secret")
	}
	cfg.Secret = secret
	return cfg, nil
}

// Generate computes the TOTP code at time t and returns (code, secondsRemaining).
func (c Config) Generate(t time.Time) (string, int64, error) {
	period := c.Period
	if period <= 0 {
		period = 30
	}
	digits := c.Digits
	if digits <= 0 {
		digits = 6
	}

	var hFn func() hash.Hash
	switch strings.ToUpper(c.Algorithm) {
	case "", "SHA1":
		hFn = sha1.New
	case "SHA256":
		hFn = sha256.New
	case "SHA512":
		hFn = sha512.New
	default:
		return "", 0, fmt.Errorf("unsupported TOTP algorithm %q", c.Algorithm)
	}

	unix := t.Unix()
	counter := uint64(unix / period)
	rem := period - (unix % period)

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(hFn, c.Secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(math.Pow10(digits))
	code := fmt.Sprintf("%0*d", digits, binCode%mod)
	return code, rem, nil
}

// CodeAt parses input and generates the TOTP code at t.
func CodeAt(input string, t time.Time) (string, int64, error) {
	cfg, err := Parse(input)
	if err != nil {
		return "", 0, err
	}
	return cfg.Generate(t)
}
