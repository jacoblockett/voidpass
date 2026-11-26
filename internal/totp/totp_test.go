package totp

import (
	"encoding/base32"
	"testing"
	"time"
)

func TestRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B test secret for SHA1: "12345678901234567890"
	secretB32 := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	uri := "otpauth://totp/Example:alice?secret=" + secretB32 + "&digits=8&period=30&algorithm=SHA1"

	cases := []struct {
		ts   int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
	}

	for _, tc := range cases {
		code, rem, err := CodeAt(uri, time.Unix(tc.ts, 0).UTC())
		if err != nil {
			t.Fatalf("CodeAt(%d) err: %v", tc.ts, err)
		}
		if code != tc.want {
			t.Fatalf("CodeAt(%d) = %q, want %q", tc.ts, code, tc.want)
		}
		if rem < 1 || rem > 30 {
			t.Fatalf("remaining seconds %d out of [1,30]", rem)
		}
	}

	// Raw base32 6-digit default
	code, _, err := CodeAt("JBSW Y3DP EHPK 3PXP", time.Unix(1700000000, 0).UTC())
	if err != nil || len(code) != 6 {
		t.Fatalf("raw base32 failed: code=%q err=%v", code, err)
	}
}
