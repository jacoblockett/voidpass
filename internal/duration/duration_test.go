package duration

import (
	"testing"
	"time"
)

func TestParseAndAdd(t *testing.T) {
	base := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		in   string
		norm string
		want time.Time
	}{
		{"14d", "14d", time.Date(2026, 1, 29, 12, 0, 0, 0, time.UTC)},
		{"6w", "6w", time.Date(2026, 2, 26, 12, 0, 0, 0, time.UTC)},
		{"2mo", "2mo", time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)},
		{"1y", "1y", time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)},
		{" 90D ", "90d", time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)},
	}
	for _, tc := range cases {
		sp, err := Parse(tc.in)
		if err != nil {
			t.Fatalf("Parse(%q) err: %v", tc.in, err)
		}
		if sp.String() != tc.norm {
			t.Fatalf("Parse(%q).String() = %q, want %q", tc.in, sp.String(), tc.norm)
		}
		if got := sp.Add(base); !got.Equal(tc.want) {
			t.Fatalf("Add(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	for _, bad := range []string{"", "0d", "-5d", "3m", "10s", "abc"} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("Parse(%q) expected error", bad)
		}
	}
}
