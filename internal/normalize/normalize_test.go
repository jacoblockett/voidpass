package normalize

import "testing"

func TestAddress(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"https://github.com", "github.com"},
		{"http://www.github.com/", "github.com"},
		{"github.com", "github.com"},
		{"  GITHUB.COM  ", "github.com"},
		{"https://github.com:443/", "github.com"},
		{"http://www.github.com:80/", "github.com"},
		{"https://admin.github.com", "admin.github.com"},
		{"https://www.github.com/login/?ref=nav#top", "github.com/login"},
		{"https://www.github.com/a/b/../login/", "github.com/a/login"},
		{"https://intranet.corp:8443/app/", "intranet.corp:8443/app"},
		{"www.mail.example.com/inbox/", "mail.example.com/inbox"},
	}

	for _, tc := range tests {
		got, err := Address(tc.in)
		if err != nil {
			t.Fatalf("Address(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("Address(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, bad := range []string{"", "   ", "https://", "https://www."} {
		if got, err := Address(bad); err == nil {
			t.Fatalf("Address(%q) expected error, got %q", bad, got)
		}
	}
}

func TestAccountSeedAndCaseSensitivity(t *testing.T) {
	if got := Key("example.com", ""); got != "example.com" {
		t.Fatalf("empty account Key = %q, want example.com", got)
	}
	k1 := Key("example.com", "admin")
	k2 := Key("example.com", "Admin")
	k3 := Key("example.com", "  admin  ")
	if k1 == k2 {
		t.Fatalf("account must be case-sensitive: %q == %q", k1, k2)
	}
	if k1 != k3 {
		t.Fatalf("account should trim whitespace: %q != %q", k1, k3)
	}
	if got := AccountSeed("jsmith", "j@example.com"); got != "jsmith" {
		t.Fatalf("expected username priority, got %q", got)
	}
	if got := AccountSeed("", "j@example.com"); got != "j@example.com" {
		t.Fatalf("expected email fallback, got %q", got)
	}
}
