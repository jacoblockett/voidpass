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
