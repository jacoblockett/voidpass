package normalize

import "testing"

func TestTargetAndHostURL(t *testing.T) {
	urlTests := []struct {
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
		{"localhost", "localhost"},
		{"http://localhost:8080/dashboard/", "localhost:8080/dashboard"},
		{"192.168.1.1", "192.168.1.1"},
		{"https://192.168.1.1:8443/admin/", "192.168.1.1:8443/admin"},
	}

	for _, tc := range urlTests {
		got, err := Target(tc.in)
		if err != nil {
			t.Fatalf("Target(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("Target(%q) = %q, want %q", tc.in, got, tc.want)
		}
		gotHost, err := HostURL(tc.in)
		if err != nil || gotHost != tc.want {
			t.Fatalf("HostURL(%q) = (%q, %v), want %q", tc.in, gotHost, err, tc.want)
		}
	}

	nameTests := []struct {
		in   string
		want string
	}{
		{"Steam", "steam"},
		{"  Home   Wi-Fi  ", "home wi-fi"},
		{"Chase Bank", "chase bank"},
		{"macbook-login", "macbook-login"},
	}
	for _, tc := range nameTests {
		got, err := Target(tc.in)
		if err != nil {
			t.Fatalf("Target(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("Target(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if _, err := HostURL(tc.in); err == nil {
			t.Fatalf("HostURL(%q) expected error for non-URL name", tc.in)
		}
	}

	for _, bad := range []string{"", "   ", "https://", "https://www.", "-flag", "create", "STORE", "import", "ls", "rm", "gen", "help", "version"} {
		if got, err := Target(bad); err == nil {
			t.Fatalf("Target(%q) expected error, got %q", bad, got)
		}
	}
}

func TestCredentialSeedProfileLabelAndRowKey(t *testing.T) {
	if got := Key("example.com", ""); got != "example.com" {
		t.Fatalf("empty account Key = %q, want example.com", got)
	}
	k1 := Key("example.com", "admin")
	k2 := Key("example.com", "Admin")
	if k1 == k2 {
		t.Fatalf("account must be case-sensitive: %q == %q", k1, k2)
	}
	if got := CredentialSeed("jsmith", ""); got != "jsmith" {
		t.Fatalf("expected username only, got %q", got)
	}
	if got := CredentialSeed("", "j@example.com"); got != "j@example.com" {
		t.Fatalf("expected email only, got %q", got)
	}
	if got := CredentialSeed("jsmith", "j@example.com"); got != "jsmith\x00j@example.com" {
		t.Fatalf("expected combined username+email seed, got %q", got)
	}
	if got := CredentialSeed("", ""); got != "" {
		t.Fatalf("expected empty seed when no creds, got %q", got)
	}

	// RowKey distinguishes (admin) vs (admin + email) vs (Name only).
	r1 := RowKey("github.com", "", "admin", "")
	r2 := RowKey("github.com", "", "admin", "admin@example.com")
	r3 := RowKey("github.com", "Work", "", "")
	r4 := RowKey("github.com", "Personal", "", "")
	if r1 == r2 || r3 == r4 || r1 == r3 {
		t.Fatalf("expected distinct row keys: r1=%q r2=%q r3=%q r4=%q", r1, r2, r3, r4)
	}

	// Hierarchy: Name > Username > Email, extras comma-delimited in parentheses.
	if got := ProfileLabel("Work", "admin", "admin@corp.com"); got != "Work (admin, admin@corp.com)" {
		t.Fatalf("ProfileLabel = %q", got)
	}
	if got := ProfileLabel("Work", "admin", ""); got != "Work (admin)" {
		t.Fatalf("ProfileLabel = %q", got)
	}
	if got := ProfileLabel("", "admin", "admin@corp.com"); got != "admin (admin@corp.com)" {
		t.Fatalf("ProfileLabel = %q", got)
	}
	if got := ProfileLabel("Router", "", ""); got != "Router" {
		t.Fatalf("ProfileLabel = %q", got)
	}

	// RelayLabel formats with and without stored profile data (and suppresses duplicate name).
	relayCases := []struct {
		got  string
		want string
	}{
		{
			RelayLabel("github.com", true, "company", "johns", "josm@company.com", ""),
			"profile github.com (company) [johns/josm@company.com]",
		},
		{
			RelayLabel("github.com", true, "", "johns", "josm@company.com", ""),
			"profile github.com [johns/josm@company.com]",
		},
		{
			RelayLabel("github.com", true, "company", "", "josm@company.com", ""),
			"profile github.com (company) [josm@company.com]",
		},
		{
			RelayLabel("github.com", true, "company", "", "", ""),
			"profile github.com (company)",
		},
		{
			RelayLabel("steam", true, "Steam", "gamer", "", ""),
			"profile steam [gamer]",
		},
		{
			RelayLabel("github.com", false, "", "", "", "johns"),
			"github.com [johns]",
		},
		{
			RelayLabel("github.com", false, "", "", "", ""),
			"github.com",
		},
	}
	for _, tc := range relayCases {
		if tc.got != tc.want {
			t.Fatalf("RelayLabel = %q, want %q", tc.got, tc.want)
		}
	}
}
