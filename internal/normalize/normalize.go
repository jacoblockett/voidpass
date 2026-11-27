package normalize

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
)

// Address normalizes any raw site address or URL into a deterministic canonical
// key using VoidPass's 5-step pipeline and validates that the host is a valid
// domain name, IP address, or localhost:
//  1. Trim whitespace; prepend "https://" if "://" is absent.
//  2. Lowercase host, strip default ports (:80, :443), strip leading "www." only.
//  3. Discard query strings and fragments.
//  4. Clean path dot-segments and strip trailing slashes ("/" -> "").
//  5. Join canonical host (with non-default port if present) + normalized path.
func Address(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("address cannot be empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("invalid site address %q", raw)
	}

	parseInput := s
	if !strings.Contains(parseInput, "://") {
		parseInput = "https://" + parseInput
	}

	u, err := url.Parse(parseInput)
	if err != nil {
		return "", fmt.Errorf("invalid site address %q: %w", raw, err)
	}

	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("invalid site address %q", raw)
	}
	host = strings.TrimPrefix(host, "www.")
	if host == "" || !isValidHost(host) {
		return "", fmt.Errorf("invalid site address %q", raw)
	}

	port := u.Port()
	if port != "" && port != "80" && port != "443" {
		if strings.Contains(host, ":") {
			host = "[" + host + "]:" + port
		} else {
			host = host + ":" + port
		}
	}

	p := u.Path
	if p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		p = path.Clean(p)
		p = strings.TrimRight(p, "/")
		if p == "." {
			p = ""
		}
	}

	return host + p, nil
}

func isValidHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	if strings.HasPrefix(tld, "xn--") {
		return len(tld) > 4
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	return true
}

// Account trims surrounding whitespace from a profile name, username, or email
// while preserving case sensitivity.
func Account(raw string) string {
	return strings.TrimSpace(raw)
}

// CredentialSeed returns the deterministic credential seed from username and
// email only (site profile Name is a display label and never enters password
// derivation). When both username and email are set, both are included so
// distinct combinations produce distinct passwords.
func CredentialSeed(username, email string) string {
	u := Account(username)
	m := Account(email)
	switch {
	case u != "" && m != "":
		return u + "\x00" + m
	case u != "":
		return u
	default:
		return m
	}
}

// Key joins a normalized site address and optional credential seed into the
// canonical key used for deterministic password derivation.
func Key(normalizedAddr, credSeed string) string {
	if credSeed == "" {
		return normalizedAddr
	}
	return normalizedAddr + "\x00" + credSeed
}

// RowKey produces the unique blind-index key for a stored site profile.
// Single-credential profiles (username only or email only, with no profile Name)
// match Key() directly for O(1) CLI lookup; profiles with a Name or both
// username and email get a collision-free composite key.
func RowKey(normalizedAddr, name, username, email string) string {
	n := Account(name)
	u := Account(username)
	m := Account(email)
	if n == "" && u != "" && m == "" {
		return Key(normalizedAddr, u)
	}
	if n == "" && u == "" && m != "" {
		return Key(normalizedAddr, m)
	}
	if n == "" && u == "" && m == "" {
		return normalizedAddr
	}
	return normalizedAddr + "\x00n:" + n + "\x00u:" + u + "\x00m:" + m
}

// PrimaryIdentifier returns the highest-priority non-empty identifier in the
// hierarchy: Name, then Username, then Email.
func PrimaryIdentifier(name, username, email string) string {
	if n := Account(name); n != "" {
		return n
	}
	if u := Account(username); u != "" {
		return u
	}
	return Account(email)
}

// ProfileLabel formats a site profile using the hierarchy Name, then Username,
// then Email, with any remaining set fields comma-delimited in parentheses.
func ProfileLabel(name, username, email string) string {
	parts := make([]string, 0, 3)
	if n := Account(name); n != "" {
		parts = append(parts, n)
	}
	if u := Account(username); u != "" {
		parts = append(parts, u)
	}
	if m := Account(email); m != "" {
		parts = append(parts, m)
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	default:
		return parts[0] + " (" + strings.Join(parts[1:], ", ") + ")"
	}
}

// DisplayLabel formats a site address and optional primary identifier for
// notices and error messages.
func DisplayLabel(normalizedAddr, primary string) string {
	p := Account(primary)
	if p == "" {
		return normalizedAddr
	}
	return normalizedAddr + " (" + p + ")"
}

// RelayLabel formats the consistent target label used in copy and rotation
// confirmation messages:
//   - With site profile: "site profile <addr> (<name>) [<user>/<email>]"
//   - Without site profile: "<addr> [<cred>]" (or bare "<addr>")
func RelayLabel(normalizedAddr string, hasProfile bool, name, username, email, statelessCred string) string {
	var b strings.Builder
	if hasProfile {
		b.WriteString("site profile ")
		b.WriteString(normalizedAddr)
		if n := Account(name); n != "" {
			b.WriteString(" (")
			b.WriteString(n)
			b.WriteByte(')')
		}
		u := Account(username)
		m := Account(email)
		switch {
		case u != "" && m != "":
			b.WriteString(" [")
			b.WriteString(u)
			b.WriteByte('/')
			b.WriteString(m)
			b.WriteByte(']')
		case u != "":
			b.WriteString(" [")
			b.WriteString(u)
			b.WriteByte(']')
		case m != "":
			b.WriteString(" [")
			b.WriteString(m)
			b.WriteByte(']')
		}
		return b.String()
	}

	b.WriteString(normalizedAddr)
	if c := Account(statelessCred); c != "" {
		b.WriteString(" [")
		b.WriteString(c)
		b.WriteByte(']')
	}
	return b.String()
}
