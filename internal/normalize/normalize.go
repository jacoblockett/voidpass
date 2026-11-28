package normalize

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
)

var reservedSubcommands = map[string]bool{
	"create":   true,
	"get":      true,
	"list":     true,
	"ls":       true,
	"update":   true,
	"delete":   true,
	"rm":       true,
	"export":   true,
	"import":   true,
	"generate": true,
	"gen":      true,
	"store":    true,
	"help":     true,
	"version":  true,
}

// IsReservedSubcommand reports whether name matches a top-level vp subcommand.
func IsReservedSubcommand(name string) bool {
	return reservedSubcommands[CanonicalName(name)]
}

// CanonicalName trims surrounding whitespace, collapses internal spaces, and
// lowercases a profile name for case-insensitive matching.
func CanonicalName(raw string) string {
	return strings.ToLower(strings.Join(strings.Fields(raw), " "))
}

// Target normalizes a profile name or web address into a deterministic canonical
// key. URLs and valid hosts (domains, IPs, localhost) run through VoidPass's
// URL normalization pipeline; plain names (such as "Steam" or "Home Wi-Fi") are
// whitespace-collapsed and lowercased. Reserved subcommand names and flag-like
// inputs starting with '-' are rejected to keep CLI subcommands pure.
func Target(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("profile name cannot be empty")
	}
	if strings.ContainsAny(s, "\r\n\t") {
		return "", fmt.Errorf("invalid profile name %q", raw)
	}
	if strings.HasPrefix(s, "-") {
		return "", fmt.Errorf("profile name %q cannot start with '-'", raw)
	}

	collapsed := strings.Join(strings.Fields(s), " ")
	if IsReservedSubcommand(collapsed) {
		return "", fmt.Errorf("%q is a reserved command name", collapsed)
	}

	lower := strings.ToLower(collapsed)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		addr, err := HostURL(collapsed)
		if err != nil {
			return "", fmt.Errorf("invalid URL %q", raw)
		}
		return addr, nil
	}

	if !strings.Contains(collapsed, " ") {
		if addr, err := HostURL(collapsed); err == nil {
			return addr, nil
		}
	}

	return lower, nil
}

// HostURL normalizes and strictly validates a web address (domain, IP, or
// localhost with optional port and path):
//  1. Trim whitespace; prepend "https://" if "://" is absent.
//  2. Lowercase host, strip default ports (:80, :443), strip leading "www." only.
//  3. Discard query strings and fragments.
//  4. Clean path dot-segments and strip trailing slashes ("/" -> "").
//  5. Join canonical host (with non-default port if present) + normalized path.
func HostURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("address cannot be empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("invalid address %q", raw)
	}

	parseInput := s
	if !strings.Contains(parseInput, "://") {
		parseInput = "https://" + parseInput
	}

	u, err := url.Parse(parseInput)
	if err != nil {
		return "", fmt.Errorf("invalid address %q: %w", raw, err)
	}

	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("invalid address %q", raw)
	}
	host = strings.TrimPrefix(host, "www.")
	if host == "" || !isValidHost(host) {
		return "", fmt.Errorf("invalid address %q", raw)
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

// Account trims surrounding whitespace from a profile label, username, or email
// while preserving case sensitivity.
func Account(raw string) string {
	return strings.TrimSpace(raw)
}

// CredentialSeed returns the deterministic credential seed from username and
// email only (profile Name is a display label and never enters password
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

// Key joins a normalized target and optional credential seed into the
// canonical key used for deterministic password derivation.
func Key(normalizedTarget, credSeed string) string {
	if credSeed == "" {
		return normalizedTarget
	}
	return normalizedTarget + "\x00" + credSeed
}

// RowKey produces the unique blind-index key for a stored profile.
// Single-credential profiles (username only or email only, with no Name label)
// match Key() directly for O(1) CLI lookup; profiles with a Name or both
// username and email get a collision-free composite key.
func RowKey(normalizedTarget, name, username, email string) string {
	n := Account(name)
	u := Account(username)
	m := Account(email)
	if n == "" && u != "" && m == "" {
		return Key(normalizedTarget, u)
	}
	if n == "" && u == "" && m != "" {
		return Key(normalizedTarget, m)
	}
	if n == "" && u == "" && m == "" {
		return normalizedTarget
	}
	return normalizedTarget + "\x00n:" + n + "\x00u:" + u + "\x00m:" + m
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

// ProfileLabel formats a profile's distinguishing label using the hierarchy
// Name, then Username, then Email, with remaining set fields in parentheses.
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

// DisplayLabel formats a profile target and optional primary identifier for
// notices and error messages without repeating an identical name.
func DisplayLabel(normalizedTarget, primary string) string {
	p := Account(primary)
	if p == "" || CanonicalName(p) == normalizedTarget {
		return normalizedTarget
	}
	return normalizedTarget + " (" + p + ")"
}

// RelayLabel formats the consistent target label used in copy and rotation
// confirmation messages:
//   - With stored profile: "profile <target> (<name>) [<user>/<email>]"
//   - Without stored profile: "<target> [<cred>]" (or bare "<target>")
func RelayLabel(normalizedTarget string, hasProfile bool, name, username, email, statelessCred string) string {
	var b strings.Builder
	if hasProfile {
		b.WriteString("profile ")
		b.WriteString(normalizedTarget)
		if n := Account(name); n != "" && CanonicalName(n) != normalizedTarget {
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

	b.WriteString(normalizedTarget)
	if c := Account(statelessCred); c != "" {
		b.WriteString(" [")
		b.WriteString(c)
		b.WriteByte(']')
	}
	return b.String()
}
