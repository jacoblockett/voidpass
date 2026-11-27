package normalize

import (
	"fmt"
	"net/url"
	"path"
	"strings"
)

// Address normalizes any raw site address or URL into a deterministic canonical
// key using VoidPass's 5-step pipeline:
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
		return "", fmt.Errorf("invalid address %q: missing host", raw)
	}
	host = strings.TrimPrefix(host, "www.")
	if host == "" {
		return "", fmt.Errorf("invalid address %q: empty host after stripping www.", raw)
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

// Account trims surrounding whitespace from a username or email identifier while
// preserving case sensitivity.
func Account(raw string) string {
	return strings.TrimSpace(raw)
}

// AccountSeed returns the active account derivation seed using VoidPass's
// priority rule: Username if set, otherwise Email, otherwise empty.
func AccountSeed(username, email string) string {
	if u := Account(username); u != "" {
		return u
	}
	return Account(email)
}

// Key joins a normalized site address and optional case-sensitive account seed
// into the canonical key used for blind indexing and deterministic derivation.
// When account is empty, Key returns normalizedAddr unchanged.
func Key(normalizedAddr, account string) string {
	a := Account(account)
	if a == "" {
		return normalizedAddr
	}
	return normalizedAddr + "\x00" + a
}

// AccountLabel formats username/email for account pickers.
func AccountLabel(username, email string) string {
	u := Account(username)
	m := Account(email)
	switch {
	case u != "" && m != "":
		return u + " (" + m + ")"
	case u != "":
		return u
	case m != "":
		return m
	default:
		return "Unnamed account"
	}
}

// DisplayLabel formats a site address and optional account identifier for output.
func DisplayLabel(normalizedAddr, account string) string {
	a := Account(account)
	if a == "" {
		return normalizedAddr
	}
	return normalizedAddr + " (" + a + ")"
}
