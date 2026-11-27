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

// Profile trims surrounding whitespace while preserving case sensitivity.
func Profile(raw string) string {
	return strings.TrimSpace(raw)
}

// Key joins a normalized site address and optional case-sensitive profile into
// the canonical key used for blind indexing and deterministic derivation.
// When profile is empty, Key returns normalizedAddr unchanged.
func Key(normalizedAddr, profile string) string {
	p := Profile(profile)
	if p == "" {
		return normalizedAddr
	}
	return normalizedAddr + "\x00" + p
}

// DisplayLabel formats a site address and optional profile for human output.
func DisplayLabel(normalizedAddr, profile string) string {
	p := Profile(profile)
	if p == "" {
		return normalizedAddr
	}
	return normalizedAddr + " (" + p + ")"
}
