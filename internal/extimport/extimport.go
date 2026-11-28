package extimport

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"path"
	"path/filepath"
	"strings"

	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/totp"
)

const IssuesURL = "https://github.com/jacoblockett/voidpass/issues"

// ErrUnsupportedFormat indicates the file did not match any known export format.
var ErrUnsupportedFormat = errors.New("unsupported export file")

// SupportedFormats lists all supported import formats in alphabetical order.
var SupportedFormats = []string{
	"1Password",
	"Apple Passwords / Safari",
	"Bitwarden",
	"Chrome / Edge / Brave / Opera",
	"Dashlane",
	"Firefox",
	"Generic CSV",
	"Imcrypt",
	"KeePass / KeePassXC",
	"LastPass",
	"NordPass",
	"Proton Pass",
	"VoidPass store",
}

type unsupportedFormatErr struct {
	msg string
}

func (e unsupportedFormatErr) Error() string { return e.msg }
func (e unsupportedFormatErr) Unwrap() error { return ErrUnsupportedFormat }

// UnsupportedFormatError returns the user-facing unsupported format message
// listing every supported format and the GitHub issues link.
func UnsupportedFormatError() error {
	var b strings.Builder
	b.WriteString("unsupported export file.\n\nSupported export formats:\n")
	for _, name := range SupportedFormats {
		b.WriteString("  ")
		b.WriteString(name)
		b.WriteByte('\n')
	}
	b.WriteString("\nTo request support for another format, open an issue at:\n")
	b.WriteString(IssuesURL)
	return unsupportedFormatErr{msg: b.String()}
}

// Entry represents a single normalized profile ready to store in VoidPass.
type Entry struct {
	Target        string
	Name          string
	Username      string
	Email         string
	SavedPassword string
	Note          string
	TOTP          string
	Expires       string
	Ruleset       *ruleset.Ruleset
}

// FailedEntry records an export row or item that could not be imported.
type FailedEntry struct {
	URL      string
	Username string
	Email    string
	Password string
	Reason   string
}

// ParseResult holds the detected origin, valid profile entries, and any failed entries.
type ParseResult struct {
	Source      string
	Entries     []Entry
	Failed      []FailedEntry
	HasRulesets bool
	HasExpires  bool
}

// rawRecord is the intermediate representation produced by CSV, JSON, and ZIP parsers.
type rawRecord struct {
	URLs        []string
	Name        string
	Username    string
	Email       string
	Password    string
	Note        string
	TOTP        string
	Expires     string
	Ruleset     *ruleset.Ruleset
	RulesetErr  string
	ExtraNotes  []string
	NonLogin    bool
	Archived    bool
}

// Parse detects the external password manager export format from raw file bytes
// and extracts normalized VoidPass entries plus any failed items.
func Parse(raw []byte) (*ParseResult, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, UnsupportedFormatError()
	}

	// 1. ZIP container (.1pux, Proton Pass ZIP, Dashlane ZIP)
	if len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 0x03 && raw[3] == 0x04 {
		return parseZIP(raw)
	}

	trimmed := stripUTF8BOM(raw)
	trimmedWS := bytes.TrimSpace(trimmed)

	// 2. JSON export (Bitwarden, Proton Pass, 1Password export.data)
	if len(trimmedWS) > 0 && trimmedWS[0] == '{' {
		return parseJSON(trimmedWS)
	}

	// 3. CSV export (all major browsers and password managers + generic CSV)
	return parseCSV(trimmed)
}

// WriteFailedCSV writes failed entries to vp_import_failed.csv inside dir.
func WriteFailedCSV(dir string, failed []FailedEntry) (string, error) {
	outPath := filepath.Join(dir, "vp_import_failed.csv")
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"url", "username", "email", "password", "vpFailedReason"}); err != nil {
		return "", err
	}
	for _, f := range failed {
		if err := w.Write([]string{f.URL, f.Username, f.Email, f.Password, f.Reason}); err != nil {
			return "", err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return "", err
	}
	return outPath, writeBytes(outPath, buf.Bytes())
}

func stripUTF8BOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

func finalizeRecords(source string, records []rawRecord) *ParseResult {
	res := &ParseResult{Source: source}
	for _, rec := range records {
		name := strings.TrimSpace(rec.Name)
		username := strings.TrimSpace(rec.Username)
		email := strings.TrimSpace(rec.Email)
		if email == "" && isValidEmail(username) {
			email = username
			username = ""
		}

		firstURL := ""
		for _, u := range rec.URLs {
			if s := strings.TrimSpace(u); s != "" {
				firstURL = s
				break
			}
		}

		if rec.NonLogin {
			res.Failed = append(res.Failed, FailedEntry{
				URL:      firstURL,
				Username: username,
				Email:    email,
				Password: rec.Password,
				Reason:   "Not a login item",
			})
			continue
		}

		if rec.Archived {
			res.Failed = append(res.Failed, FailedEntry{
				URL:      firstURL,
				Username: username,
				Email:    email,
				Password: rec.Password,
				Reason:   "Archived item",
			})
			continue
		}

		if name == "" && username == "" && email == "" {
			res.Failed = append(res.Failed, FailedEntry{
				URL:      firstURL,
				Username: username,
				Email:    email,
				Password: rec.Password,
				Reason:   "Missing profile name, username, and email",
			})
			continue
		}

		totpVal := strings.TrimSpace(rec.TOTP)
		if totpVal != "" {
			if _, err := totp.Parse(totpVal); err != nil {
				res.Failed = append(res.Failed, FailedEntry{
					URL:      firstURL,
					Username: username,
					Email:    email,
					Password: rec.Password,
					Reason:   "Invalid TOTP secret",
				})
				continue
			}
		}

		if rec.RulesetErr != "" {
			res.Failed = append(res.Failed, FailedEntry{
				URL:      firstURL,
				Username: username,
				Email:    email,
				Password: rec.Password,
				Reason:   rec.RulesetErr,
			})
			continue
		}

		targets, failReason := extractHostAddresses(rec.URLs)
		if len(targets) == 0 {
			if name != "" {
				normName, err := normalize.Target(name)
				if err != nil {
					reason := "Invalid profile name"
					if normalize.IsReservedSubcommand(name) {
						reason = "Profile name conflicts with reserved command"
					}
					res.Failed = append(res.Failed, FailedEntry{
						URL:      firstURL,
						Username: username,
						Email:    email,
						Password: rec.Password,
						Reason:   reason,
					})
					continue
				}
				targets = []string{normName}
			} else {
				res.Failed = append(res.Failed, FailedEntry{
					URL:      firstURL,
					Username: username,
					Email:    email,
					Password: rec.Password,
					Reason:   failReason,
				})
				continue
			}
		}

		note := buildNote(rec.Note, rec.ExtraNotes)
		if rec.Ruleset != nil {
			res.HasRulesets = true
		}
		if rec.Expires != "" {
			res.HasExpires = true
		}
		for _, target := range targets {
			var rsCopy *ruleset.Ruleset
			if rec.Ruleset != nil {
				r := *rec.Ruleset
				rsCopy = &r
			}
			res.Entries = append(res.Entries, Entry{
				Target:        target,
				Name:          name,
				Username:      username,
				Email:         email,
				SavedPassword: rec.Password,
				Note:          note,
				TOTP:          totpVal,
				Expires:       rec.Expires,
				Ruleset:       rsCopy,
			})
		}
	}
	return res
}

func buildNote(base string, extras []string) string {
	var parts []string
	if trimmed := strings.TrimRight(base, "\r\n"); trimmed != "" {
		parts = append(parts, trimmed)
	}
	for _, ex := range extras {
		if ex != "" {
			parts = append(parts, ex)
		}
	}
	return strings.Join(parts, "\n")
}

// isValidEmail checks that s is a bare, well-formed email address (local@domain.tld).
func isValidEmail(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\r\n<>") {
		return false
	}
	parsed, err := mail.ParseAddress(s)
	if err != nil || parsed.Address != s {
		return false
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at >= len(s)-1 {
		return false
	}
	domain := s[at+1:]
	if !strings.Contains(domain, ".") {
		return false
	}
	_, err = normalize.HostURL(domain)
	return err == nil
}

var nonWebSchemes = map[string]bool{
	"androidapp":           true,
	"iosapp":               true,
	"chrome-extension":     true,
	"moz-extension":        true,
	"safari-web-extension": true,
	"edge-extension":       true,
	"chrome":               true,
	"about":                true,
	"javascript":           true,
	"data":                 true,
	"file":                 true,
	"mailto":               true,
}

// extractHostAddresses normalizes every web URL in rawURLs down to its host
// (preserving non-default ports, stripping paths/queries/fragments) and
// deduplicates them while preserving order.
func extractHostAddresses(rawURLs []string) ([]string, string) {
	seen := make(map[string]bool)
	var hosts []string
	sawNonWebScheme := false

	for _, raw := range rawURLs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.EqualFold(s, "http://sn") || strings.EqualFold(s, "https://sn") {
			continue
		}

		if idx := strings.Index(s, "://"); idx > 0 {
			scheme := strings.ToLower(s[:idx])
			if nonWebSchemes[scheme] {
				sawNonWebScheme = true
				continue
			}
			if scheme != "http" && scheme != "https" {
				sawNonWebScheme = true
				continue
			}
		} else if idx := strings.IndexByte(s, ':'); idx > 0 {
			prefix := strings.ToLower(s[:idx])
			if nonWebSchemes[prefix] {
				sawNonWebScheme = true
				continue
			}
		}

		hostAddr, err := normalizeHostOnly(s)
		if err != nil {
			continue
		}
		if !seen[hostAddr] {
			seen[hostAddr] = true
			hosts = append(hosts, hostAddr)
		}
	}

	if len(hosts) > 0 {
		return hosts, ""
	}
	if sawNonWebScheme {
		return nil, "Unsupported URI scheme"
	}
	return nil, "Missing profile target"
}

func normalizeHostOnly(raw string) (string, error) {
	parseInput := strings.TrimSpace(raw)
	if !strings.Contains(parseInput, "://") {
		parseInput = "https://" + parseInput
	}
	u, err := url.Parse(parseInput)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("empty host")
	}
	hostPort := host
	if port := u.Port(); port != "" && port != "80" && port != "443" {
		if strings.Contains(host, ":") {
			hostPort = "[" + host + "]:" + port
		} else {
			hostPort = host + ":" + port
		}
	}
	return normalize.HostURL(hostPort)
}

func parseZIP(raw []byte) (*ParseResult, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, UnsupportedFormatError()
	}

	readZipFile := func(f *zip.File) ([]byte, error) {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, 64<<20))
	}

	// Look for well-known archive payloads first.
	for _, f := range zr.File {
		base := strings.ToLower(path.Base(strings.ReplaceAll(f.Name, "\\", "/")))
		if base == "export.data" {
			data, err := readZipFile(f)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", f.Name, err)
			}
			return parse1PasswordJSON(stripUTF8BOM(data))
		}
	}
	for _, f := range zr.File {
		base := strings.ToLower(path.Base(strings.ReplaceAll(f.Name, "\\", "/")))
		if base == "data.json" {
			data, err := readZipFile(f)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", f.Name, err)
			}
			return parseJSON(bytes.TrimSpace(stripUTF8BOM(data)))
		}
	}
	for _, f := range zr.File {
		base := strings.ToLower(path.Base(strings.ReplaceAll(f.Name, "\\", "/")))
		if base == "credentials.csv" {
			data, err := readZipFile(f)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", f.Name, err)
			}
			res, err := parseCSV(stripUTF8BOM(data))
			if err != nil {
				return nil, err
			}
			res.Source = "Dashlane"
			return res, nil
		}
	}

	// Fallback: check if the archive contains a single .json or .csv file.
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		ext := strings.ToLower(path.Ext(f.Name))
		if ext == ".json" || ext == ".csv" {
			data, err := readZipFile(f)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", f.Name, err)
			}
			return Parse(data)
		}
	}

	return nil, UnsupportedFormatError()
}
