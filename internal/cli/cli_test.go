package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/ui"
)

type testPrompter struct {
	pw      string
	confirm bool
}

func (p *testPrompter) IsInteractive() bool                              { return false }
func (p *testPrompter) MasterPassword(string) (string, error)            { return p.pw, nil }
func (p *testPrompter) RootAction() (string, error)                      { return "derive", nil }
func (p *testPrompter) Address(string) (string, error)                   { return "github.com", nil }
func (p *testPrompter) Input(string, string, bool) (string, error)       { return "", nil }
func (p *testPrompter) Confirm(string, string) (bool, error)             { return p.confirm, nil }
func (p *testPrompter) Select(string, []string) (string, error)          { return "", nil }
func (p *testPrompter) RulesetBuilder(*ruleset.Ruleset) (ruleset.Ruleset, error) {
	return ruleset.DefaultRuleset(), nil
}
func (p *testPrompter) SiteBuilder([]string) (ui.SitePromptInput, error) {
	return ui.SitePromptInput{}, nil
}

func newTestApp(t *testing.T, storePath, masterPW string, now time.Time) (*App, *bytes.Buffer, *bytes.Buffer, *string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	var copied string
	app := &App{
		Stdin:           strings.NewReader(masterPW + "\n"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Prompter:        &testPrompter{pw: masterPW},
		CopyToClipboard: func(s string) error { copied = s; return nil },
		StorePath:       storePath,
		Argon2Params:    crypto.Argon2Params{Memory: 8 * 1024, Iterations: 1, Threads: 1},
		InitialChaff:    25,
		Now:             func() time.Time { return now },
	}
	return app, &stdout, &stderr, &copied
}

func TestEndToEndStatelessRotationExpiryAndSites(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, ".voidpass", "store.vpdb")
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// 1. Stateless derivation leaves zero files on disk and normalizes URLs identically.
	app, out, _, copied := newTestApp(t, storePath, "hunter2-master", t0)
	if err := app.Run([]string{"https://www.GITHUB.com/", "--print"}); err != nil {
		t.Fatalf("stateless derive failed: %v", err)
	}
	pw1 := strings.TrimSpace(out.String())
	if len(pw1) != 12 || *copied != pw1 {
		t.Fatalf("unexpected stateless password %q copied=%q", pw1, *copied)
	}
	if _, err := os.Stat(storePath); !os.IsNotExist(err) {
		t.Fatalf("stateless derivation must not create store file")
	}

	// Same normalized domain produces identical password.
	app2, out2, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	if err := app2.Run([]string{"github.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out2.String()) != pw1 {
		t.Fatalf("normalized address mismatch: %q != %q", strings.TrimSpace(out2.String()), pw1)
	}

	// 2. Adding --expires covertly creates store WITHOUT changing unrotated derived password!
	app3, out3, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	if err := app3.Run([]string{"github.com", "--expires", "30d", "-p"}); err != nil {
		t.Fatalf("--expires failed: %v", err)
	}
	if strings.TrimSpace(out3.String()) != pw1 {
		t.Fatalf("setting --expires must not change unrotated password: got %q, want %q", strings.TrimSpace(out3.String()), pw1)
	}
	if _, err := os.Stat(storePath); err != nil {
		t.Fatalf("expected store file to exist after --expires: %v", err)
	}

	// 3. Advancing time past 30d prints non-blocking expiration warning to stderr and still derives pw1.
	tExpired := t0.AddDate(0, 0, 36)
	app4, out4, err4, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := app4.Run([]string{"github.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out4.String()) != pw1 {
		t.Fatalf("expired derivation should still return current password")
	}
	if !strings.Contains(err4.String(), "expired 6 days ago") {
		t.Fatalf("expected expiration warning on stderr, got: %q", err4.String())
	}

	// 4. --rotate changes the password and resets expiration timer.
	app5, out5, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := app5.Run([]string{"github.com", "--rotate", "-p"}); err != nil {
		t.Fatal(err)
	}
	pwRotated := strings.TrimSpace(out5.String())
	if pwRotated == pw1 {
		t.Fatalf("expected rotated password to differ from stateless password")
	}

	// Repeat read returns the same rotated password with no expiry warning.
	app6, out6, err6, _ := newTestApp(t, storePath, "hunter2-master", tExpired.Add(time.Hour))
	if err := app6.Run([]string{"github.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out6.String()) != pwRotated {
		t.Fatalf("post-rotate derivation mismatch: %q != %q", strings.TrimSpace(out6.String()), pwRotated)
	}
	if strings.Contains(err6.String(), "Warning:") {
		t.Fatalf("unexpected expiry warning right after rotation: %q", err6.String())
	}

	// 5. Update site with username, email, note from @file, append-note, recovery codes, and TOTP,
	// using positional master_password, then inspect with --info and query live TOTP via -t.
	notePath := filepath.Join(dir, "note.txt")
	_ = os.WriteFile(notePath, []byte("Line 1 from file"), 0o600)
	app7, _, _, _ := newTestApp(t, storePath, "", tExpired)
	if err := app7.Run([]string{
		"update", "site", "github.com", "hunter2-master",
		"-u", "octocat",
		"-m", "octocat@example.com",
		"-n", "@" + notePath,
		"--append-note", "Line 2 appended",
		"-c", "AAAA-1111,BBBB-2222",
		"--add-recovery", "CCCC-3333",
		"-t", "JBSWY3DPEHPK3PXP",
	}); err != nil {
		t.Fatalf("update site failed: %v", err)
	}

	app8, out8, _, _ := newTestApp(t, storePath, "", tExpired)
	if err := app8.Run([]string{"github.com", "hunter2-master", "--info"}); err != nil {
		t.Fatalf("--info failed: %v", err)
	}
	infoText := out8.String()
	for _, want := range []string{"Site: github.com", "Username: octocat", "Email: octocat@example.com", "Line 1 from file", "Line 2 appended", "AAAA-1111", "CCCC-3333", "TOTP: configured"} {
		if !strings.Contains(infoText, want) {
			t.Fatalf("--info missing %q:\n%s", want, infoText)
		}
	}
	if strings.Contains(infoText, "valid ") {
		t.Fatalf("--info must not display live TOTP code:\n%s", infoText)
	}

	// Query live TOTP via -t (clipboard + remaining time) and -t -p (plaintext + remaining time).
	appT1, outT1, errT1, copiedT1 := newTestApp(t, storePath, "", tExpired)
	if err := appT1.Run([]string{"github.com", "hunter2-master", "-t"}); err != nil {
		t.Fatalf("-t failed: %v", err)
	}
	if len(*copiedT1) != 6 || outT1.Len() != 0 || !strings.Contains(errT1.String(), "valid ") {
		t.Fatalf("unexpected -t result: copied=%q stdout=%q stderr=%q", *copiedT1, outT1.String(), errT1.String())
	}

	appT2, outT2, errT2, _ := newTestApp(t, storePath, "", tExpired)
	if err := appT2.Run([]string{"github.com", "hunter2-master", "-t", "-p"}); err != nil {
		t.Fatalf("-t -p failed: %v", err)
	}
	if strings.TrimSpace(outT2.String()) != *copiedT1 || !strings.Contains(errT2.String(), "valid for ") {
		t.Fatalf("unexpected -t -p result: stdout=%q stderr=%q want=%q", outT2.String(), errT2.String(), *copiedT1)
	}

	// Clear username & email and verify removal.
	appClear, _, _, _ := newTestApp(t, storePath, "", tExpired)
	if err := appClear.Run([]string{"update", "site", "github.com", "hunter2-master", "--clear-username", "--clear-email"}); err != nil {
		t.Fatalf("clear username/email failed: %v", err)
	}
	appCheck, outCheck, _, _ := newTestApp(t, storePath, "", tExpired)
	if err := appCheck.Run([]string{"get", "site", "github.com", "hunter2-master"}); err != nil {
		t.Fatalf("get site failed: %v", err)
	}
	if strings.Contains(outCheck.String(), "Username:") || strings.Contains(outCheck.String(), "Email:") {
		t.Fatalf("expected username and email to be cleared:\n%s", outCheck.String())
	}

	// 6. `vp list sites` must explain why it is unsupported.
	app9, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := app9.Run([]string{"list", "sites"}); err == nil {
		t.Fatalf("expected error from `list sites`")
	}

	// 7. Delete site reverts github.com back to pure stateless pw1.
	app10, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := app10.Run([]string{"rm", "site", "github.com"}); err != nil {
		t.Fatalf("rm site failed: %v", err)
	}
	app11, out11, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := app11.Run([]string{"github.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out11.String()) != pw1 {
		t.Fatalf("after deleting site, expected revert to stateless password %q, got %q", pw1, strings.TrimSpace(out11.String()))
	}
}

func TestRulesetLifecycleAndExportImport(t *testing.T) {
	dir := t.TempDir()
	storeA := filepath.Join(dir, "a.vpdb")
	storeB := filepath.Join(dir, "b.vpdb")
	expFile := filepath.Join(dir, "export.vpdb")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Create ruleset "bank"
	a1, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a1.Run([]string{
		"create", "ruleset", "bank",
		"-l", "16", "-c", "alnum",
		"-a", "2:upper", "-a", "2:numeric",
		"-s", "2",
	}); err != nil {
		t.Fatalf("create ruleset failed: %v", err)
	}

	// List & get ruleset
	a2, out2, _, _ := newTestApp(t, storeA, "master", now)
	if err := a2.Run([]string{"ls", "rulesets"}); err != nil || !strings.Contains(out2.String(), "bank") {
		t.Fatalf("ls rulesets failed: out=%q err=%v", out2.String(), err)
	}

	// Bind "bank" to mybank.com
	a3, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a3.Run([]string{"create", "site", "mybank.com", "-r", "bank", "-n", "checking"}); err != nil {
		t.Fatalf("create site failed: %v", err)
	}

	// Derive mybank.com -> must be 16 chars alphanumeric!
	a4, out4, _, _ := newTestApp(t, storeA, "master", now)
	if err := a4.Run([]string{"mybank.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	bankPW := strings.TrimSpace(out4.String())
	if len(bankPW) != 16 {
		t.Fatalf("expected 16-char bank password, got len=%d (%q)", len(bankPW), bankPW)
	}

	// Export from A and import into empty B
	a5, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a5.Run([]string{"export", "-o", expFile}); err != nil {
		t.Fatalf("export failed: %v", err)
	}
	b1, _, _, _ := newTestApp(t, storeB, "master", now)
	if err := b1.Run([]string{"import", expFile}); err != nil {
		t.Fatalf("import into B failed: %v", err)
	}

	// Device B derives the exact same password and reads the encrypted note!
	b2, outB2, _, _ := newTestApp(t, storeB, "master", now)
	if err := b2.Run([]string{"mybank.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outB2.String()) != bankPW {
		t.Fatalf("device B derived %q, want %q", strings.TrimSpace(outB2.String()), bankPW)
	}

	// Deleting "bank" without --force must abort because mybank.com references it.
	a6, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a6.Run([]string{"delete", "ruleset", "bank"}); err == nil {
		t.Fatalf("expected delete ruleset to abort while referenced")
	}

	// Deleting "bank" WITH --force reverts mybank.com to 12-char default ruleset.
	a7, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a7.Run([]string{"rm", "ruleset", "bank", "--force"}); err != nil {
		t.Fatalf("rm ruleset --force failed: %v", err)
	}
	a8, out8, _, _ := newTestApp(t, storeA, "master", now)
	if err := a8.Run([]string{"mybank.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(out8.String())) != 12 {
		t.Fatalf("expected reverted 12-char default password, got %q", strings.TrimSpace(out8.String()))
	}
}
