package cli

import (
	"bytes"
	"errors"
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
	interactive  bool
	pw           string
	savedPW      string
	confirm      bool
	rootAction   string
	rootErr      error
	selectChoice string
	selectCalls  []string
	siteEditOut  ui.SitePromptInput
}

func (p *testPrompter) IsInteractive() bool { return p.interactive }
func (p *testPrompter) MasterPassword(string) (string, error) {
	return p.pw, nil
}
func (p *testPrompter) Secret(string, string) (string, error) {
	if p.savedPW != "" {
		return p.savedPW, nil
	}
	return p.pw, nil
}
func (p *testPrompter) RootAction() (string, error) {
	if p.rootErr != nil {
		return "", p.rootErr
	}
	if p.rootAction != "" {
		return p.rootAction, nil
	}
	return "derive", nil
}
func (p *testPrompter) Address(string) (string, error)             { return "example.com", nil }
func (p *testPrompter) Input(string, string, bool) (string, error) { return "", nil }
func (p *testPrompter) Confirm(string, string) (bool, error)       { return p.confirm, nil }
func (p *testPrompter) Select(title string, options []string) (string, error) {
	p.selectCalls = append(p.selectCalls, title)
	if p.selectChoice != "" {
		return p.selectChoice, nil
	}
	if len(options) > 0 {
		return options[0], nil
	}
	return "", nil
}
func (p *testPrompter) RulesetBuilder(*ruleset.Ruleset) (ruleset.Ruleset, error) {
	return ruleset.DefaultRuleset(), nil
}
func (p *testPrompter) SiteEditor(string, ui.SitePromptInput, []string, bool) (ui.SitePromptInput, error) {
	return p.siteEditOut, nil
}

func newTestApp(t *testing.T, storePath, masterPW string, now time.Time) (*App, *bytes.Buffer, *bytes.Buffer, *string, *testPrompter) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	var copied string
	prompter := &testPrompter{pw: masterPW}
	app := &App{
		Stdin:           strings.NewReader(masterPW + "\n"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Prompter:        prompter,
		CopyToClipboard: func(s string) error { copied = s; return nil },
		StorePath:       storePath,
		Argon2Params:    crypto.Argon2Params{Memory: 8 * 1024, Iterations: 1, Threads: 1},
		InitialChaff:    25,
		Now:             func() time.Time { return now },
	}
	return app, &stdout, &stderr, &copied, prompter
}

func TestEndToEndStatelessProfilesFieldPullsAndSavedPassword(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, ".voidpass", "store")
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// 1. Stateless derivation leaves zero files on disk and normalizes URLs.
	app, out, _, copied, _ := newTestApp(t, storePath, "hunter2-master", t0)
	if err := app.Run([]string{"https://www.EXAMPLE.com/", "--print"}); err != nil {
		t.Fatalf("stateless derive failed: %v", err)
	}
	pwDefault := strings.TrimSpace(out.String())
	if len(pwDefault) != 12 || *copied != pwDefault {
		t.Fatalf("unexpected stateless password %q copied=%q", pwDefault, *copied)
	}
	if _, err := os.Stat(storePath); !os.IsNotExist(err) {
		t.Fatalf("stateless derivation must not create store file")
	}

	// 2. Profiles are case-sensitive and seed distinct stateless passwords.
	aAdmin, oAdmin, _, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	_ = aAdmin.Run([]string{"example.com", "admin", "-p"})
	pwAdmin := strings.TrimSpace(oAdmin.String())

	aAdminCap, oAdminCap, _, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	_ = aAdminCap.Run([]string{"example.com", "Admin", "-p"})
	pwAdminCap := strings.TrimSpace(oAdminCap.String())

	aAdmin1, oAdmin1, _, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	_ = aAdmin1.Run([]string{"example.com", "admin1", "-p"})
	pwAdmin1 := strings.TrimSpace(oAdmin1.String())

	if pwAdmin == pwDefault || pwAdmin == pwAdminCap || pwAdmin == pwAdmin1 || pwAdminCap == pwAdmin1 {
		t.Fatalf("expected distinct case-sensitive profile passwords: default=%q admin=%q Admin=%q admin1=%q",
			pwDefault, pwAdmin, pwAdminCap, pwAdmin1)
	}

	// 3. Adding --expires creates store WITHOUT changing unrotated derived password.
	app3, out3, _, _, _ := newTestApp(t, storePath, "hunter2-master", t0)
	if err := app3.Run([]string{"example.com", "admin", "--expires", "30d", "-p"}); err != nil {
		t.Fatalf("--expires failed: %v", err)
	}
	if strings.TrimSpace(out3.String()) != pwAdmin {
		t.Fatalf("--expires changed unrotated password: got %q, want %q", strings.TrimSpace(out3.String()), pwAdmin)
	}

	// 4. Expired password prints non-blocking warning and still derives.
	tExpired := t0.AddDate(0, 0, 36)
	app4, out4, err4, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := app4.Run([]string{"example.com", "admin", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out4.String()) != pwAdmin || !strings.Contains(err4.String(), "expired 6 days ago") {
		t.Fatalf("unexpected expired behavior: out=%q err=%q", out4.String(), err4.String())
	}

	// 5. Update site profile with username, email, note (@file + append), recovery codes, and TOTP.
	notePath := filepath.Join(dir, "note.txt")
	_ = os.WriteFile(notePath, []byte("Studio A"), 0o600)
	app5, _, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := app5.Run([]string{
		"update", "site", "example.com", "admin",
		"-u", "admin-user",
		"-m", "admin@example.com",
		"-n", "@" + notePath,
		"--append-note", "Room 42",
		"-c", "AAAA-1111,BBBB-2222",
		"--add-recovery", "CCCC-3333",
		"-t", "JBSWY3DPEHPK3PXP",
	}); err != nil {
		t.Fatalf("update site failed: %v", err)
	}

	// 6. Pull individual fields directly via root flags (-u, -m, -n, -c, -t) and multi-pull (-u -m).
	aU, _, _, copiedU, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aU.Run([]string{"example.com", "admin", "-u"}); err != nil || *copiedU != "admin-user" {
		t.Fatalf("-u failed: copied=%q err=%v", *copiedU, err)
	}

	aM, outM, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aM.Run([]string{"example.com", "admin", "-m", "-p"}); err != nil || strings.TrimSpace(outM.String()) != "admin@example.com" {
		t.Fatalf("-m -p failed: out=%q err=%v", outM.String(), err)
	}

	aMulti, outMulti, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aMulti.Run([]string{"example.com", "admin", "-u", "-m"}); err != nil {
		t.Fatalf("-u -m failed: %v", err)
	}
	if !strings.Contains(outMulti.String(), "Username: admin-user") || !strings.Contains(outMulti.String(), "Email: admin@example.com") {
		t.Fatalf("unexpected multi-pull output:\n%s", outMulti.String())
	}

	aT, outT, errT, copiedT, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aT.Run([]string{"example.com", "admin", "-t"}); err != nil {
		t.Fatalf("-t failed: %v", err)
	}
	if len(*copiedT) != 6 || outT.Len() != 0 || !strings.Contains(errT.String(), "valid ") {
		t.Fatalf("unexpected -t output: copied=%q out=%q err=%q", *copiedT, outT.String(), errT.String())
	}

	// --info shows metadata without leaking live TOTP code.
	aInfo, outInfo, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aInfo.Run([]string{"example.com", "admin", "--info"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outInfo.String(), "TOTP: configured") || strings.Contains(outInfo.String(), "valid ") {
		t.Fatalf("unexpected --info output:\n%s", outInfo.String())
	}

	// 7. Save legacy password: declining confirmation returns NoticeError; confirming stores it.
	aDecline, _, _, _, pDecline := newTestApp(t, storePath, "hunter2-master", tExpired)
	pDecline.confirm = false
	pDecline.savedPW = "LegacyPass!99"
	errDecline := aDecline.Run([]string{"update", "site", "example.com", "admin", "--save-password"})
	var notice *NoticeError
	if !errors.As(errDecline, &notice) {
		t.Fatalf("expected NoticeError when declining --save-password, got %v", errDecline)
	}

	aSave, _, errSave, _, pSave := newTestApp(t, storePath, "hunter2-master", tExpired)
	pSave.confirm = true
	pSave.savedPW = "LegacyPass!99"
	if err := aSave.Run([]string{"update", "site", "example.com", "admin", "--save-password"}); err != nil {
		t.Fatalf("--save-password failed: %v", err)
	}
	if !strings.Contains(errSave.String(), "Not recommended") {
		t.Fatalf("expected concise warning on stderr when saving password, got %q", errSave.String())
	}

	aPullSaved, outSaved, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aPullSaved.Run([]string{"example.com", "admin", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outSaved.String()) != "LegacyPass!99" {
		t.Fatalf("expected saved password LegacyPass!99, got %q", strings.TrimSpace(outSaved.String()))
	}

	// Rotating wipes saved password and generates a derived password.
	aRot, outRot, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aRot.Run([]string{"example.com", "admin", "--rotate", "-p"}); err != nil {
		t.Fatal(err)
	}
	pwRotated := strings.TrimSpace(outRot.String())
	if pwRotated == "LegacyPass!99" || pwRotated == pwAdmin || len(pwRotated) != 12 {
		t.Fatalf("expected fresh 12-char derived password after rotate, got %q", pwRotated)
	}

	// 8. Site-first profile discovery: add second profile "studio2" under example.com,
	// then run `vp example.com` interactively without profile -> prompts for profile!
	aStudio2, _, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aStudio2.Run([]string{"create", "site", "example.com", "studio2", "-u", "studio2-user"}); err != nil {
		t.Fatalf("create second profile failed: %v", err)
	}

	aPick, outPick, _, _, pPick := newTestApp(t, storePath, "hunter2-master", tExpired)
	pPick.interactive = true
	pPick.selectChoice = "studio2"
	if err := aPick.Run([]string{"example.com", "-u", "-p"}); err != nil {
		t.Fatalf("site-first profile pick failed: %v", err)
	}
	if strings.TrimSpace(outPick.String()) != "studio2-user" {
		t.Fatalf("expected studio2-user, got %q", outPick.String())
	}
	if len(pPick.selectCalls) != 1 || !strings.Contains(pPick.selectCalls[0], "Multiple profiles exist for example.com") {
		t.Fatalf("expected multi-profile prompt, got calls: %v", pPick.selectCalls)
	}

	// 9. Deleting profile site reverts to pure stateless pwAdmin.
	aDel, _, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aDel.Run([]string{"rm", "site", "example.com", "admin"}); err != nil {
		t.Fatal(err)
	}
	aStatelessAgain, outAgain, _, _, _ := newTestApp(t, storePath, "hunter2-master", tExpired)
	if err := aStatelessAgain.Run([]string{"example.com", "admin", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outAgain.String()) != pwAdmin {
		t.Fatalf("after deleting site, expected stateless %q, got %q", pwAdmin, strings.TrimSpace(outAgain.String()))
	}

	// 10. Esc exit in interactive root menu returns nil cleanly.
	aEsc, _, _, _, pEsc := newTestApp(t, storePath, "hunter2-master", tExpired)
	pEsc.rootErr = ui.ErrExit
	if err := aEsc.Run(nil); err != nil {
		t.Fatalf("expected clean exit on ui.ErrExit, got %v", err)
	}
}

func TestRulesetLifecycleAndExportImport(t *testing.T) {
	dir := t.TempDir()
	storeA := filepath.Join(dir, "storeA")
	storeB := filepath.Join(dir, "storeB")
	expFile := filepath.Join(dir, "backup")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	a1, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a1.Run([]string{
		"create", "ruleset", "bank",
		"-l", "16", "-c", "alnum",
		"-a", "2:upper", "-a", "2:numeric",
		"-s", "2",
	}); err != nil {
		t.Fatalf("create ruleset failed: %v", err)
	}

	a2, out2, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a2.Run([]string{"ls", "rulesets"}); err != nil || !strings.Contains(out2.String(), "bank") {
		t.Fatalf("ls rulesets failed: out=%q err=%v", out2.String(), err)
	}

	a3, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a3.Run([]string{"create", "site", "mybank.example.com", "-r", "bank", "-n", "checking"}); err != nil {
		t.Fatalf("create site failed: %v", err)
	}

	a4, out4, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a4.Run([]string{"mybank.example.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	bankPW := strings.TrimSpace(out4.String())
	if len(bankPW) != 16 {
		t.Fatalf("expected 16-char bank password, got len=%d (%q)", len(bankPW), bankPW)
	}

	a5, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a5.Run([]string{"export", "-o", expFile}); err != nil {
		t.Fatalf("export failed: %v", err)
	}
	b1, _, _, _, _ := newTestApp(t, storeB, "master", now)
	if err := b1.Run([]string{"import", expFile}); err != nil {
		t.Fatalf("import into B failed: %v", err)
	}

	b2, outB2, _, _, _ := newTestApp(t, storeB, "master", now)
	if err := b2.Run([]string{"mybank.example.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(outB2.String()) != bankPW {
		t.Fatalf("device B derived %q, want %q", strings.TrimSpace(outB2.String()), bankPW)
	}

	a6, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a6.Run([]string{"delete", "ruleset", "bank"}); err == nil {
		t.Fatalf("expected delete ruleset to abort while referenced")
	}

	a7, _, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a7.Run([]string{"rm", "ruleset", "bank", "--force"}); err != nil {
		t.Fatalf("rm ruleset --force failed: %v", err)
	}
	a8, out8, _, _, _ := newTestApp(t, storeA, "master", now)
	if err := a8.Run([]string{"mybank.example.com", "-p"}); err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(out8.String())) != 12 {
		t.Fatalf("expected reverted 12-char default password, got %q", strings.TrimSpace(out8.String()))
	}
}

func TestMessageFormattingAndExitCodes(t *testing.T) {
	var buf bytes.Buffer
	code := PrintError(&buf, noticef("no custom rulesets found"))
	if code != 0 {
		t.Fatalf("expected exit 0 for NoticeError, got %d", code)
	}
	if strings.Contains(buf.String(), "error:") || !strings.Contains(buf.String(), "No custom rulesets found.") {
		t.Fatalf("unexpected formatted notice: %q", buf.String())
	}

	buf.Reset()
	code = PrintError(&buf, errors.New("corrupt store file"))
	if code != 1 {
		t.Fatalf("expected exit 1 for true error, got %d", code)
	}
	if strings.Contains(buf.String(), "error:") || !strings.Contains(buf.String(), "Corrupt store file.") {
		t.Fatalf("unexpected formatted error: %q", buf.String())
	}
}
