package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveOutputPathAndAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// Empty path defaults to CWD/voidpass-export.
	gotDefault, err := resolveOutputPath("", "voidpass-export", "")
	if err != nil {
		t.Fatalf("resolveOutputPath default failed: %v", err)
	}
	wantDefault := filepath.Join(dir, "voidpass-export")
	if !samePath(gotDefault, wantDefault, runtime.GOOS) {
		t.Fatalf("default path = %q, want %q", gotDefault, wantDefault)
	}

	// Relative nested nonexistent directory path is resolved and auto-created on write.
	nested, err := resolveOutputPath(filepath.Join("nested", "sub", "mybackup"), "voidpass-export", "")
	if err != nil {
		t.Fatalf("resolveOutputPath nested failed: %v", err)
	}
	if err := writeFileAtomic(nested, []byte("hello-vp")); err != nil {
		t.Fatalf("writeFileAtomic nested failed: %v", err)
	}
	data, err := os.ReadFile(nested)
	if err != nil || string(data) != "hello-vp" {
		t.Fatalf("read back nested export failed: data=%q err=%v", string(data), err)
	}

	// Existing directory target places defaultName inside it.
	subDir := filepath.Join(dir, "existingdir")
	_ = os.MkdirAll(subDir, 0o700)
	gotDir, err := resolveOutputPath(subDir, "voidpass-export", "")
	if err != nil || !samePath(gotDir, filepath.Join(subDir, "voidpass-export"), runtime.GOOS) {
		t.Fatalf("dir target = %q err=%v", gotDir, err)
	}

	// Overwriting the active store path is rejected.
	activeStore := filepath.Join(dir, "store")
	if _, err := resolveOutputPath(activeStore, "voidpass-export", activeStore); err == nil {
		t.Fatalf("expected error when export overwrites active store")
	}
}

func TestValidatePathForOS(t *testing.T) {
	for _, badWin := range []string{
		`C:\`,
		`C:\Windows\System32\evil`,
		`C:\tmp\CON`,
		`C:\tmp\nul.txt`,
		`C:\tmp\COM1\backup`,
		`C:\tmp\bad<name`,
		`C:\tmp\bad?name`,
		`C:\tmp\trailingdot.`,
		`C:\tmp\trailingspace `,
	} {
		if err := validatePathForOS(badWin, "windows"); err == nil {
			t.Fatalf("expected Windows path %q to be rejected", badWin)
		}
	}

	if err := validatePathForOS(`C:\Users\alice\backups\vp-export`, "windows"); err != nil {
		t.Fatalf("expected valid Windows path to pass: %v", err)
	}

	for _, badUnix := range []string{"/", "/proc/1/mem", "/sys/kernel/foo", "/dev/null"} {
		if err := validatePathForOS(badUnix, "linux"); err == nil {
			t.Fatalf("expected Unix path %q to be rejected", badUnix)
		}
	}
	if err := validatePathForOS("/home/alice/backups/vp-export", "linux"); err != nil {
		t.Fatalf("expected valid Unix path to pass: %v", err)
	}
}
