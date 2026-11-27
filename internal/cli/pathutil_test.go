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

	// Empty path defaults directly to CWD/vpstore.
	gotDefault, err := resolveOutputPath("", "vpstore", "")
	if err != nil {
		t.Fatalf("resolveOutputPath default failed: %v", err)
	}
	wantDefault := filepath.Join(dir, "vpstore")
	if !samePath(gotDefault, wantDefault, runtime.GOOS) {
		t.Fatalf("default path = %q, want %q", gotDefault, wantDefault)
	}

	// Extensionless path is treated as a directory containing vpstore.
	nestedDirTarget, err := resolveOutputPath(filepath.Join("orange", "gray"), "vpstore", "")
	if err != nil {
		t.Fatalf("resolveOutputPath nested dir failed: %v", err)
	}
	wantNested := filepath.Join(dir, "orange", "gray", "vpstore")
	if !samePath(nestedDirTarget, wantNested, runtime.GOOS) {
		t.Fatalf("nested dir path = %q, want %q", nestedDirTarget, wantNested)
	}
	if err := writeFileAtomic(nestedDirTarget, []byte("hello-vp")); err != nil {
		t.Fatalf("writeFileAtomic nested failed: %v", err)
	}
	data, err := os.ReadFile(nestedDirTarget)
	if err != nil || string(data) != "hello-vp" {
		t.Fatalf("read back nested export failed: data=%q err=%v", string(data), err)
	}

	// Path with an extension is treated as a file path (auto-creating missing parents).
	extTarget, err := resolveOutputPath(filepath.Join("custom", "backup.vp"), "vpstore", "")
	if err != nil {
		t.Fatalf("resolveOutputPath ext file failed: %v", err)
	}
	wantExt := filepath.Join(dir, "custom", "backup.vp")
	if !samePath(extTarget, wantExt, runtime.GOOS) {
		t.Fatalf("ext file path = %q, want %q", extTarget, wantExt)
	}

	// Existing regular file blocking a parent directory returns a clear error.
	blockingFile := filepath.Join(dir, "blocker")
	_ = os.WriteFile(blockingFile, []byte("x"), 0o600)
	if err := writeFileAtomic(filepath.Join(blockingFile, "sub", "vpstore"), []byte("y")); err == nil {
		t.Fatalf("expected clear error when a file blocks parent directory creation")
	}

	// Overwriting the active store path is rejected.
	activeStore := filepath.Join(dir, "store.vp")
	if _, err := resolveOutputPath(activeStore, "vpstore", activeStore); err == nil {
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
