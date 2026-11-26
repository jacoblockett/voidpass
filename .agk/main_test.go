package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func execCLI(t *testing.T, db string, args ...string) string {
	t.Helper()
	var buf bytes.Buffer
	full := append([]string{"-db", db}, args...)
	if err := run(full, &buf); err != nil {
		t.Fatalf("run(%v) failed: %v", args, err)
	}
	return buf.String()
}

func TestCRUDAndTraversal(t *testing.T) {
	db := filepath.Join(t.TempDir(), "graph.json")

	execCLI(t, db, "add", "-id", "crypto", "-title", "Crypto", "-body", "Argon2id and HKDF.", "-kw", "argon2id,hkdf")
	execCLI(t, db, "add", "-id", "storage", "-title", "Storage", "-body", "Blind index and chaff.", "-kw", "chaff,blind-index", "-links", "uses:crypto")
	execCLI(t, db, "add", "-id", "export", "-title", "Export", "-body", "Blind merge by lookup_id.", "-kw", "export,merge")
	execCLI(t, db, "link", "export", "depends_on", "storage")

	// Query by keyword with depth traversal
	out := execCLI(t, db, "query", "argon2id", "-depth", "2")
	for _, want := range []string{"crypto", "storage", "export"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in query traversal output:\n%s", want, out)
		}
	}

	// Traverse starting from keyword
	tout := execCLI(t, db, "traverse", "chaff", "-depth", "1")
	if !strings.Contains(tout, "storage") || !strings.Contains(tout, "crypto") || !strings.Contains(tout, "export") {
		t.Fatalf("unexpected traverse output:\n%s", tout)
	}

	// Update keywords and body
	execCLI(t, db, "update", "crypto", "-add-kw", "xchacha20", "-rm-kw", "hkdf", "-body", "Argon2id + XChaCha20.")
	gout := execCLI(t, db, "get", "crypto")
	if !strings.Contains(gout, "xchacha20") || strings.Contains(gout, "hkdf") || !strings.Contains(gout, "XChaCha20") {
		t.Fatalf("unexpected get output after update:\n%s", gout)
	}

	// Unlink and delete
	execCLI(t, db, "unlink", "export", "depends_on", "storage")
	dout := execCLI(t, db, "delete", "storage")
	if !strings.Contains(dout, "1 edges removed") {
		t.Fatalf("expected 1 incident edge removed, got: %s", dout)
	}

	lout := execCLI(t, db, "list")
	if strings.Contains(lout, "storage") || !strings.Contains(lout, "crypto") {
		t.Fatalf("unexpected list output:\n%s", lout)
	}
}
