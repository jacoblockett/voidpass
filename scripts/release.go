//go:build ignore

// Cross-platform local release builder for VoidPass.
// Usage: go run ./scripts/release.go <version>
// Example: go run ./scripts/release.go 1.0.0
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

type target struct {
	goos   string
	goarch string
	ext    string
}

var targets = []target{
	{goos: "windows", goarch: "amd64", ext: ".exe"},
	{goos: "windows", goarch: "arm64", ext: ".exe"},
	{goos: "darwin", goarch: "amd64"},
	{goos: "darwin", goarch: "arm64"},
	{goos: "linux", goarch: "amd64"},
	{goos: "linux", goarch: "arm64"},
}

var semverRe = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: go run ./scripts/release.go <version>  (e.g. 1.0.0)")
		os.Exit(1)
	}

	ver := strings.TrimPrefix(strings.TrimSpace(os.Args[1]), "v")
	if !semverRe.MatchString(ver) {
		fmt.Fprintf(os.Stderr, "Invalid version %q (expected semver like 1.0.0).\n", os.Args[1])
		os.Exit(1)
	}
	tag := "v" + ver

	fmt.Println("Running test suite...")
	testCmd := exec.Command("go", "test", "./...")
	testCmd.Stdout = os.Stdout
	testCmd.Stderr = os.Stderr
	if err := testCmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "Tests failed: %v\n", err)
		os.Exit(1)
	}

	outDir := filepath.Join("dist", tag)
	if err := os.RemoveAll(outDir); err != nil {
		fmt.Fprintf(os.Stderr, "Clean %s: %v\n", outDir, err)
		os.Exit(1)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "Create %s: %v\n", outDir, err)
		os.Exit(1)
	}

	ldflags := fmt.Sprintf("-s -w -X github.com/jacoblockett/voidpass/internal/cli.Version=%s", ver)
	var checksumLines []string
	var assetPaths []string

	for _, t := range targets {
		name := fmt.Sprintf("vp-%s-%s%s", t.goos, t.goarch, t.ext)
		outPath := filepath.Join(outDir, name)
		fmt.Printf("Building %s...\n", name)

		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", outPath, "./cmd/vp")
		cmd.Env = append(os.Environ(),
			"CGO_ENABLED=0",
			"GOOS="+t.goos,
			"GOARCH="+t.goarch,
		)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "Build %s failed: %v\n", name, err)
			os.Exit(1)
		}

		sum, err := sha256File(outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Hash %s failed: %v\n", name, err)
			os.Exit(1)
		}
		checksumLines = append(checksumLines, fmt.Sprintf("%s  %s", sum, name))
		assetPaths = append(assetPaths, filepath.ToSlash(outPath))
	}

	checksumPath := filepath.Join(outDir, "checksums.txt")
	if err := os.WriteFile(checksumPath, []byte(strings.Join(checksumLines, "\n")+"\n"), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "Write checksums.txt: %v\n", err)
		os.Exit(1)
	}
	assetPaths = append(assetPaths, filepath.ToSlash(checksumPath))

	fmt.Printf("\nBuilt VoidPass %s release artifacts in %s:\n", tag, filepath.ToSlash(outDir))
	for _, line := range checksumLines {
		fmt.Println(" ", line)
	}
	fmt.Printf("\nPublish to GitHub with:\n  gh release create %s %s --title \"VoidPass %s\" --generate-notes\n",
		tag, strings.Join(assetPaths, " "), tag)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
