//go:build ignore

// Cross-platform local release builder for VoidPass.
// Usage: go run ./scripts/release.go <version>
// Example: go run ./scripts/release.go 1.0.0
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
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
	goos    string
	goarch  string
	binName string
	format  string
}

type archiveEntry struct {
	name string
	data []byte
	mode int64
}

var targets = []target{
	{goos: "windows", goarch: "amd64", binName: "vp.exe", format: "zip"},
	{goos: "windows", goarch: "arm64", binName: "vp.exe", format: "zip"},
	{goos: "darwin", goarch: "amd64", binName: "vp", format: "tar.gz"},
	{goos: "darwin", goarch: "arm64", binName: "vp", format: "tar.gz"},
	{goos: "linux", goarch: "amd64", binName: "vp", format: "tar.gz"},
	{goos: "linux", goarch: "arm64", binName: "vp", format: "tar.gz"},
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

	stageDir, err := os.MkdirTemp("", "vp-release-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Create temp dir: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(stageDir)

	licenseBytes := mustReadFile("LICENSE")
	instructionsBytes := mustReadFile("INSTALLATION_INSTRUCTIONS.md")
	installBatBytes := normalizeCRLF(mustReadFile(filepath.Join("scripts", "install.bat")))
	installShBytes := bytes.ReplaceAll(mustReadFile(filepath.Join("scripts", "install.sh")), []byte("\r\n"), []byte("\n"))

	ldflags := fmt.Sprintf("-s -w -X github.com/jacoblockett/voidpass/internal/cli.Version=%s", ver)
	var checksumLines []string
	var assetPaths []string

	for _, t := range targets {
		archiveName := fmt.Sprintf("vp_%s_%s_%s.%s", ver, t.goos, t.goarch, t.format)
		archivePath := filepath.Join(outDir, archiveName)
		binPath := filepath.Join(stageDir, fmt.Sprintf("%s-%s-%s", t.goos, t.goarch, t.binName))

		fmt.Printf("Building %s...\n", archiveName)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", binPath, "./cmd/vp")
		cmd.Env = append(os.Environ(),
			"CGO_ENABLED=0",
			"GOOS="+t.goos,
			"GOARCH="+t.goarch,
		)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "Build %s failed: %v\n", archiveName, err)
			os.Exit(1)
		}

		binData := mustReadFile(binPath)
		if t.format == "zip" {
			err = writeZip(archivePath, []archiveEntry{
				{name: t.binName, data: binData},
				{name: "install.bat", data: installBatBytes},
				{name: "INSTALLATION_INSTRUCTIONS.md", data: instructionsBytes},
				{name: "LICENSE", data: licenseBytes},
			})
		} else {
			err = writeTarGz(archivePath, []archiveEntry{
				{name: t.binName, data: binData, mode: 0o755},
				{name: "install.sh", data: installShBytes, mode: 0o755},
				{name: "INSTALLATION_INSTRUCTIONS.md", data: instructionsBytes, mode: 0o644},
				{name: "LICENSE", data: licenseBytes, mode: 0o644},
			})
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Package %s failed: %v\n", archiveName, err)
			os.Exit(1)
		}

		sum, err := sha256File(archivePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Hash %s failed: %v\n", archiveName, err)
			os.Exit(1)
		}
		checksumLines = append(checksumLines, fmt.Sprintf("%s  %s", sum, archiveName))
		assetPaths = append(assetPaths, filepath.ToSlash(archivePath))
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

func mustReadFile(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Read %s: %v\n", path, err)
		os.Exit(1)
	}
	return data
}

func normalizeCRLF(data []byte) []byte {
	lf := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))
}

func writeZip(archivePath string, entries []archiveEntry) error {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer out.Close()

	zw := zip.NewWriter(out)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if _, err := w.Write(e.data); err != nil {
			return err
		}
	}
	return zw.Close()
}

func writeTarGz(archivePath string, entries []archiveEntry) error {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer out.Close()

	gw := gzip.NewWriter(out)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name: e.name,
			Mode: e.mode,
			Size: int64(len(e.data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(e.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gw.Close()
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
