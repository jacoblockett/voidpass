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

	licenseBytes, err := os.ReadFile("LICENSE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Read LICENSE: %v\n", err)
		os.Exit(1)
	}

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

		if t.format == "zip" {
			err = writeZip(archivePath, t.binName, binPath, licenseBytes)
		} else {
			err = writeTarGz(archivePath, t.binName, binPath, licenseBytes)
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

	for _, script := range []struct {
		src      string
		dst      string
		forceLF  bool
	}{
		{src: filepath.Join("scripts", "install.sh"), dst: filepath.Join(outDir, "install.sh"), forceLF: true},
		{src: filepath.Join("scripts", "install.ps1"), dst: filepath.Join(outDir, "install.ps1"), forceLF: false},
	} {
		data, err := os.ReadFile(script.src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Read %s: %v\n", script.src, err)
			os.Exit(1)
		}
		if script.forceLF {
			data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		}
		if err := os.WriteFile(script.dst, data, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "Write %s: %v\n", script.dst, err)
			os.Exit(1)
		}
		assetPaths = append(assetPaths, filepath.ToSlash(script.dst))
	}

	fmt.Printf("\nBuilt VoidPass %s release artifacts in %s:\n", tag, filepath.ToSlash(outDir))
	for _, line := range checksumLines {
		fmt.Println(" ", line)
	}
	fmt.Println("  install.sh")
	fmt.Println("  install.ps1")
	fmt.Printf("\nPublish to GitHub with:\n  gh release create %s %s --title \"VoidPass %s\" --generate-notes\n",
		tag, strings.Join(assetPaths, " "), tag)
}

func writeZip(archivePath, binName, binPath string, licenseBytes []byte) error {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer out.Close()

	zw := zip.NewWriter(out)

	binData, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}
	if err := addZipEntry(zw, binName, binData); err != nil {
		return err
	}
	if err := addZipEntry(zw, "LICENSE", licenseBytes); err != nil {
		return err
	}
	return zw.Close()
}

func addZipEntry(zw *zip.Writer, name string, data []byte) error {
	hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func writeTarGz(archivePath, binName, binPath string, licenseBytes []byte) error {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer out.Close()

	gw := gzip.NewWriter(out)
	tw := tar.NewWriter(gw)

	binData, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}
	if err := addTarEntry(tw, binName, binData, 0o755); err != nil {
		return err
	}
	if err := addTarEntry(tw, "LICENSE", licenseBytes, 0o644); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gw.Close()
}

func addTarEntry(tw *tar.Writer, name string, data []byte, mode int64) error {
	hdr := &tar.Header{
		Name: name,
		Mode: mode,
		Size: int64(len(data)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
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
