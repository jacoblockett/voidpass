package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var windowsReservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

func expandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if len(p) <= 2 {
		return home, nil
	}
	return filepath.Join(home, p[2:]), nil
}

// hasFileExtension reports whether base has a non-empty file extension
// (excluding dotfiles like ".backups" or trailing dots like "foo.").
func hasFileExtension(base string) bool {
	if base == "" || base == "." || base == ".." {
		return false
	}
	dot := strings.LastIndexByte(base, '.')
	return dot > 0 && dot < len(base)-1
}

// resolveOutputPath validates rawPath (supporting relative paths, leading ~,
// and automatic parent directory creation), rejects invalid OS filenames and
// off-limits system paths, and returns the clean target file path.
// When rawPath is empty, defaultName is placed directly in the current working
// directory. Any non-empty path without a file extension is treated as a
// directory containing defaultName.
func resolveOutputPath(rawPath, defaultName, protectedStorePath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("invalid output path %q", rawPath)
	}

	if p == "" {
		abs, err := filepath.Abs(defaultName)
		if err != nil {
			return "", fmt.Errorf("resolve output path: %w", err)
		}
		return finalizeOutputPath(abs, protectedStorePath)
	}

	var err error
	p, err = expandHome(p)
	if err != nil {
		return "", err
	}

	trailingSep := strings.HasSuffix(p, "/") || strings.HasSuffix(p, `\`)
	cleaned := filepath.Clean(p)
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid output path %q: %w", rawPath, err)
	}

	isDirTarget := trailingSep || !hasFileExtension(filepath.Base(abs))
	if !isDirTarget {
		if info, err := os.Stat(abs); err == nil && info.IsDir() {
			isDirTarget = true
		}
	}
	if isDirTarget {
		abs = filepath.Join(abs, defaultName)
	}

	return finalizeOutputPath(abs, protectedStorePath)
}

func finalizeOutputPath(abs, protectedStorePath string) (string, error) {
	if err := validatePathForOS(abs, runtime.GOOS); err != nil {
		return "", err
	}
	if protectedStorePath != "" {
		if storeAbs, err := filepath.Abs(protectedStorePath); err == nil {
			if samePath(abs, storeAbs, runtime.GOOS) {
				return "", fmt.Errorf("export path cannot overwrite the active store at %s", storeAbs)
			}
		}
	}
	return abs, nil
}

func validatePathForOS(absPath, goos string) error {
	if absPath == "" || strings.ContainsRune(absPath, 0) {
		return fmt.Errorf("invalid file path")
	}

	if goos == "windows" {
		vol := filepath.VolumeName(absPath)
		rest := strings.TrimPrefix(absPath, vol)
		trimmed := strings.TrimLeft(rest, `\/`)
		if trimmed == "" {
			return fmt.Errorf("invalid file path %q: cannot write directly to volume root", absPath)
		}

		lower := strings.ToLower(filepath.Clean(absPath))
		sysRoot := strings.ToLower(os.Getenv("SystemRoot"))
		if sysRoot == "" {
			sysRoot = `c:\windows`
		}
		if lower == sysRoot || strings.HasPrefix(lower, sysRoot+`\`) {
			return fmt.Errorf("refusing to write inside system directory %q", absPath)
		}

		parts := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '\\' || r == '/' })
		for _, seg := range parts {
			if seg == "." || seg == ".." {
				continue
			}
			if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
				return fmt.Errorf("invalid path segment %q: cannot end with a space or period", seg)
			}
			for _, r := range seg {
				if r < 0x20 || strings.ContainsRune(`<>:"|?*`, r) {
					return fmt.Errorf("invalid character %q in path segment %q", r, seg)
				}
			}
			base := seg
			if dot := strings.IndexByte(base, '.'); dot >= 0 {
				base = base[:dot]
			}
			if windowsReservedNames[strings.ToUpper(base)] {
				return fmt.Errorf("invalid reserved Windows filename %q", seg)
			}
		}
		return nil
	}

	if absPath == "/" {
		return fmt.Errorf("invalid file path %q", absPath)
	}
	for _, blocked := range []string{"/proc", "/sys", "/dev"} {
		if absPath == blocked || strings.HasPrefix(absPath, blocked+"/") {
			return fmt.Errorf("refusing to write inside system directory %q", absPath)
		}
	}
	return nil
}

func samePath(a, b, goos string) bool {
	if goos == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// checkParentNotBlocked verifies no existing regular file blocks creation of dir.
func checkParentNotBlocked(dir string) error {
	for cur := filepath.Clean(dir); ; cur = filepath.Dir(cur) {
		if info, err := os.Stat(cur); err == nil {
			if !info.IsDir() {
				return fmt.Errorf("cannot create directory %q: a file already exists at %q", dir, cur)
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
	}
	return nil
}

// ensureParentDir creates dir and any missing parents, returning a clear error
// if an existing regular file blocks directory creation.
func ensureParentDir(dir string) error {
	if err := checkParentNotBlocked(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %q: %w", dir, err)
	}
	return nil
}

// writeFileAtomic creates missing parent directories and writes data via a
// temporary file + rename so partial exports are never left behind.
func writeFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := ensureParentDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vp-export-*")
	if err != nil {
		return fmt.Errorf("write export file: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write export file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write export file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write export file: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("write export file: %w", err)
	}
	committed = true
	return nil
}
