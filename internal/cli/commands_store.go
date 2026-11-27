package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/spf13/pflag"
)

func openInSystemExplorer(targetPath string) error {
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		return exec.Command("explorer.exe", "/select,"+abs).Start()
	case "darwin":
		return exec.Command("open", "-R", abs).Start()
	default:
		return exec.Command("xdg-open", filepath.Dir(abs)).Start()
	}
}

func (a *App) cmdStore(args []string) error {
	fs := pflag.NewFlagSet("store", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp store",
		"Open the local store location in the system file explorer.",
		nil,
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	p, err := a.storePath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return noticef("no local store exists yet at %s", p)
		}
		return err
	}

	opener := a.OpenInExplorer
	if opener == nil {
		opener = openInSystemExplorer
	}
	if err := opener(p); err != nil {
		return fmt.Errorf("open store in file explorer: %w", err)
	}
	fmt.Fprintf(a.Stdout, "Opened %s in file explorer.\n", p)
	return nil
}
