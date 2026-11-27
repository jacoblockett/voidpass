package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/spf13/pflag"
)

func (a *App) cmdExport(args []string) error {
	fs := pflag.NewFlagSet("export", pflag.ContinueOnError)
	a.configureFlagSet(
		fs,
		"vp export [directory]",
		"Export your local store to a portable binary file (vpstore).",
		[]argDoc{
			{Name: "directory", Desc: "Optional output directory or file path (defaults to current directory)."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return fmt.Errorf("expected at most one output directory")
	}

	outPath := ""
	if fs.NArg() == 1 {
		outPath = fs.Arg(0)
	}

	st, storePath, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists {
		return noticef("no local store found to export")
	}

	targetPath, err := resolveOutputPath(outPath, "vpstore", storePath)
	if err != nil {
		return err
	}

	data, err := st.ExportFull(nil)
	if err != nil {
		return err
	}

	if err := writeFileAtomic(targetPath, data); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "Exported store to %s.\n", targetPath)
	return nil
}

func (a *App) cmdImport(args []string) error {
	fs := pflag.NewFlagSet("import", pflag.ContinueOnError)

	var overwrite bool
	fs.BoolVar(&overwrite, "overwrite", false, "force incoming rows and rulesets to win conflicts")
	a.configureFlagSet(
		fs,
		"vp import <file> [--overwrite]",
		"Import and merge a VoidPass export file into your local store.",
		[]argDoc{
			{Name: "file", Desc: "Path to the VoidPass export file to import."},
		},
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	var inFile string
	if fs.NArg() >= 1 {
		inFile = strings.TrimSpace(fs.Arg(0))
	} else {
		a.setBackEnabled(a.backDepth > 0)
		var err error
		inFile, err = a.Prompter.Input("Which export file would you like to import?", func(s string) error {
			t := strings.TrimSpace(s)
			if t == "" {
				return fmt.Errorf("enter an export file path")
			}
			expanded, err := expandHome(t)
			if err != nil {
				return err
			}
			info, err := os.Stat(expanded)
			if err != nil {
				return fmt.Errorf("file %q not found", t)
			}
			if info.IsDir() {
				return fmt.Errorf("%q is a directory, not an export file", t)
			}
			raw, err := os.ReadFile(expanded)
			if err != nil {
				return fmt.Errorf("cannot read %q: %v", t, err)
			}
			if _, err := store.Decode(raw); err != nil {
				return fmt.Errorf("%q is not a valid VoidPass export file", t)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	inFile, err := expandHome(inFile)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(inFile)
	if err != nil {
		return fmt.Errorf("read import file: %w", err)
	}
	incoming, err := store.Decode(raw)
	if err != nil {
		return fmt.Errorf("decode import file: %w", err)
	}

	st, storePath, existed, err := a.loadOrInitStore()
	if err != nil {
		return err
	}

	onConflict := func(name string, _, _ ruleset.Ruleset) (bool, error) {
		return a.Prompter.Confirm(
			fmt.Sprintf("Ruleset %q differs between your local store and the import. Overwrite local?", name),
			"Choose No to keep your local ruleset definition.",
		)
	}

	adoptHeader := !existed
	if adoptHeader && (incoming.Header.Flags&store.FlagRulesetsOnly) == 0 {
		st.Rows = nil
	}

	if _, err := st.Import(incoming, adoptHeader, overwrite, onConflict); err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}

	fmt.Fprintln(a.Stdout, "Done.")
	return nil
}
