package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/spf13/pflag"
)

func (a *App) cmdExport(args []string) error {
	fs := pflag.NewFlagSet("export", pflag.ContinueOnError)

	var (
		outFile      string
		rulesetsOnly bool
	)
	fs.StringVarP(&outFile, "out", "o", "", "output file path (defaults to ./voidpass-export)")
	fs.BoolVar(&rulesetsOnly, "rulesets-only", false, "export only named ruleset definitions")
	a.configureFlagSet(
		fs,
		"vp export [address...] [-o <file>] [--rulesets-only]",
		"Export your local store, selected site profiles, or rulesets to a portable binary file.",
		[]argDoc{
			{Name: "address...", Desc: "Optional site addresses to selectively export (defaults to full store)."},
		},
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	st, storePath, exists, err := a.loadStoreIfExists()
	if err != nil {
		return err
	}
	if !exists {
		return noticef("no local store found to export")
	}

	defaultName := "voidpass-export"
	if rulesetsOnly {
		defaultName = "voidpass-rulesets"
	}
	targetPath, err := resolveOutputPath(outFile, defaultName, storePath)
	if err != nil {
		return err
	}

	var data []byte
	addresses := fs.Args()
	switch {
	case rulesetsOnly:
		data, err = st.ExportRulesetsOnly()
		if err != nil {
			return err
		}
	case len(addresses) > 0:
		a.setBackEnabled(a.backDepth > 0)
		masterPW, err := a.Prompter.MasterPassword("Enter your master password:")
		if err != nil {
			return err
		}
		keys, err := crypto.DeriveStoreKeys(masterPW, st.Header.GlobalSalt[:], st.Header.Argon2)
		if err != nil {
			return err
		}
		var lids [][crypto.LookupIDSize]byte
		for _, raw := range addresses {
			norm, err := normalize.Address(raw)
			if err != nil {
				return err
			}
			// Include all profiles stored under this site via encrypted SiteTag.
			matches := st.FindSitesByAddress(keys, norm)
			for _, m := range matches {
				lids = append(lids, m.Row.LookupID)
			}
		}
		if len(lids) == 0 {
			return noticef("none of the requested sites were found in the local store")
		}
		var found int
		data, found, err = st.ExportSelective(lids, 64)
		if err != nil {
			return err
		}
		if found == 0 {
			return noticef("none of the requested sites were found in the local store")
		}
	default:
		data, err = st.ExportFull(nil)
		if err != nil {
			return err
		}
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
		inFile, err = a.Prompter.Input("Which export file would you like to import?", true)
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

	res, err := st.Import(incoming, adoptHeader, overwrite, onConflict)
	if err != nil {
		return err
	}
	if err := st.Save(storePath); err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Import complete: +%d rows added, %d updated, %d kept local; +%d rulesets added, %d updated, %d skipped.\n",
		res.RowsAdded, res.RowsUpdated, res.RowsKeptLocal,
		res.RulesetsAdded, res.RulesetsUpdated, res.RulesetsSkipped)
	return nil
}
