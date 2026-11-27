package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jacoblockett/voidpass/internal/clipboard"
	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/ui"
)

// App holds wired dependencies for running the VoidPass CLI cleanly in
// production and isolated end-to-end tests.
type App struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	Prompter        ui.Prompter
	CopyToClipboard func(string) error
	StorePath       string
	Argon2Params    crypto.Argon2Params
	InitialChaff    int
	Now             func() time.Time
}

// NewDefaultApp creates a production VoidPass CLI instance using ~/.voidpass/store.
func NewDefaultApp() *App {
	return &App{
		Stdin:           os.Stdin,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		Prompter:        ui.NewHuhPrompter(os.Stdin),
		CopyToClipboard: clipboard.Write,
		Argon2Params:    crypto.DefaultArgon2Params(),
		InitialChaff:    store.DefaultInitialChaff,
		Now:             time.Now,
	}
}

func (a *App) storePath() (string, error) {
	if a.StorePath != "" {
		return a.StorePath, nil
	}
	return store.DefaultPath()
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Run dispatches vp CLI arguments. Esc / Ctrl+C inside interactive prompts exits
// cleanly with nil error.
func (a *App) Run(args []string) error {
	err := a.runInternal(args)
	if errors.Is(err, ui.ErrExit) || errors.Is(err, ui.ErrBack) {
		return nil
	}
	return err
}

func (a *App) runInternal(args []string) error {
	// Extract optional global --store <path> flag anywhere before "--".
	var filtered []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			filtered = append(filtered, args[i:]...)
			break
		}
		if args[i] == "--store" {
			if i+1 >= len(args) {
				return errors.New("--store requires a file path")
			}
			a.StorePath = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--store=") {
			a.StorePath = strings.TrimPrefix(args[i], "--store=")
			continue
		}
		filtered = append(filtered, args[i])
	}
	args = filtered

	if len(args) == 0 {
		return a.runInteractiveHome()
	}

	switch args[0] {
	case "-h", "--help", "help":
		a.printHelp()
		return nil
	case "create":
		return a.dispatchVerbNoun("create", args[1:])
	case "get":
		return a.dispatchVerbNoun("get", args[1:])
	case "list", "ls":
		return a.dispatchList(args[1:])
	case "update":
		return a.dispatchVerbNoun("update", args[1:])
	case "delete", "rm":
		return a.dispatchVerbNoun("delete", args[1:])
	case "export":
		return a.cmdExport(args[1:])
	case "import":
		return a.cmdImport(args[1:])
	default:
		return a.cmdDerive(args)
	}
}

func (a *App) runInteractiveHome() error {
	for {
		action, err := a.Prompter.RootAction()
		if err != nil {
			if errors.Is(err, ui.ErrExit) {
				return nil
			}
			return err
		}

		switch action {
		case "derive":
			err = a.runInteractiveDerive(false)
		case "totp":
			err = a.runInteractiveDerive(true)
		case "site":
			err = a.runInteractiveSiteMenu()
		case "ruleset":
			err = a.runInteractiveRulesetMenu()
		case "store":
			err = a.runInteractiveStoreMenu()
		}

		if errors.Is(err, ui.ErrBack) {
			continue
		}
		if errors.Is(err, ui.ErrExit) {
			return nil
		}
		return err
	}
}

func (a *App) runInteractiveDerive(totpOnly bool) error {
	var rawAddr, profile string
	step := 0
	for {
		switch step {
		case 0:
			var err error
			rawAddr, err = a.Prompter.Address("Site address")
			if err != nil {
				return err
			}
			step = 1
		case 1:
			var err error
			profile, err = a.Prompter.Profile("Profile")
			if errors.Is(err, ui.ErrBack) {
				step = 0
				continue
			}
			if err != nil {
				return err
			}
			args := []string{rawAddr}
			if profile != "" {
				args = append(args, profile)
			}
			if totpOnly {
				args = append(args, "--totp")
			}
			err = a.cmdDerive(args)
			if errors.Is(err, ui.ErrBack) {
				step = 1
				continue
			}
			return err
		}
	}
}

func (a *App) runInteractiveSiteMenu() error {
	for {
		choice, err := a.Prompter.Select("Manage sites", []string{
			"Create site",
			"Inspect site",
			"Update site",
			"Delete site",
		})
		if err != nil {
			return err
		}
		switch choice {
		case "Create site":
			err = a.cmdCreateSite(nil)
		case "Inspect site":
			err = a.cmdGetSite(nil)
		case "Update site":
			err = a.cmdUpdateSite(nil)
		case "Delete site":
			err = a.cmdDeleteSite(nil)
		}
		if errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

func (a *App) runInteractiveRulesetMenu() error {
	for {
		choice, err := a.Prompter.Select("Manage rulesets", []string{
			"List rulesets",
			"View ruleset",
			"Create ruleset",
			"Update ruleset",
			"Delete ruleset",
		})
		if err != nil {
			return err
		}
		switch choice {
		case "List rulesets":
			err = a.cmdListRulesets(nil)
		case "View ruleset":
			err = a.cmdGetRuleset(nil)
		case "Create ruleset":
			err = a.cmdCreateRuleset(nil)
		case "Update ruleset":
			err = a.cmdUpdateRuleset(nil)
		case "Delete ruleset":
			err = a.cmdDeleteRuleset(nil)
		}
		if errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

func (a *App) runInteractiveStoreMenu() error {
	for {
		choice, err := a.Prompter.Select("Manage store", []string{
			"Export full store",
			"Export selected sites",
			"Export rulesets only",
			"Import store",
		})
		if err != nil {
			return err
		}
		switch choice {
		case "Export full store":
			out, pErr := a.Prompter.Input("Export destination file", "backup", true)
			if errors.Is(pErr, ui.ErrBack) {
				continue
			}
			if pErr != nil {
				return pErr
			}
			err = a.cmdExport([]string{"-o", out})
		case "Export selected sites":
			addrsRaw, pErr := a.Prompter.Input("Site addresses (comma-separated)", "example.com", true)
			if errors.Is(pErr, ui.ErrBack) {
				continue
			}
			if pErr != nil {
				return pErr
			}
			out, pErr := a.Prompter.Input("Export destination file", "subset", true)
			if errors.Is(pErr, ui.ErrBack) {
				continue
			}
			if pErr != nil {
				return pErr
			}
			var args []string
			for _, part := range strings.Split(addrsRaw, ",") {
				if p := strings.TrimSpace(part); p != "" {
					args = append(args, p)
				}
			}
			args = append(args, "-o", out)
			err = a.cmdExport(args)
		case "Export rulesets only":
			out, pErr := a.Prompter.Input("Export destination file", "rulesets", true)
			if errors.Is(pErr, ui.ErrBack) {
				continue
			}
			if pErr != nil {
				return pErr
			}
			err = a.cmdExport([]string{"--rulesets-only", "-o", out})
		case "Import store":
			err = a.cmdImport(nil)
		}
		if errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

func (a *App) dispatchVerbNoun(verb string, args []string) error {
	noun := ""
	rest := args
	if len(args) == 0 {
		var err error
		noun, err = a.Prompter.Select(fmt.Sprintf("%s what?", verb), []string{"site", "ruleset"})
		if err != nil {
			return err
		}
	} else {
		noun = strings.ToLower(args[0])
		rest = args[1:]
	}

	switch noun {
	case "ruleset", "rulesets":
		switch verb {
		case "create":
			return a.cmdCreateRuleset(rest)
		case "get":
			return a.cmdGetRuleset(rest)
		case "update":
			return a.cmdUpdateRuleset(rest)
		case "delete":
			return a.cmdDeleteRuleset(rest)
		}
	case "site", "sites":
		switch verb {
		case "create":
			return a.cmdCreateSite(rest)
		case "get":
			return a.cmdGetSite(rest)
		case "update":
			return a.cmdUpdateSite(rest)
		case "delete":
			return a.cmdDeleteSite(rest)
		}
	case "-h", "--help":
		a.printHelp()
		return nil
	default:
		return fmt.Errorf("unknown resource %q for %q (expected 'site' or 'ruleset')", noun, verb)
	}
	return nil
}

func (a *App) dispatchList(args []string) error {
	if len(args) == 0 {
		return a.cmdListRulesets(nil)
	}
	switch strings.ToLower(args[0]) {
	case "ruleset", "rulesets":
		return a.cmdListRulesets(args[1:])
	case "site", "sites":
		return errors.New("listing sites is intentionally unsupported: VoidPass never stores plaintext site addresses on disk")
	case "-h", "--help":
		a.printHelp()
		return nil
	default:
		return fmt.Errorf("unknown resource %q for 'list' (supported: rulesets)", args[0])
	}
}

// loadStoreIfExists returns (store, path, true, nil) if the store file exists, or
// (nil, path, false, nil) if it does not exist yet.
func (a *App) loadStoreIfExists() (*store.Store, string, bool, error) {
	p, err := a.storePath()
	if err != nil {
		return nil, "", false, err
	}
	st, err := store.Load(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, p, false, nil
	}
	if err != nil {
		return nil, p, false, err
	}
	return st, p, true, nil
}

// loadOrInitStore loads the existing store or initializes a new one in memory.
func (a *App) loadOrInitStore() (*store.Store, string, bool, error) {
	st, p, existed, err := a.loadStoreIfExists()
	if err != nil {
		return nil, p, false, err
	}
	if existed {
		return st, p, true, nil
	}
	st, err = store.New(a.Argon2Params, a.InitialChaff)
	if err != nil {
		return nil, p, false, err
	}
	return st, p, false, nil
}

func (a *App) printHelp() {
	fmt.Fprintln(a.Stdout, `VoidPass (vp) - semi-stateless CLI password manager

Usage:
  vp <address> [profile] [flags]
  vp <command> [args] [flags]

Master password is always requested via masked prompt (or piped via stdin).
Run bare vp or omit required arguments for interactive prompts.

Root Flags:
  -r, --ruleset <name>      Override ruleset for this derivation
      --rotate, --rot       Rotate salt (clears any saved password) and copy new password
  -e, --expires <duration>  Set rotation interval (14d, 6w, 2mo, 1y)
  -u, --username            Retrieve stored username
  -m, --email               Retrieve stored email
  -n, --note                Retrieve stored note
  -c, --recovery            Retrieve stored 2FA recovery codes
  -t, --totp                Generate live TOTP code instead of password
  -i, --info                Display all stored site metadata
  -p, --print               Print output to stdout
      --store <path>        Override store path (default ~/.voidpass/store)

Ruleset Commands:
  vp create ruleset <name> [-l N] [-c preset|chars] [-s N] [-a N:set]... [-x N:set]... [-b chars]
  vp get ruleset <name>
  vp list rulesets          (alias: ls)
  vp update ruleset <name> [constraint flags...] [--force]
  vp delete ruleset <name> [--force]  (alias: rm)

Site Commands:
  vp create site <address> [profile] [-r name] [-e dur] [-u user] [-m email] [-n text|@file] [-c codes] [-t totp] [--save-password]
  vp get site <address> [profile]
  vp update site <address> [profile] [site flags...] [--append-note] [--clear-*]
  vp delete site <address> [profile]  (alias: rm)

Portability:
  vp export [address...] [-o file] [--rulesets-only]
  vp import <file> [--overwrite]`)
}
