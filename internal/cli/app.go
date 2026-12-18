package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/jacoblockett/voidpass/internal/clipboard"
	"github.com/jacoblockett/voidpass/internal/crypto"
	"github.com/jacoblockett/voidpass/internal/store"
	"github.com/jacoblockett/voidpass/internal/ui"
	"github.com/spf13/pflag"
)

// Version is overridden at build time via -ldflags for release builds.
var Version = "dev"

var readBuildInfo = debug.ReadBuildInfo

// FormatVersion returns the human-readable VoidPass version string.
func FormatVersion() string {
	v := strings.TrimSpace(Version)
	if v == "" || v == "dev" {
		if info, ok := readBuildInfo(); ok && info != nil {
			if mv := strings.TrimSpace(info.Main.Version); mv != "" && mv != "(devel)" {
				v = mv
			}
		}
	}
	if v == "" || v == "dev" {
		return "VoidPass dev"
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	return "VoidPass " + v
}

// App holds wired dependencies for running the VoidPass CLI cleanly in
// production and isolated end-to-end tests.
type App struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	Prompter        ui.Prompter
	CopyToClipboard func(string) error
	OpenInExplorer  func(string) error
	StorePath       string
	Argon2Params    crypto.Argon2Params
	InitialChaff    int
	Now             func() time.Time
	backDepth       int
}

func (a *App) setBackEnabled(enabled bool) {
	if c, ok := a.Prompter.(interface{ SetCanBack(bool) }); ok {
		c.SetCanBack(enabled)
	}
}

func (a *App) pushBackDepth() func() {
	a.backDepth++
	return func() { a.backDepth-- }
}

// NewDefaultApp creates a production VoidPass CLI instance using ~/.voidpass/store.
func NewDefaultApp() *App {
	return &App{
		Stdin:           os.Stdin,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		Prompter:        ui.NewHuhPrompter(os.Stdin),
		CopyToClipboard: clipboard.Write,
		OpenInExplorer:  openInSystemExplorer,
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

// Run dispatches vp CLI arguments. Esc / Ctrl+C inside interactive prompts and
// --help requests exit cleanly with nil error.
func (a *App) Run(args []string) error {
	err := a.runInternal(args)
	if errors.Is(err, ui.ErrExit) || errors.Is(err, ui.ErrBack) || errors.Is(err, pflag.ErrHelp) {
		return nil
	}
	return err
}

func (a *App) runInternal(args []string) error {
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
	case "-v", "--version", "version":
		fmt.Fprintln(a.Stdout, FormatVersion())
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
	case "generate", "gen":
		return a.cmdGenerate(args[1:])
	case "store":
		return a.cmdStore(args[1:])
	default:
		return a.cmdDerive(args)
	}
}

func (a *App) runInteractiveHome() error {
	for {
		a.setBackEnabled(false)
		action, err := a.Prompter.RootAction()
		if err != nil {
			if errors.Is(err, ui.ErrExit) {
				return nil
			}
			return err
		}

		pop := a.pushBackDepth()
		switch action {
		case "derive":
			err = a.runInteractiveDerive(false)
		case "quickgen":
			err = a.runInteractiveQuickGen()
		case "totp":
			err = a.runInteractiveDerive(true)
		case "profile":
			err = a.runInteractiveProfileMenu()
		case "ruleset":
			err = a.runInteractiveRulesetMenu()
		case "store":
			err = a.runInteractiveStoreMenu()
		}
		pop()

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
	question := "Which profile would you like to generate a password for?"
	if totpOnly {
		question = "Which profile would you like to generate a TOTP code for?"
	}
	for {
		a.setBackEnabled(a.backDepth > 0)
		rawTarget, err := a.Prompter.Target(question, profileTargetExampleDesc)
		if err != nil {
			return err
		}
		args := []string{rawTarget}
		if totpOnly {
			args = append(args, "--totp")
		}
		pop := a.pushBackDepth()
		err = a.cmdDerive(args)
		pop()
		if errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

func (a *App) runInteractiveProfileMenu() error {
	for {
		a.setBackEnabled(a.backDepth > 0)
		choice, err := a.Prompter.Select("What would you like to do with profiles?", []string{
			"List profiles",
			"Create profile",
			"Inspect profile",
			"Update profile",
			"Delete profile",
		})
		if err != nil {
			return err
		}
		pop := a.pushBackDepth()
		switch choice {
		case "List profiles":
			err = a.cmdListProfiles(nil)
		case "Create profile":
			err = a.cmdCreateProfile(nil)
		case "Inspect profile":
			err = a.cmdGetProfile(nil)
		case "Update profile":
			err = a.cmdUpdateProfile(nil)
		case "Delete profile":
			err = a.cmdDeleteProfile(nil)
		}
		pop()
		if errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

func (a *App) runInteractiveRulesetMenu() error {
	for {
		a.setBackEnabled(a.backDepth > 0)
		choice, err := a.Prompter.Select("What would you like to do with rulesets?", []string{
			"List rulesets",
			"View ruleset",
			"Create ruleset",
			"Update ruleset",
			"Delete ruleset",
		})
		if err != nil {
			return err
		}
		pop := a.pushBackDepth()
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
		pop()
		if errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

func (a *App) runInteractiveQuickGen() error {
	a.setBackEnabled(a.backDepth > 0)
	lengthStr, err := a.Prompter.Input("What length of password would you like to generate?", func(s string) error {
		t := strings.TrimSpace(s)
		if t == "" {
			return nil
		}
		n, err := strconv.Atoi(t)
		if err != nil || n < 1 {
			return errors.New("enter a whole number >= 1")
		}
		return nil
	})
	if err != nil {
		return err
	}
	var args []string
	if lengthStr != "" {
		args = append(args, "-l", lengthStr)
	}
	return a.cmdGenerate(args)
}

func (a *App) runInteractiveStoreMenu() error {
	for {
		a.setBackEnabled(a.backDepth > 0)
		choice, err := a.Prompter.Select("What would you like to do with your store?", []string{
			"Export store",
			"Import store",
			"Update master password",
			"Open in explorer",
		})
		if err != nil {
			return err
		}
		pop := a.pushBackDepth()
		switch choice {
		case "Export store":
			storePath, _ := a.storePath()
			a.setBackEnabled(true)
			out, pErr := a.Prompter.Input("Where would you like to save the export?", func(s string) error {
				target, err := resolveOutputPath(s, "vpstore", storePath)
				if err != nil {
					return err
				}
				return checkParentNotBlocked(filepath.Dir(target))
			})
			if pErr != nil {
				err = pErr
			} else if out != "" {
				err = a.cmdExport([]string{out})
			} else {
				err = a.cmdExport(nil)
			}
		case "Import store":
			err = a.cmdImport(nil)
		case "Update master password":
			err = a.cmdUpdateMaster(nil)
		case "Open in explorer":
			err = a.cmdStore(nil)
		}
		pop()
		if errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

func (a *App) dispatchVerbNoun(verb string, args []string) error {
	promptedNoun := len(args) == 0
	for {
		noun := ""
		rest := args
		if promptedNoun {
			a.setBackEnabled(a.backDepth > 0)
			options := []string{"profile", "ruleset"}
			if verb == "update" {
				options = append(options, "master")
			}
			var err error
			noun, err = a.Prompter.Select(fmt.Sprintf("What would you like to %s?", verb), options)
			if err != nil {
				return err
			}
		} else {
			noun = strings.ToLower(args[0])
			rest = args[1:]
		}

		var pop func()
		if promptedNoun {
			pop = a.pushBackDepth()
		}
		var err error
		switch noun {
		case "ruleset", "rulesets":
			switch verb {
			case "create":
				err = a.cmdCreateRuleset(rest)
			case "get":
				err = a.cmdGetRuleset(rest)
			case "update":
				err = a.cmdUpdateRuleset(rest)
			case "delete":
				err = a.cmdDeleteRuleset(rest)
			}
		case "profile", "profiles":
			switch verb {
			case "create":
				err = a.cmdCreateProfile(rest)
			case "get":
				err = a.cmdGetProfile(rest)
			case "update":
				err = a.cmdUpdateProfile(rest)
			case "delete":
				err = a.cmdDeleteProfile(rest)
			}
		case "master":
			if verb == "update" {
				err = a.cmdUpdateMaster(rest)
			} else {
				err = fmt.Errorf("unknown resource %q for %q (expected 'profile' or 'ruleset')", noun, verb)
			}
		case "-h", "--help":
			a.printHelp()
			err = nil
		default:
			if verb == "update" {
				err = fmt.Errorf("unknown resource %q for %q (expected 'profile', 'ruleset', or 'master')", noun, verb)
			} else {
				err = fmt.Errorf("unknown resource %q for %q (expected 'profile' or 'ruleset')", noun, verb)
			}
		}
		if pop != nil {
			pop()
		}
		if promptedNoun && errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

func (a *App) dispatchList(args []string) error {
	promptedNoun := len(args) == 0
	for {
		noun := ""
		rest := args
		if promptedNoun {
			if !a.Prompter.IsInteractive() {
				return fmt.Errorf("missing resource for 'list' (expected 'profiles' or 'rulesets')")
			}
			a.setBackEnabled(a.backDepth > 0)
			var err error
			noun, err = a.Prompter.Select("What would you like to list?", []string{"profiles", "rulesets"})
			if err != nil {
				return err
			}
		} else {
			noun = strings.ToLower(args[0])
			rest = args[1:]
		}

		var pop func()
		if promptedNoun {
			pop = a.pushBackDepth()
		}
		var err error
		switch noun {
		case "ruleset", "rulesets":
			err = a.cmdListRulesets(rest)
		case "profile", "profiles":
			err = a.cmdListProfiles(rest)
		case "-h", "--help":
			a.printHelp()
			err = nil
		default:
			err = fmt.Errorf("unknown resource %q for 'list' (supported: profiles, rulesets)", noun)
		}
		if pop != nil {
			pop()
		}
		if promptedNoun && errors.Is(err, ui.ErrBack) {
			continue
		}
		return err
	}
}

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
	fmt.Fprintln(a.Stdout, `Learn more about each command by typing '<command> --help'

Usage:
  vp <profile> [label|username|email] [flags]
  vp <command> [args] [flags]

Root Flags:
  -r, --ruleset <name>      Override ruleset for this derivation
      --rotate, --rot       Rotate salt (clears any saved password) and copy new password
  -e, --expires <duration>  Set rotation interval (use suffixes d, w, mo, or y, e.g. 90d, 6w, 3mo, 1y)
  -u, --username            Retrieve stored username
  -m, --email               Retrieve stored email
  -n, --note                Retrieve stored note
  -c, --recovery            Retrieve stored 2FA recovery codes
  -t, --totp                Generate live TOTP code instead of password
  -i, --info                Display all stored profile metadata
  -p, --print               Print output to stdout
      --store <path>        Override store path (default ~/.voidpass/store)

Quick Generation:
  vp generate [-l N] [-p]

Ruleset Commands:
  vp create ruleset <name> [-l N] [-c preset|chars] [-s N:set]... [-a N:set]... [-x N:set]...
  vp get ruleset <name>
  vp list rulesets
  vp update ruleset <name> [constraint flags...] [--force]
  vp delete ruleset <name> [--force]

Profile Commands:
  vp create profile <profile> [username|email] [--label text] [-r name] [-e dur] [-u user] [-m email] [-n text|@file] [-c codes] [-t totp] [--save-password]
  vp get profile <profile> [label|username|email]
  vp list profiles [-p]
  vp update profile <profile> [label|username|email] [profile flags...] [--append-note] [--clear-*]
  vp delete profile <profile> [label|username|email]

Portability & Store:
  vp export [directory]
  vp import <file> [--overwrite]
  vp update master
  vp store

Info:
  vp version, -v, --version`)
}
