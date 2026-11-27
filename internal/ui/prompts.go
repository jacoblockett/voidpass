package ui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/jacoblockett/voidpass/internal/duration"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/jacoblockett/voidpass/internal/totp"
	"golang.org/x/term"
)

var (
	hintStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("241"))
	strikeStyle = lipgloss.NewStyle().Strikethrough(true).Foreground(lipgloss.Color("241"))
	warnStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	divStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("238"))
)

// Prompter abstracts interactive terminal prompts so CLI commands can be driven
// cleanly by Charmbracelet huh in interactive sessions and mocked in tests.
type Prompter interface {
	IsInteractive() bool
	MasterPassword(prompt string) (string, error)
	Secret(title, description string) (string, error)
	RootAction() (string, error)
	Address(title string) (string, error)
	Input(title string, required bool) (string, error)
	Confirm(title, description string) (bool, error)
	Select(title string, options []string) (string, error)
	MultiSelect(title string, options []string) ([]string, error)
	SeedChangeChoice(changedField string) (string, error)
	RulesetBuilder(initial *ruleset.Ruleset) (ruleset.Ruleset, error)
	SiteEditor(siteLabel string, initial SitePromptInput, rulesetNames []string) (SitePromptInput, error)
}

// SitePromptInput holds values gathered interactively for creating or updating a site.
type SitePromptInput struct {
	Ruleset       string
	Expires       string
	Username      string
	Email         string
	SavedPassword string
	Note          string
	RecoveryCodes []string
	TOTP          string
}

// HuhPrompter implements Prompter using Charmbracelet's huh library with stdin
// pipe support for non-TTY password input.
type HuhPrompter struct {
	Stdin   io.Reader
	reader  *bufio.Reader
	canBack bool
}

func NewHuhPrompter(stdin io.Reader) *HuhPrompter {
	if stdin == nil {
		stdin = os.Stdin
	}
	return &HuhPrompter{Stdin: stdin}
}

// SetCanBack controls whether the current top-level prompt accepts Shift+Tab
// to navigate back to a previous step or parent menu.
func (p *HuhPrompter) SetCanBack(allow bool) {
	p.canBack = allow
}

func (p *HuhPrompter) IsInteractive() bool {
	f, ok := p.Stdin.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func (p *HuhPrompter) readLineStdin() (string, error) {
	if p.reader == nil {
		p.reader = bufio.NewReader(p.Stdin)
	}
	line, err := p.reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (p *HuhPrompter) MasterPassword(prompt string) (string, error) {
	return p.Secret(prompt, "")
}

func (p *HuhPrompter) Secret(title, description string) (string, error) {
	if !p.IsInteractive() {
		pw, err := p.readLineStdin()
		if err != nil {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		if pw == "" {
			return "", fmt.Errorf("password cannot be empty")
		}
		return pw, nil
	}

	var pw string
	field := huh.NewInput().
		Title(title).
		EchoMode(huh.EchoModePassword).
		Value(&pw).
		Validate(func(s string) error {
			if s == "" {
				return errors.New("password cannot be empty")
			}
			return nil
		})
	if description != "" {
		field = field.Description(description)
	}
	if err := runNavForm(huh.NewForm(huh.NewGroup(field)), field, p.canBack); err != nil {
		return "", err
	}
	return pw, nil
}

func (p *HuhPrompter) RootAction() (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("interactive prompt requires a terminal")
	}
	var action string
	sel := huh.NewSelect[string]().
		Title("What would you like to do?").
		Options(
			huh.NewOption("Generate password", "derive"),
			huh.NewOption("Generate TOTP", "totp"),
			huh.NewOption("Manage sites", "site"),
			huh.NewOption("Manage rulesets", "ruleset"),
			huh.NewOption("Manage store", "store"),
		).
		Value(&action)
	if err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, false); err != nil {
		return "", err
	}
	return action, nil
}

func (p *HuhPrompter) Address(title string) (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("missing required site address")
	}
	var addr string
	field := huh.NewInput().
		Title(title).
		Value(&addr).
		Validate(func(s string) error {
			_, err := normalize.Address(s)
			return err
		})
	if err := runNavForm(huh.NewForm(huh.NewGroup(field)), field, p.canBack); err != nil {
		return "", err
	}
	return strings.TrimSpace(addr), nil
}

func (p *HuhPrompter) Input(title string, required bool) (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("missing required input: %s", title)
	}
	var val string
	field := huh.NewInput().Title(title).Value(&val)
	if required {
		field = field.Validate(func(s string) error {
			if strings.TrimSpace(s) == "" {
				return errors.New("value is required")
			}
			return nil
		})
	}
	if err := runNavForm(huh.NewForm(huh.NewGroup(field)), field, p.canBack); err != nil {
		return "", err
	}
	return strings.TrimSpace(val), nil
}

func (p *HuhPrompter) Confirm(title, description string) (bool, error) {
	if !p.IsInteractive() {
		return false, nil
	}
	var ok bool
	field := huh.NewConfirm().Title(title).Value(&ok)
	if description != "" {
		field = field.Description(description)
	}
	if err := runNavForm(huh.NewForm(huh.NewGroup(field)), field, p.canBack); err != nil {
		return false, err
	}
	return ok, nil
}

func (p *HuhPrompter) Select(title string, options []string) (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("interactive selection requires a terminal: %s", title)
	}
	opts := make([]huh.Option[string], len(options))
	for i, o := range options {
		opts[i] = huh.NewOption(o, o)
	}
	var choice string
	sel := huh.NewSelect[string]().
		Title(title).
		Options(opts...).
		Value(&choice)
	if err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, p.canBack); err != nil {
		return "", err
	}
	return choice, nil
}

func (p *HuhPrompter) MultiSelect(title string, options []string) ([]string, error) {
	if !p.IsInteractive() {
		return nil, fmt.Errorf("interactive selection requires a terminal: %s", title)
	}
	opts := make([]huh.Option[string], len(options))
	for i, o := range options {
		opts[i] = huh.NewOption(o, o)
	}
	var chosen []string
	sel := huh.NewMultiSelect[string]().
		Title(title).
		Options(opts...).
		Value(&chosen)
	if err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, p.canBack); err != nil {
		return nil, err
	}
	return chosen, nil
}

// SeedChangeChoice prompts the user when editing Username or Email changes the
// active derivation seed for an existing derived site.
// Returns "save", "continue", or "cancel".
func (p *HuhPrompter) SeedChangeChoice(changedField string) (string, error) {
	if !p.IsInteractive() {
		return "cancel", nil
	}
	var choice string
	sel := huh.NewSelect[string]().
		Title(fmt.Sprintf("Updating the %s will result in a new password seed. In other words, the password generated for this site will be different from the one you currently use. Select what you would like to do:", changedField)).
		Options(
			huh.NewOption("Save the current password to the site  "+warnStyle.Render("not recommended"), "save"),
			huh.NewOption("Continue with the update, changing the password  "+hintStyle.Render("your previous password will be copied to your clipboard immediately"), "continue"),
			huh.NewOption("Cancel the update", "cancel"),
		).
		Value(&choice)
	if err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, p.canBack); err != nil {
		return "", err
	}
	return choice, nil
}

func (p *HuhPrompter) RulesetBuilder(initial *ruleset.Ruleset) (ruleset.Ruleset, error) {
	if !p.IsInteractive() {
		return ruleset.Ruleset{}, fmt.Errorf("missing ruleset constraints")
	}

	lengthStr := ""
	preset := "alnum-symbols"
	customCS := ""
	scmStr := ""
	banStr := ""
	atLeastStr := ""
	atMostStr := ""

	if initial != nil {
		if initial.Length > 0 {
			lengthStr = strconv.Itoa(initial.Length)
		}
		if initial.SameCharMax > 0 {
			scmStr = strconv.Itoa(initial.SameCharMax)
		}
		customCS = initial.Charset
	}

	step := 0
	for {
		switch step {
		case 0:
			lenField := huh.NewInput().
				Title("What exact password length should this ruleset generate?").
				Value(&lengthStr).
				Validate(func(s string) error {
					n, err := strconv.Atoi(strings.TrimSpace(s))
					if err != nil || n < 1 {
						return errors.New("enter a whole number >= 1")
					}
					return nil
				})
			presetField := huh.NewSelect[string]().
				Title("Which character set should be allowed?").
				Options(
					huh.NewOption("Alphanumeric + Symbols (94 ASCII)", "alnum-symbols"),
					huh.NewOption("Alphanumeric (A-Z, a-z, 0-9)", "alnum"),
					huh.NewOption("Alphabetic (A-Z, a-z)", "alpha"),
					huh.NewOption("Uppercase only (A-Z)", "upper"),
					huh.NewOption("Lowercase only (a-z)", "lower"),
					huh.NewOption("Numeric only (0-9)", "numeric"),
					huh.NewOption("Custom character set", "custom"),
				).
				Value(&preset)
			scmField := huh.NewInput().
				Title("How many times may any single character repeat?").
				Description("Optional (0 for unlimited).").
				Value(&scmStr).
				Validate(func(s string) error {
					t := strings.TrimSpace(s)
					if t == "" {
						return nil
					}
					n, err := strconv.Atoi(t)
					if err != nil || n < 0 {
						return errors.New("enter a whole number >= 0")
					}
					return nil
				})

			if err := runNavForm(huh.NewForm(huh.NewGroup(lenField, presetField, scmField)), lenField, p.canBack); err != nil {
				return ruleset.Ruleset{}, err
			}
			if preset == "custom" {
				step = 1
			} else {
				step = 2
			}

		case 1:
			customField := huh.NewInput().
				Title("Which characters should be allowed in this custom charset?").
				Value(&customCS).
				Validate(func(s string) error {
					if len(ruleset.DedupeString(s)) == 0 {
						return errors.New("enter at least one character")
					}
					return nil
				})
			err := runNavForm(huh.NewForm(huh.NewGroup(customField)), customField, true)
			if errors.Is(err, ErrBack) {
				step = 0
				continue
			}
			if err != nil {
				return ruleset.Ruleset{}, err
			}
			step = 2

		case 2:
			alcField := huh.NewInput().
				Title("Require minimum character counts?").
				Description("Optional, comma-separated (e.g. 1:upper, 1:numeric).").
				Value(&atLeastStr)
			amcField := huh.NewInput().
				Title("Cap maximum character counts?").
				Description("Optional, comma-separated (e.g. 2:symbols).").
				Value(&atMostStr)
			banField := huh.NewInput().
				Title("Ban any specific characters?").
				Value(&banStr)

			err := runNavForm(huh.NewForm(huh.NewGroup(alcField, amcField, banField)), alcField, true)
			if errors.Is(err, ErrBack) {
				if preset == "custom" {
					step = 1
				} else {
					step = 0
				}
				continue
			}
			if err != nil {
				return ruleset.Ruleset{}, err
			}

			cs := ruleset.ResolveCharset(preset)
			if preset == "custom" {
				cs = ruleset.DedupeString(customCS)
			}
			length, _ := strconv.Atoi(strings.TrimSpace(lengthStr))
			scm := 0
			if strings.TrimSpace(scmStr) != "" {
				scm, _ = strconv.Atoi(strings.TrimSpace(scmStr))
			}
			r := ruleset.Ruleset{
				Length:               length,
				PasswordTTLIncrement: 3,
				PasswordTTLUnit:      1,
				Charset:              cs,
				SameCharMax:          scm,
			}

			for _, tok := range splitCommaNonEmpty(atLeastStr) {
				c, err := ruleset.ParseConstraint("ALC", tok)
				if err != nil {
					return ruleset.Ruleset{}, err
				}
				r.AtLeastConstraints = append(r.AtLeastConstraints, c)
			}
			for _, tok := range splitCommaNonEmpty(atMostStr) {
				c, err := ruleset.ParseConstraint("AMC", tok)
				if err != nil {
					return ruleset.Ruleset{}, err
				}
				r.AtMostConstraints = append(r.AtMostConstraints, c)
			}
			if banStr != "" {
				r.AtMostConstraints = append(r.AtMostConstraints, ruleset.IterationConstraint{
					Type:       "AMC",
					Iterations: 0,
					Charset:    ruleset.DedupeString(banStr),
				})
			}
			return r, nil
		}
	}
}

// SiteEditor presents the Option A huh-themed field-picker menu with inline
// previews, truly unselectable divider/disabled Ruleset, and Delete-to-clear.
func (p *HuhPrompter) SiteEditor(siteLabel string, initial SitePromptInput, rulesetNames []string) (SitePromptInput, error) {
	if !p.IsInteractive() {
		return SitePromptInput{}, fmt.Errorf("interactive site editor requires a terminal")
	}

	state := initial
	focusKey := ""

	for {
		selected, cleared, err := runSiteMenu(siteLabel, state, rulesetNames, focusKey, p.canBack)
		if err != nil {
			return SitePromptInput{}, err
		}

		if cleared != "" {
			focusKey = cleared
			switch cleared {
			case "ruleset":
				state.Ruleset = ""
			case "expires":
				state.Expires = ""
			case "username":
				state.Username = ""
			case "email":
				state.Email = ""
			case "password":
				state.SavedPassword = ""
			case "note":
				state.Note = ""
			case "recovery":
				state.RecoveryCodes = nil
			case "totp":
				state.TOTP = ""
			}
			continue
		}

		focusKey = selected
		switch selected {
		case "save":
			return state, nil

		case "ruleset":
			rsOpts := make([]huh.Option[string], 0, len(rulesetNames)+1)
			rsOpts = append(rsOpts, huh.NewOption("System default", ""))
			for _, name := range rulesetNames {
				rsOpts = append(rsOpts, huh.NewOption(name, name))
			}
			selectedRS := state.Ruleset
			sel := huh.NewSelect[string]().
				Title("Which ruleset should be applied to this site?").
				Options(rsOpts...).
				Value(&selectedRS)
			err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, true)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Ruleset = selectedRS

		case "expires":
			updatedExp, err := p.editExpiration(state.Expires)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Expires = updatedExp

		case "username":
			val := state.Username
			err := p.editInput("What username is associated with this site?", "", &val, nil)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Username = strings.TrimSpace(val)

		case "email":
			val := state.Email
			err := p.editInput("What email address is associated with this site?", "", &val, nil)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Email = strings.TrimSpace(val)

		case "password":
			val := ""
			field := huh.NewInput().
				Title("What password would you like to store for this site?").
				Description(warnStyle.Render("Not recommended. Stores a password on disk until rotated.")).
				EchoMode(huh.EchoModePassword).
				Value(&val)
			err := runNavForm(huh.NewForm(huh.NewGroup(field)), field, true)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.SavedPassword = val

		case "note":
			val := state.Note
			err := p.editInput("What notes would you like to save for this site?", "", &val, nil)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Note = strings.TrimSpace(val)

		case "recovery":
			val := strings.Join(state.RecoveryCodes, ", ")
			err := p.editInput("Enter 2FA recovery codes for this site:", "Separate multiple codes with commas.", &val, nil)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.RecoveryCodes = splitCommaNonEmpty(val)

		case "totp":
			val := state.TOTP
			err := p.editInput("Enter a Base32 TOTP secret or setup URI:", "", &val, func(s string) error {
				if strings.TrimSpace(s) == "" {
					return nil
				}
				_, err := totp.Parse(s)
				return err
			})
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.TOTP = strings.TrimSpace(val)
		}
	}
}

func buildExpirationForm(numStr *string, unit *string) (*huh.Form, huh.Field) {
	numField := huh.NewInput().
		Title("Remind me to rotate this password every (number):").
		Value(numStr).
		Validate(func(s string) error {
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
	unitField := huh.NewSelect[string]().
		Title("Unit:").
		Filtering(false).
		Options(
			huh.NewOption("Days", "d"),
			huh.NewOption("Weeks", "w"),
			huh.NewOption("Months", "mo"),
			huh.NewOption("Years", "y"),
		).
		Value(unit)
	return huh.NewForm(huh.NewGroup(numField, unitField)), numField
}

func (p *HuhPrompter) editExpiration(current string) (string, error) {
	numStr := ""
	unit := "d"
	if current != "" {
		if sp, err := duration.Parse(current); err == nil {
			numStr = strconv.Itoa(sp.Value)
			unit = sp.Unit
		}
	}

	form, numField := buildExpirationForm(&numStr, &unit)
	err := runNavFormWithEarlyComplete(
		form,
		numField,
		true,
		func() bool { return strings.TrimSpace(numStr) == "" },
	)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(numStr)
	if t == "" {
		return "", nil
	}
	n, _ := strconv.Atoi(t)
	return duration.Spec{Value: n, Unit: unit}.String(), nil
}

func (p *HuhPrompter) editInput(title, description string, val *string, validate func(string) error) error {
	field := huh.NewInput().Title(title).Value(val)
	if description != "" {
		field = field.Description(description)
	}
	if validate != nil {
		field = field.Validate(validate)
	}
	return runNavForm(huh.NewForm(huh.NewGroup(field)), field, true)
}

func passwordHint(saved string) string {
	if saved == "" {
		return ""
	}
	return "****"
}

func truncateHint(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", " "), "\n", " "))
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func splitCommaNonEmpty(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
