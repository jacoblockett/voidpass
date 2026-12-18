package ui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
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
	Target(title, description string) (string, error)
	Input(title string, validate func(string) error) (string, error)
	Confirm(title, description string) (bool, error)
	Select(title string, options []string) (string, error)
	MultiSelect(title string, options []string) ([]string, error)
	SeedChangeChoice(changedSummary string) (string, error)
	RulesetBuilder(name string, initial *ruleset.Ruleset) (ruleset.Ruleset, error)
	ProfileEditor(profileLabel string, initial ProfilePromptInput, rulesetNames []string, initialErr string, createRuleset func() (string, error)) (ProfilePromptInput, error)
}

// ProfilePromptInput holds values gathered interactively for creating or updating a profile.
type ProfilePromptInput struct {
	Label         string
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
			huh.NewOption("Generate quick password", "quickgen"),
			huh.NewOption("Generate TOTP", "totp"),
			huh.NewOption("Manage profiles", "profile"),
			huh.NewOption("Manage rulesets", "ruleset"),
			huh.NewOption("Manage store", "store"),
		).
		Value(&action)
	if err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, false); err != nil {
		return "", err
	}
	return action, nil
}

func (p *HuhPrompter) Target(title, description string) (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("missing required profile name")
	}
	var target string
	field := huh.NewInput().
		Title(title).
		Value(&target).
		Validate(func(s string) error {
			_, err := normalize.Target(s)
			return err
		})
	if description != "" {
		field = field.Description(description)
	}
	if err := runNavForm(huh.NewForm(huh.NewGroup(field)), field, p.canBack); err != nil {
		return "", err
	}
	return strings.TrimSpace(target), nil
}

func (p *HuhPrompter) Input(title string, validate func(string) error) (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("missing required input: %s", title)
	}
	var val string
	field := huh.NewInput().Title(title).Value(&val)
	if validate != nil {
		field = field.Validate(validate)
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
	return runSelect(title, options, p.canBack)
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

// SeedChangeChoice prompts the user when editing a profile changes
// anything that can affect password generation (credentials or bound ruleset).
// Returns "save", "continue", or "cancel".
func (p *HuhPrompter) SeedChangeChoice(changedSummary string) (string, error) {
	if !p.IsInteractive() {
		return "cancel", nil
	}
	var choice string
	sel := huh.NewSelect[string]().
		Title(fmt.Sprintf("Updating the %s can change the password generated for this profile. Select what you would like to do:", changedSummary)).
		Options(
			huh.NewOption("Save the current password to the profile  "+warnStyle.Render("not recommended"), "save"),
			huh.NewOption("Continue with the update, changing the password  "+hintStyle.Render("your previous password will be copied to your clipboard immediately"), "continue"),
			huh.NewOption("Cancel the update", "cancel"),
		).
		Value(&choice)
	if err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, p.canBack); err != nil {
		return "", err
	}
	return choice, nil
}

const createNewRulesetValue = "\x00create-new-ruleset"

func buildRulesetSelectOptions(rulesetNames []string, allowCreate bool) []huh.Option[string] {
	capHint := len(rulesetNames) + 1
	if allowCreate {
		capHint++
	}
	rsOpts := make([]huh.Option[string], 0, capHint)
	rsOpts = append(rsOpts, huh.NewOption("None", ""))
	if allowCreate {
		rsOpts = append(rsOpts, huh.NewOption("Create new ruleset", createNewRulesetValue))
	}
	for _, name := range rulesetNames {
		rsOpts = append(rsOpts, huh.NewOption(name, name))
	}
	return rsOpts
}

// ProfileEditor presents the huh-themed field-picker menu with inline previews,
// unselectable divider, on-the-fly ruleset creation, and Delete-to-clear.
func (p *HuhPrompter) ProfileEditor(profileLabel string, initial ProfilePromptInput, rulesetNames []string, initialErr string, createRuleset func() (string, error)) (ProfilePromptInput, error) {
	if !p.IsInteractive() {
		return ProfilePromptInput{}, fmt.Errorf("interactive profile editor requires a terminal")
	}

	state := initial
	availableRulesets := append([]string(nil), rulesetNames...)
	focusKey := ""
	errMsg := initialErr

	for {
		selected, cleared, err := runProfileMenu(profileLabel, state, availableRulesets, focusKey, p.canBack, errMsg)
		if err != nil {
			return ProfilePromptInput{}, err
		}
		errMsg = ""

		if cleared != "" {
			focusKey = cleared
			switch cleared {
			case "label":
				state.Label = ""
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

		case "label":
			val := state.Label
			err := p.editInput(
				"Give this profile an optional label:",
				"Optional nickname to tell accounts apart, such as Work or Personal. Does not affect passwords.",
				&val,
				nil,
			)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ProfilePromptInput{}, err
			}
			state.Label = strings.TrimSpace(val)

		case "ruleset":
			for {
				rsOpts := buildRulesetSelectOptions(availableRulesets, createRuleset != nil)
				selectedRS := state.Ruleset
				sel := huh.NewSelect[string]().
					Title("Which ruleset should be applied to this profile?").
					Options(rsOpts...).
					Value(&selectedRS)
				err := runNavForm(huh.NewForm(huh.NewGroup(sel)), sel, true)
				if errors.Is(err, ErrBack) {
					break
				}
				if err != nil {
					return ProfilePromptInput{}, err
				}
				if selectedRS == createNewRulesetValue && createRuleset != nil {
					origCanBack := p.canBack
					newName, err := createRuleset()
					p.canBack = origCanBack
					if errors.Is(err, ErrBack) {
						continue
					}
					if err != nil {
						return ProfilePromptInput{}, err
					}
					if newName != "" {
						if !slices.Contains(availableRulesets, newName) {
							availableRulesets = append(availableRulesets, newName)
							sort.Strings(availableRulesets)
						}
						state.Ruleset = newName
					}
					break
				}
				state.Ruleset = selectedRS
				break
			}

		case "expires":
			updatedExp, err := p.editExpiration(state.Expires)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ProfilePromptInput{}, err
			}
			state.Expires = updatedExp

		case "username":
			val := state.Username
			err := p.editInput("What username is associated with this profile?", "", &val, nil)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ProfilePromptInput{}, err
			}
			state.Username = strings.TrimSpace(val)

		case "email":
			val := state.Email
			err := p.editInput("What email address is associated with this profile?", "", &val, nil)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ProfilePromptInput{}, err
			}
			state.Email = strings.TrimSpace(val)

		case "password":
			val := ""
			field := huh.NewInput().
				Title("What password would you like to store for this profile?").
				Description(warnStyle.Render("Not recommended. Stores a password on disk until rotated.")).
				EchoMode(huh.EchoModePassword).
				Value(&val)
			err := runNavForm(huh.NewForm(huh.NewGroup(field)), field, true)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ProfilePromptInput{}, err
			}
			state.SavedPassword = val

		case "note":
			val := state.Note
			err := p.editInput("What notes would you like to save for this profile?", "", &val, nil)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ProfilePromptInput{}, err
			}
			state.Note = strings.TrimSpace(val)

		case "recovery":
			val := strings.Join(state.RecoveryCodes, ", ")
			err := p.editInput("Enter 2FA recovery codes for this profile:", "Separate multiple codes with commas.", &val, nil)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return ProfilePromptInput{}, err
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
				return ProfilePromptInput{}, err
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
