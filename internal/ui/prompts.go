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
	Input(title, placeholder string, required bool) (string, error)
	Confirm(title, description string) (bool, error)
	Select(title string, options []string) (string, error)
	RulesetBuilder(initial *ruleset.Ruleset) (ruleset.Ruleset, error)
	SiteEditor(siteLabel string, initial SitePromptInput, rulesetNames []string, allowProfileEdit bool) (SitePromptInput, error)
}

// SitePromptInput holds values gathered interactively for creating or updating a site.
type SitePromptInput struct {
	Profile       string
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
	Stdin  io.Reader
	reader *bufio.Reader
}

func NewHuhPrompter(stdin io.Reader) *HuhPrompter {
	if stdin == nil {
		stdin = os.Stdin
	}
	return &HuhPrompter{Stdin: stdin}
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
	form := huh.NewForm(huh.NewGroup(field))
	if err := runNavForm(form, func() bool { return pw == "" }, true); err != nil {
		return "", err
	}
	return pw, nil
}

func (p *HuhPrompter) RootAction() (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("interactive prompt requires a terminal")
	}
	var action string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("What would you like to do?").
				Options(
					huh.NewOption("Generate password", "derive"),
					huh.NewOption("Generate TOTP", "totp"),
					huh.NewOption("Manage sites", "site"),
					huh.NewOption("Manage rulesets", "ruleset"),
					huh.NewOption("Manage store", "store"),
				).
				Value(&action),
		),
	)
	if err := runNavForm(form, nil, false); err != nil {
		return "", err
	}
	return action, nil
}

func (p *HuhPrompter) Address(title string) (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("missing required site address")
	}
	var addr string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title(title).
				Placeholder("example.com").
				Value(&addr).
				Validate(func(s string) error {
					_, err := normalize.Address(s)
					return err
				}),
		),
	)
	if err := runNavForm(form, func() bool { return addr == "" }, true); err != nil {
		return "", err
	}
	return strings.TrimSpace(addr), nil
}

func (p *HuhPrompter) Input(title, placeholder string, required bool) (string, error) {
	if !p.IsInteractive() {
		return "", fmt.Errorf("missing required input: %s", title)
	}
	var val string
	field := huh.NewInput().Title(title).Placeholder(placeholder).Value(&val)
	if required {
		field = field.Validate(func(s string) error {
			if strings.TrimSpace(s) == "" {
				return errors.New("value is required")
			}
			return nil
		})
	}
	if err := runNavForm(huh.NewForm(huh.NewGroup(field)), func() bool { return val == "" }, true); err != nil {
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
	if err := runNavForm(huh.NewForm(huh.NewGroup(field)), func() bool { return true }, true); err != nil {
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
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title(title).
				Options(opts...).
				Value(&choice),
		),
	)
	if err := runNavForm(form, func() bool { return true }, true); err != nil {
		return "", err
	}
	return choice, nil
}

func (p *HuhPrompter) RulesetBuilder(initial *ruleset.Ruleset) (ruleset.Ruleset, error) {
	if !p.IsInteractive() {
		return ruleset.Ruleset{}, fmt.Errorf("missing ruleset constraints")
	}

	lengthStr := "12"
	preset := "alnum-symbols"
	customCS := ""
	scmStr := "0"
	banStr := ""
	atLeastStr := ""
	atMostStr := ""

	if initial != nil {
		if initial.Length > 0 {
			lengthStr = strconv.Itoa(initial.Length)
		}
		scmStr = strconv.Itoa(initial.SameCharMax)
		customCS = initial.Charset
	}

	form1 := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("What exact password length should this ruleset generate?").
				Value(&lengthStr).
				Validate(func(s string) error {
					n, err := strconv.Atoi(strings.TrimSpace(s))
					if err != nil || n < 1 {
						return errors.New("enter a whole number >= 1")
					}
					return nil
				}),
			huh.NewSelect[string]().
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
				Value(&preset),
			huh.NewInput().
				Title("How many times may any single character repeat? (0 for unlimited)").
				Value(&scmStr).
				Validate(func(s string) error {
					n, err := strconv.Atoi(strings.TrimSpace(s))
					if err != nil || n < 0 {
						return errors.New("enter a whole number >= 0")
					}
					return nil
				}),
		),
	)
	if err := runNavForm(form1, nil, false); err != nil {
		return ruleset.Ruleset{}, err
	}

	cs := ruleset.ResolveCharset(preset)
	if preset == "custom" {
		if err := runNavForm(huh.NewForm(huh.NewGroup(
			huh.NewInput().
				Title("Which characters should be allowed in this custom charset?").
				Value(&customCS).
				Validate(func(s string) error {
					if len(ruleset.DedupeString(s)) == 0 {
						return errors.New("enter at least one character")
					}
					return nil
				}),
		)), func() bool { return customCS == "" }, true); err != nil {
			return ruleset.Ruleset{}, err
		}
		cs = ruleset.DedupeString(customCS)
	}

	form2 := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Require minimum character counts? (optional, comma-separated)").
				Placeholder("1:upper,1:lower,1:numeric,1:symbols").
				Value(&atLeastStr),
			huh.NewInput().
				Title("Cap maximum character counts? (optional, comma-separated)").
				Placeholder("2:symbols").
				Value(&atMostStr),
			huh.NewInput().
				Title("Ban any specific characters? (optional)").
				Placeholder("\"'<>\\`").
				Value(&banStr),
		),
	)
	if err := runNavForm(form2, nil, false); err != nil {
		return ruleset.Ruleset{}, err
	}

	length, _ := strconv.Atoi(strings.TrimSpace(lengthStr))
	scm, _ := strconv.Atoi(strings.TrimSpace(scmStr))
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

// SiteEditor presents a field-picker menu with inline previews so the user can
// jump directly to whichever fields they want to edit, then select Save.
func (p *HuhPrompter) SiteEditor(siteLabel string, initial SitePromptInput, rulesetNames []string, allowProfileEdit bool) (SitePromptInput, error) {
	if !p.IsInteractive() {
		return SitePromptInput{}, fmt.Errorf("interactive site editor requires a terminal")
	}

	state := initial
	choice := "ruleset"
	if allowProfileEdit {
		choice = "profile"
	} else if len(rulesetNames) == 0 {
		choice = "expires"
	}

	for {
		var opts []huh.Option[string]

		if allowProfileEdit {
			profHint := "default"
			if state.Profile != "" {
				profHint = state.Profile
			}
			opts = append(opts, huh.NewOption(fieldOptionLabel("Profile", profHint), "profile"))
		}

		if len(rulesetNames) == 0 {
			label := strikeStyle.Render("Ruleset") + "  " + hintStyle.Render("no custom rulesets available")
			opts = append(opts, huh.NewOption(label, "ruleset-disabled"))
		} else {
			rsHint := "built-in default"
			if state.Ruleset != "" {
				rsHint = state.Ruleset
			}
			opts = append(opts, huh.NewOption(fieldOptionLabel("Ruleset", rsHint), "ruleset"))
		}

		opts = append(opts,
			huh.NewOption(fieldOptionLabel("Expiration interval", state.Expires), "expires"),
			huh.NewOption(fieldOptionLabel("Username", state.Username), "username"),
			huh.NewOption(fieldOptionLabel("Email", state.Email), "email"),
			huh.NewOption(fieldOptionLabel("Password", passwordHint(state.SavedPassword)), "password"),
			huh.NewOption(fieldOptionLabel("Notes", truncateHint(state.Note, 16)), "note"),
			huh.NewOption(fieldOptionLabel("2FA recovery codes", truncateHint(strings.Join(state.RecoveryCodes, ", "), 16)), "recovery"),
			huh.NewOption(fieldOptionLabel("TOTP secret or setup URI", truncateHint(state.TOTP, 16)), "totp"),
			huh.NewOption(divStyle.Render("-----------------------------"), "divider"),
			huh.NewOption("Save", "save"),
		)

		sel := huh.NewSelect[string]().
			Title(fmt.Sprintf("Select a field to edit for %s:", siteLabel)).
			Options(opts...).
			Value(&choice)

		if err := runNavForm(huh.NewForm(huh.NewGroup(sel)), func() bool { return true }, true); err != nil {
			return SitePromptInput{}, err
		}

		switch choice {
		case "save":
			return state, nil
		case "ruleset-disabled", "divider":
			continue

		case "profile":
			val := state.Profile
			err := p.editOptionalInput(
				"What profile name should identify this account?",
				"Leave blank for the default profile. Useful when you have multiple logins on one site.",
				"admin or user@example.com",
				&val,
				nil,
			)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Profile = normalize.Profile(val)

		case "ruleset":
			rsOpts := make([]huh.Option[string], 0, len(rulesetNames)+1)
			rsOpts = append(rsOpts, huh.NewOption("Built-in default", ""))
			for _, name := range rulesetNames {
				rsOpts = append(rsOpts, huh.NewOption(name, name))
			}
			selected := state.Ruleset
			err := runNavForm(huh.NewForm(huh.NewGroup(
				huh.NewSelect[string]().
					Title("Which ruleset should be applied to this site?").
					Options(rsOpts...).
					Value(&selected),
			)), func() bool { return true }, true)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Ruleset = selected

		case "expires":
			val := state.Expires
			err := p.editOptionalInput(
				"How often should this password expire?",
				"Use d, w, mo, or y (e.g. 90d, 6w, 3mo, 1y). Leave blank to clear.",
				"90d",
				&val,
				func(s string) error {
					if strings.TrimSpace(s) == "" {
						return nil
					}
					_, err := duration.Parse(s)
					return err
				},
			)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			if strings.TrimSpace(val) == "" {
				state.Expires = ""
			} else if sp, err := duration.Parse(val); err == nil {
				state.Expires = sp.String()
			}

		case "username":
			val := state.Username
			err := p.editOptionalInput(
				"What username is associated with this site?",
				"Leave blank to clear.",
				"jsmith",
				&val,
				nil,
			)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Username = strings.TrimSpace(val)

		case "email":
			val := state.Email
			err := p.editOptionalInput(
				"What email address is associated with this site?",
				"Leave blank to clear.",
				"user@example.com",
				&val,
				nil,
			)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Email = strings.TrimSpace(val)

		case "password":
			val := ""
			placeholder := "leave blank to cancel"
			if state.SavedPassword != "" {
				placeholder = "leave blank to clear saved password"
			}
			field := huh.NewInput().
				Title("Enter a password to store for this site:").
				Description(warnStyle.Render("Not recommended. Stores a password on disk until rotated.")).
				Placeholder(placeholder).
				EchoMode(huh.EchoModePassword).
				Value(&val)
			err := runNavForm(huh.NewForm(huh.NewGroup(field)), func() bool { return val == "" }, true)
			if errors.Is(err, ErrBack) {
				// Aborting password input returns to the field menu with all other edits intact.
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.SavedPassword = val

		case "note":
			val := state.Note
			err := p.editOptionalInput(
				"What notes would you like to save for this site?",
				"Leave blank to clear.",
				"Account details or reminders",
				&val,
				nil,
			)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.Note = strings.TrimSpace(val)

		case "recovery":
			val := strings.Join(state.RecoveryCodes, ", ")
			err := p.editOptionalInput(
				"Enter 2FA recovery codes for this site:",
				"Separate multiple codes with commas. Leave blank to clear.",
				"AAAA-1111, BBBB-2222",
				&val,
				nil,
			)
			if errors.Is(err, ErrBack) {
				continue
			}
			if err != nil {
				return SitePromptInput{}, err
			}
			state.RecoveryCodes = splitCommaNonEmpty(val)

		case "totp":
			val := state.TOTP
			err := p.editOptionalInput(
				"Enter a Base32 TOTP secret or setup URI:",
				"Leave blank to clear.",
				"JBSWY3DPEHPK3PXP",
				&val,
				func(s string) error {
					if strings.TrimSpace(s) == "" {
						return nil
					}
					_, err := totp.Parse(s)
					return err
				},
			)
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

func (p *HuhPrompter) editOptionalInput(title, description, placeholder string, val *string, validate func(string) error) error {
	field := huh.NewInput().
		Title(title).
		Description(description).
		Placeholder(placeholder).
		Value(val)
	if validate != nil {
		field = field.Validate(validate)
	}
	return runNavForm(huh.NewForm(huh.NewGroup(field)), func() bool { return *val == "" }, true)
}

func fieldOptionLabel(name, hint string) string {
	if hint == "" {
		return name
	}
	return name + "  " + hintStyle.Render(hint)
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
