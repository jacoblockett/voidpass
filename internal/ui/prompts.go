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
	"github.com/jacoblockett/voidpass/internal/duration"
	"github.com/jacoblockett/voidpass/internal/normalize"
	"github.com/jacoblockett/voidpass/internal/ruleset"
	"golang.org/x/term"
)

// Prompter abstracts interactive terminal prompts so CLI commands can be driven
// cleanly by Charmbracelet huh in interactive sessions and mocked in tests.
type Prompter interface {
	IsInteractive() bool
	MasterPassword(prompt string) (string, error)
	Secret(title string) (string, error)
	RootAction() (string, error)
	Address(title string) (string, error)
	Profile(title string) (string, error)
	Input(title, placeholder string, required bool) (string, error)
	Confirm(title, description string) (bool, error)
	Select(title string, options []string) (string, error)
	RulesetBuilder(initial *ruleset.Ruleset) (ruleset.Ruleset, error)
	SiteBuilder(rulesetNames []string) (SitePromptInput, error)
}

// SitePromptInput holds values gathered interactively for creating a site.
type SitePromptInput struct {
	Ruleset       string
	Expires       string
	Username      string
	Email         string
	Note          string
	RecoveryCodes []string
	TOTP          string
	SavePassword  bool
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
	return p.Secret(prompt)
}

func (p *HuhPrompter) Secret(title string) (string, error) {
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
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title(title).
				EchoMode(huh.EchoModePassword).
				Value(&pw).
				Validate(func(s string) error {
					if s == "" {
						return errors.New("password cannot be empty")
					}
					return nil
				}),
		),
	)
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
				Title("VoidPass").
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

func (p *HuhPrompter) Profile(title string) (string, error) {
	if !p.IsInteractive() {
		return "", nil
	}
	var prof string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title(title).
				Placeholder("optional (e.g. admin or user@example.com)").
				Value(&prof),
		),
	)
	if err := runNavForm(form, func() bool { return prof == "" }, true); err != nil {
		return "", err
	}
	return normalize.Profile(prof), nil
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
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(title).
				Description(description).
				Value(&ok),
		),
	)
	if err := runNavForm(form, func() bool { return true }, true); err != nil {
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
				Title("Exact password length").
				Value(&lengthStr).
				Validate(func(s string) error {
					n, err := strconv.Atoi(strings.TrimSpace(s))
					if err != nil || n < 1 {
						return errors.New("enter a whole number >= 1")
					}
					return nil
				}),
			huh.NewSelect[string]().
				Title("Character set").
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
				Title("Max times the same character can appear (0 for unlimited)").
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
				Title("Custom allowed characters").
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
				Title("Minimum character counts (optional, comma-separated)").
				Placeholder("1:upper,1:lower,1:numeric,1:symbols").
				Value(&atLeastStr),
			huh.NewInput().
				Title("Maximum character counts (optional, comma-separated)").
				Placeholder("2:symbols").
				Value(&atMostStr),
			huh.NewInput().
				Title("Banned characters (optional)").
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

func (p *HuhPrompter) SiteBuilder(rulesetNames []string) (SitePromptInput, error) {
	if !p.IsInteractive() {
		return SitePromptInput{}, fmt.Errorf("interactive site form requires a terminal")
	}

	rsOpts := make([]huh.Option[string], 0, len(rulesetNames)+1)
	rsOpts = append(rsOpts, huh.NewOption("Built-in default", ""))
	for _, name := range rulesetNames {
		rsOpts = append(rsOpts, huh.NewOption(name, name))
	}

	var out SitePromptInput
	var recoveryStr string

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Ruleset").
				Options(rsOpts...).
				Value(&out.Ruleset),
			huh.NewInput().
				Title("Expiration interval (optional)").
				Placeholder("90d").
				Value(&out.Expires).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return nil
					}
					_, err := duration.Parse(s)
					return err
				}),
			huh.NewInput().
				Title("Username (optional)").
				Value(&out.Username),
			huh.NewInput().
				Title("Email (optional)").
				Placeholder("user@example.com").
				Value(&out.Email),
			huh.NewInput().
				Title("Note (optional)").
				Value(&out.Note),
			huh.NewInput().
				Title("2FA recovery codes (optional, comma-separated)").
				Placeholder("AAAA-1111,BBBB-2222").
				Value(&recoveryStr),
			huh.NewInput().
				Title("TOTP secret or setup URI (optional)").
				Value(&out.TOTP),
			huh.NewConfirm().
				Title("Save an existing password for this site?").
				Description("Not recommended. Stores a fixed password on disk until rotated.").
				Value(&out.SavePassword),
		),
	)
	if err := runNavForm(form, nil, false); err != nil {
		return SitePromptInput{}, err
	}

	out.Expires = strings.TrimSpace(out.Expires)
	out.Username = strings.TrimSpace(out.Username)
	out.Email = strings.TrimSpace(out.Email)
	out.Note = strings.TrimSpace(out.Note)
	out.TOTP = strings.TrimSpace(out.TOTP)
	out.RecoveryCodes = splitCommaNonEmpty(recoveryStr)
	return out, nil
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
