package ui

import (
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
)

var (
	// ErrBack is returned when the user presses Backspace to navigate to the previous prompt.
	ErrBack = errors.New("back")
	// ErrExit is returned when the user presses Esc or Ctrl+C to exit the interactive interface.
	ErrExit = errors.New("exit")
)

var (
	backKeyBind = key.NewBinding(key.WithKeys("backspace"), key.WithHelp("backspace", "back"))
	exitKeyBind = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "exit"))
)

type navModel struct {
	form      *huh.Form
	canGoBack func() bool
	showBack  bool
	wentBack  bool
	exited    bool
	done      bool
}

func (m *navModel) Init() tea.Cmd {
	return m.form.Init()
}

func (m *navModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if km, ok := msg.(tea.KeyMsg); ok {
		switch km.Type {
		case tea.KeyEsc, tea.KeyCtrlC:
			m.exited = true
			m.done = true
			return m, tea.Quit
		case tea.KeyBackspace:
			if m.canGoBack != nil && m.canGoBack() {
				m.wentBack = true
				m.done = true
				return m, tea.Quit
			}
		}
	}

	next, cmd := m.form.Update(msg)
	if f, ok := next.(*huh.Form); ok {
		m.form = f
	}
	if m.form.State == huh.StateCompleted {
		m.done = true
		return m, tea.Quit
	}
	if m.form.State == huh.StateAborted {
		m.exited = true
		m.done = true
		return m, tea.Quit
	}
	return m, cmd
}

func (m *navModel) View() string {
	// Returning empty on exit/transition makes Bubble Tea erase its rendered lines
	// cleanly in place so navigating forward or back never stacks stale prompts.
	if m.done || m.wentBack || m.exited || m.form.State != huh.StateNormal {
		return ""
	}

	body := strings.TrimRight(m.form.View(), "\n")
	if len(m.form.Errors()) > 0 {
		return body
	}

	binds := slices.Clone(m.form.KeyBinds())
	if m.showBack {
		binds = append(binds, backKeyBind)
	}
	binds = append(binds, exitKeyBind)

	helpView := m.form.Help().ShortHelpView(binds)
	if helpView == "" {
		return body
	}
	return body + "\n\n" + helpView
}

func runNavForm(form *huh.Form, canGoBack func() bool, showBackHint bool) error {
	// Hide huh's built-in footer so navModel renders a single unified native help
	// line containing backspace/esc hints inline with huh's own keybindings.
	form.WithShowHelp(false)

	m := &navModel{
		form:      form,
		canGoBack: canGoBack,
		showBack:  showBackHint,
	}
	finalModel, err := tea.NewProgram(m, tea.WithOutput(os.Stderr)).Run()
	if err != nil {
		return err
	}
	res := finalModel.(*navModel)
	if res.exited {
		return ErrExit
	}
	if res.wentBack {
		return ErrBack
	}
	if res.form.State == huh.StateAborted {
		return ErrExit
	}
	return nil
}
