package ui

import (
	"errors"
	"os"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
)

var (
	// ErrBack is returned when the user presses Backspace to navigate to the previous prompt.
	ErrBack = errors.New("back")
	// ErrExit is returned when the user presses Esc or Ctrl+C to exit the interactive interface.
	ErrExit = errors.New("exit")
)

type navModel struct {
	form       *huh.Form
	canGoBack  func() bool
	wentBack   bool
	exited     bool
	footerHint string
}

func (m *navModel) Init() tea.Cmd {
	return m.form.Init()
}

func (m *navModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if km, ok := msg.(tea.KeyMsg); ok {
		switch km.Type {
		case tea.KeyEsc, tea.KeyCtrlC:
			m.exited = true
			return m, tea.Quit
		case tea.KeyBackspace:
			if m.canGoBack != nil && m.canGoBack() {
				m.wentBack = true
				return m, tea.Quit
			}
		}
	}

	next, cmd := m.form.Update(msg)
	if f, ok := next.(*huh.Form); ok {
		m.form = f
	}
	if m.form.State == huh.StateCompleted {
		return m, tea.Quit
	}
	if m.form.State == huh.StateAborted {
		m.exited = true
		return m, tea.Quit
	}
	return m, cmd
}

func (m *navModel) View() string {
	v := m.form.View()
	if m.footerHint != "" && m.form.State == huh.StateNormal && !m.wentBack && !m.exited {
		return v + "\n" + m.footerHint + "\n"
	}
	return v
}

func runNavForm(form *huh.Form, canGoBack func() bool, showBackHint bool) error {
	hint := "esc: exit"
	if showBackHint {
		hint = "backspace: back  |  esc: exit"
	}
	m := &navModel{
		form:       form,
		canGoBack:  canGoBack,
		footerHint: hint,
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
