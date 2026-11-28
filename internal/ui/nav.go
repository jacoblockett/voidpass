package ui

import (
	"errors"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
)

var (
	// ErrBack is returned when the user presses Shift+Tab to navigate to the previous prompt.
	ErrBack = errors.New("back")
	// ErrExit is returned when the user presses Esc or Ctrl+C to exit the interactive interface.
	ErrExit = errors.New("exit")
)

var (
	backKeyBind = key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "back"))
	exitKeyBind = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "exit"))
)

type navModel struct {
	form               *huh.Form
	firstField         huh.Field
	showBack           bool
	completeFirstEnter func() bool
	wentBack           bool
	exited             bool
	done               bool
}

func (m *navModel) Init() tea.Cmd {
	return m.form.Init()
}

func (m *navModel) formHandlesEsc() bool {
	for _, b := range m.form.KeyBinds() {
		if b.Enabled() && key.Matches(tea.KeyMsg{Type: tea.KeyEsc}, b) {
			return true
		}
	}
	return false
}

func (m *navModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if km, ok := msg.(tea.KeyMsg); ok {
		switch km.Type {
		case tea.KeyCtrlC:
			m.exited = true
			m.done = true
			return m, tea.Quit
		case tea.KeyEsc:
			if !m.formHandlesEsc() {
				m.exited = true
				m.done = true
				return m, tea.Quit
			}
		case tea.KeyShiftTab:
			if !m.formHandlesEsc() && (m.firstField == nil || m.form.GetFocusedField() == m.firstField) {
				if m.showBack {
					m.wentBack = true
					m.done = true
					return m, tea.Quit
				}
				return m, nil
			}
		case tea.KeyEnter:
			if m.completeFirstEnter != nil && m.form.GetFocusedField() == m.firstField && m.completeFirstEnter() {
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
	if m.done || m.wentBack || m.exited || m.form.State != huh.StateNormal {
		return ""
	}

	body := strings.TrimRight(m.form.View(), "\n")
	if len(m.form.Errors()) > 0 {
		return body
	}

	rawBinds := m.form.KeyBinds()
	binds := make([]key.Binding, 0, len(rawBinds)+2)
	hasBack := false
	for _, b := range rawBinds {
		if !b.Enabled() {
			continue
		}
		if b.Help().Key == "shift+tab" {
			if !m.showBack && (m.firstField == nil || m.form.GetFocusedField() == m.firstField) {
				continue
			}
			hasBack = true
		}
		binds = append(binds, b)
	}
	if m.showBack && !hasBack && !m.formHandlesEsc() {
		binds = append(binds, backKeyBind)
	}
	if !m.formHandlesEsc() {
		binds = append(binds, exitKeyBind)
	}

	helpView := m.form.Help().ShortHelpView(binds)
	if helpView == "" {
		return body
	}
	return body + "\n\n" + helpView
}

// runNavForm runs a huh.Form with Shift+Tab go-back (respecting multi-field
// progression when firstField is provided), Esc clean exit, unified native
// help hints, and in-place clearing on transition.
func runNavForm(form *huh.Form, firstField huh.Field, allowBack bool) error {
	return runNavFormWithEarlyComplete(form, firstField, allowBack, nil)
}

func runNavFormWithEarlyComplete(form *huh.Form, firstField huh.Field, allowBack bool, completeFirstEnter func() bool) error {
	form.WithShowHelp(false)

	m := &navModel{
		form:               form,
		firstField:         firstField,
		showBack:           allowBack,
		completeFirstEnter: completeFirstEnter,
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
