package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

func TestSiteMenuCarouselWrapAround(t *testing.T) {
	// With 0 custom rulesets, Ruleset (idx 0) and divider (idx 8) are disabled.
	m := newSiteMenuModel("example.com", SitePromptInput{}, nil, "", true)
	if m.items[m.cursor].key != "expires" {
		t.Fatalf("expected initial cursor on expires, got %q", m.items[m.cursor].key)
	}

	// Pressing Up from first enabled item wraps around to Save.
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.items[m.cursor].key != "save" {
		t.Fatalf("expected Up from top to wrap to save, got %q", m.items[m.cursor].key)
	}

	// Pressing Down from Save wraps back to expires (skipping disabled Ruleset).
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.items[m.cursor].key != "expires" {
		t.Fatalf("expected Down from save to wrap to expires, got %q", m.items[m.cursor].key)
	}

	// With custom rulesets available, Save wraps to ruleset and ruleset wraps to Save.
	mWithRS := newSiteMenuModel("example.com", SitePromptInput{}, []string{"bank"}, "", false)
	if mWithRS.items[mWithRS.cursor].key != "ruleset" {
		t.Fatalf("expected initial cursor on ruleset, got %q", mWithRS.items[mWithRS.cursor].key)
	}
	// When allowBack is false, Shift+Tab must NOT exit or abort the menu.
	mWithRS.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if mWithRS.done || mWithRS.wentBack || mWithRS.exited {
		t.Fatalf("expected Shift+Tab to be ignored when allowBack is false")
	}
	mWithRS.Update(tea.KeyMsg{Type: tea.KeyUp})
	if mWithRS.items[mWithRS.cursor].key != "save" {
		t.Fatalf("expected Up from ruleset to wrap to save, got %q", mWithRS.items[mWithRS.cursor].key)
	}
	mWithRS.Update(tea.KeyMsg{Type: tea.KeyDown})
	if mWithRS.items[mWithRS.cursor].key != "ruleset" {
		t.Fatalf("expected Down from save to wrap to ruleset, got %q", mWithRS.items[mWithRS.cursor].key)
	}
}

func pumpCmd(m tea.Model, cmd tea.Cmd, depth int) {
	if cmd == nil || depth > 8 {
		return
	}
	ch := make(chan tea.Msg, 1)
	go func() { ch <- cmd() }()
	var msg tea.Msg
	select {
	case msg = <-ch:
	case <-time.After(15 * time.Millisecond):
		return
	}
	if msg == nil {
		return
	}
	if _, quit := msg.(tea.QuitMsg); quit {
		return
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			pumpCmd(m, sub, depth+1)
		}
		return
	}
	_, next := m.Update(msg)
	pumpCmd(m, next, depth+1)
}

func sendKey(m tea.Model, km tea.KeyMsg) {
	_, cmd := m.Update(km)
	pumpCmd(m, cmd, 0)
}

func TestExpirationCombinedPromptScreen(t *testing.T) {
	numStr := "90"
	unit := "d"
	form, numField := buildExpirationForm(&numStr, &unit)
	form.WithShowHelp(false)
	m := &navModel{
		form:               form,
		firstField:         numField,
		showBack:           true,
		completeFirstEnter: func() bool { return strings.TrimSpace(numStr) == "" },
	}
	pumpCmd(m, m.Init(), 0)

	view := m.View()
	if !strings.Contains(view, "Remind me to rotate this password every (number):") || !strings.Contains(view, "Unit:") {
		t.Fatalf("expected both prompts on the same screen, got:\n%s", view)
	}

	// Enter on valid number moves focus to Unit on the same screen.
	sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.done || m.form.GetFocusedField() == numField {
		t.Fatalf("expected Enter to advance focus to Unit selector")
	}

	// Shift+Tab on Unit moves focus back to number input.
	sendKey(m, tea.KeyMsg{Type: tea.KeyShiftTab})
	if m.done || m.wentBack || m.form.GetFocusedField() != numField {
		t.Fatalf("expected Shift+Tab on Unit to return focus to number input")
	}

	// Shift+Tab on number input returns ErrBack.
	sendKey(m, tea.KeyMsg{Type: tea.KeyShiftTab})
	if !m.wentBack || !m.done {
		t.Fatalf("expected Shift+Tab on first field to trigger wentBack")
	}

	// Clearing existing number and pressing Enter completes immediately.
	numStr = "90"
	unit = "d"
	form2, numField2 := buildExpirationForm(&numStr, &unit)
	form2.WithShowHelp(false)
	m2 := &navModel{
		form:               form2,
		firstField:         numField2,
		showBack:           true,
		completeFirstEnter: func() bool { return strings.TrimSpace(numStr) == "" },
	}
	pumpCmd(m2, m2.Init(), 0)
	sendKey(m2, tea.KeyMsg{Type: tea.KeyBackspace})
	sendKey(m2, tea.KeyMsg{Type: tea.KeyBackspace})
	sendKey(m2, tea.KeyMsg{Type: tea.KeyEnter})
	if !m2.done || m2.wentBack || m2.exited || strings.TrimSpace(numStr) != "" {
		t.Fatalf("expected blank Enter to submit immediately, numStr=%q done=%v wentBack=%v exited=%v", numStr, m2.done, m2.wentBack, m2.exited)
	}
}

func TestRulesetMenuUnprefilledAndWrapAround(t *testing.T) {
	items := buildRulesetTopItems(0, "", nil)
	if items[0].hint != "" || items[1].hint != "" || items[2].hint != "" {
		t.Fatalf("expected unprefilled empty hints on new ruleset, got %+v", items)
	}
	m := newRulesetMenuModel("Configure ruleset:", items, "", false, "")
	if m.items[m.cursor].key != "length" {
		t.Fatalf("expected cursor on length, got %q", m.items[m.cursor].key)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.items[m.cursor].key != "save" {
		t.Fatalf("expected Up from length to wrap to save, got %q", m.items[m.cursor].key)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.items[m.cursor].key != "length" {
		t.Fatalf("expected Down from save to wrap to length, got %q", m.items[m.cursor].key)
	}
}
