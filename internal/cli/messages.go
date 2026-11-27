package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/charmbracelet/lipgloss"
)

var (
	errStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	warnStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
)

// NoticeError represents error-like informational output (such as missing optional
// data, empty collections, or user-declined confirmations). It prints in yellow
// without an "error:" prefix and exits with status 0.
type NoticeError struct {
	Msg string
}

func (n *NoticeError) Error() string {
	return n.Msg
}

func noticef(format string, args ...any) error {
	return &NoticeError{Msg: fmt.Sprintf(format, args...)}
}

// FormatSentence capitalizes the first letter and ensures a trailing period.
func FormatSentence(msg string) string {
	s := strings.TrimSpace(msg)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	runes[0] = unicode.ToUpper(runes[0])
	s = string(runes)
	last := runes[len(runes)-1]
	if last != '.' && last != '!' && last != '?' {
		s += "."
	}
	return s
}

// PrintError renders err cleanly without an "error:" prefix, using yellow for
// NoticeError (exit code 0) and red for true errors (exit code 1).
func PrintError(w io.Writer, err error) int {
	if err == nil {
		return 0
	}
	msg := FormatSentence(err.Error())
	var notice *NoticeError
	if errors.As(err, &notice) {
		fmt.Fprintln(w, warnStyle.Render(msg))
		return 0
	}
	fmt.Fprintln(w, errStyle.Render(msg))
	return 1
}

func printWarning(w io.Writer, msg string) {
	fmt.Fprintln(w, warnStyle.Render(FormatSentence(msg)))
}
