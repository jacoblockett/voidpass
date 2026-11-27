package cli

import (
	"fmt"
	"io"

	"github.com/spf13/pflag"
)

type argDoc struct {
	Name string
	Desc string
}

// configureFlagSet attaches a full usage formatter (syntax, summary, positional
// arguments, and flags) to fs and directs help output cleanly to stdout.
func (a *App) configureFlagSet(fs *pflag.FlagSet, usage, summary string, posArgs []argDoc) {
	fs.SetOutput(a.Stdout)
	fs.Usage = func() {
		printCommandHelp(a.Stdout, fs, usage, summary, posArgs)
	}
}

func printCommandHelp(w io.Writer, fs *pflag.FlagSet, usage, summary string, posArgs []argDoc) {
	fmt.Fprintf(w, "Usage:\n  %s\n", usage)
	if summary != "" {
		fmt.Fprintf(w, "\n%s\n", summary)
	}
	if len(posArgs) > 0 {
		fmt.Fprintln(w, "\nArguments:")
		rows := make([]kvRow, len(posArgs))
		for i, arg := range posArgs {
			rows[i] = kvRow{Label: "  " + arg.Name, Lines: []string{arg.Desc}}
		}
		writeAlignedKV(w, rows)
	}
	if fs != nil && fs.HasAvailableFlags() {
		fmt.Fprintln(w, "\nFlags:")
		fmt.Fprint(w, fs.FlagUsages())
	}
}
