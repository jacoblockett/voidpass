package cli

import (
	"fmt"
	"io"
	"strings"
)

type kvRow struct {
	Label string
	Lines []string
}

func writeAlignedKV(w io.Writer, rows []kvRow) {
	maxLabel := 0
	for _, r := range rows {
		if len(r.Label) > maxLabel {
			maxLabel = len(r.Label)
		}
	}
	indent := strings.Repeat(" ", maxLabel+2)
	for _, r := range rows {
		if len(r.Lines) == 0 {
			continue
		}
		fmt.Fprintf(w, "%-*s  %s\n", maxLabel, r.Label, r.Lines[0])
		for _, line := range r.Lines[1:] {
			fmt.Fprintf(w, "%s%s\n", indent, line)
		}
	}
}
