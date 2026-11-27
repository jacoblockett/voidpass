package cli

import (
	"fmt"

	"github.com/jacoblockett/voidpass/internal/ruleset"
	"github.com/spf13/pflag"
)

func (a *App) cmdGenerate(args []string) error {
	fs := pflag.NewFlagSet("generate", pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		length   int
		printOut bool
	)
	fs.IntVarP(&length, "length", "l", 12, "password length")
	fs.BoolVarP(&printOut, "print", "p", false, "print password to stdout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if length < 1 {
		return fmt.Errorf("length must be >= 1")
	}

	pw, err := ruleset.Generate(ruleset.Ruleset{
		Length:  length,
		Charset: ruleset.PresetAlnum,
	}, nil)
	if err != nil {
		return err
	}

	if printOut {
		fmt.Fprintln(a.Stdout, pw)
	}
	if a.CopyToClipboard != nil {
		if err := a.CopyToClipboard(pw); err != nil {
			if !printOut {
				return fmt.Errorf("copy password to clipboard failed (%v); rerun with --print to output to stdout", err)
			}
		} else if !printOut {
			fmt.Fprintln(a.Stderr, "Generated password copied to clipboard.")
		}
	}
	return nil
}
