package main

import (
	"os"

	"github.com/jacoblockett/voidpass/internal/cli"
)

func main() {
	app := cli.NewDefaultApp()
	if err := app.Run(os.Args[1:]); err != nil {
		code := cli.PrintError(os.Stderr, err)
		if code != 0 {
			os.Exit(code)
		}
	}
}
