package main

import (
	"fmt"
	"os"

	"github.com/jacoblockett/voidpass/internal/cli"
)

func main() {
	app := cli.NewDefaultApp()
	if err := app.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
