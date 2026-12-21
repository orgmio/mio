package command

import (
	"os"

	"github.com/spf13/cobra"
)

func Execute() {
	root := &cobra.Command{Use: "mio"}
	root.AddCommand(newVersionCommand())
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
