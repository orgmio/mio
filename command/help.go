package command

import (
	"os"

	"github.com/spf13/cobra"
)

func Execute() {
	root := &cobra.Command{Use: "mio"}
	root.AddCommand(Check(), Keygen(), Run(), getVersion())
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
