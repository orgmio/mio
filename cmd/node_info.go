package cmd

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

func init() {
	mainCommand.AddCommand(&cobra.Command{
		Use:   "node-info",
		Short: "Print the server port, destination and public key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := configPath
			if path == "" {
				path = defaultConfigPath
			}
			cfg, err := config.Load(path)
			if err != nil {
				return err
			}
			in := cfg.Inbounds
			if in == nil || strings.ContainsAny(in.Dest, " \t\r\n") {
				return fmt.Errorf("expected a server configuration with a single destination host")
			}
			key, err := protocol.ParsePrivateKey(in.PrivateKey)
			if err != nil {
				return err
			}
			pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
			_, err = fmt.Fprintln(cmd.OutOrStdout(), in.ListenPort, in.Dest, pub)
			return err
		},
	})
}
