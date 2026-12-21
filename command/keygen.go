package command

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/spf13/cobra"
)

func Keygen() *cobra.Command {
	return &cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 identity key pair",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return fmt.Errorf("generate Ed25519 key pair: %w", err)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "PrivateKey: %s\nPublicKey: %s\n",
				base64.RawURLEncoding.EncodeToString(private.Seed()),
				base64.RawURLEncoding.EncodeToString(public))
			return err
		},
	}
}
