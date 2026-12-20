package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/orgmio/mio/protocol"
)

func TestNodeInfo(t *testing.T) {
	private, public, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	cfg := `[inbounds]
listen = "0.0.0.0"
listen_port=23456 # custom port
dest = "one.one.one.one"
private_key = "` + private + `"
`
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	cmd, _, err := mainCommand.Find([]string{"node-info"})
	if err != nil {
		t.Fatal(err)
	}
	old := configPath
	configPath = path
	var out bytes.Buffer
	cmd.SetOut(&out)
	t.Cleanup(func() {
		configPath = old
		cmd.SetOut(nil)
	})
	if err := cmd.RunE(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if out.String() != "23456 one.one.one.one "+public+"\n" {
		t.Fatal("unexpected node-info output")
	}
	if err := cmd.Flags().Set("details", "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Flags().Set("details", "false") })
	for _, tc := range []struct{ extra, want string }{
		{"", "auto 23456"},
		{"transport='tcp'\ndest_port=8443\n", "tcp 8443"},
		{"transport='udp'\ndest_port=443\n", "udp 443"},
	} {
		if err := os.WriteFile(path, []byte(cfg+tc.extra), 0600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := cmd.RunE(cmd, nil); err != nil {
			t.Fatal(err)
		}
		if out.String() != "23456 one.one.one.one "+public+" "+tc.want+"\n" {
			t.Fatalf("expected details ending in %q", tc.want)
		}
	}
}
