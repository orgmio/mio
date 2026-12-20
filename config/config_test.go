package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/orgmio/mio/protocol"
)

func TestLoad(t *testing.T) {
	private, public, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	in := `[inbounds]
listen=" 127.0.0.1 "
listen_port=1
dest=" example.org "
private_key="` + private + `"
`
	out := `[outbounds]
socks_listen=" ::1 "
socks_listen_port=65535
server=" localhost "
server_port=443
dest=" example.org "
public_key="` + public + `"
`
	path := filepath.Join(t.TempDir(), "config.toml")
	if _, err := Load(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	load := func(t *testing.T, raw string) (Config, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	t.Run("server only", func(t *testing.T) {
		c, err := load(t, "[log]\nenable=false\n"+in)
		if err != nil {
			t.Fatal(err)
		}
		if !c.HasServer() || c.HasClient() || c.Log.Enable {
			t.Fatal("unexpected service or log settings")
		}
	})
	t.Run("defaults", func(t *testing.T) {
		c, err := load(t, in+out)
		if err != nil {
			t.Fatal(err)
		}
		if !c.HasServer() || !c.HasClient() || c.Log != (Log{Enable: true, Level: "info"}) {
			t.Fatal("unexpected service or log defaults")
		}
		if c.Inbounds.Transport != TransportAuto || c.Outbounds.Transport != TransportAuto || c.Outbounds.Socks5UDP || c.Inbounds.DestPort != 0 {
			t.Fatal("unexpected transport defaults")
		}
		if c.Inbounds.Listen != "127.0.0.1" || c.Outbounds.SocksListen != "::1" || c.Outbounds.Server != "localhost" || c.Inbounds.Dest != "example.org" || c.Outbounds.Dest != c.Inbounds.Dest {
			t.Fatal("whitespace in endpoint")
		}
	})
	for _, mode := range []Transport{TransportTCP, TransportUDP, "auto"} {
		t.Run(string(mode), func(t *testing.T) {
			setting := "transport='" + string(mode) + "'\n"
			c, err := load(t, in+setting+"dest_port=65535\n"+out+setting+"socks5_udp=true\n")
			if err != nil {
				t.Fatal(err)
			}
			want := mode
			if mode == "auto" {
				want = TransportAuto
			}
			if c.Inbounds.Transport != want || c.Outbounds.Transport != want || !c.Outbounds.Socks5UDP || c.Inbounds.DestPort != 65535 {
				t.Fatal("mode/port mismatch")
			}
		})
	}
	for _, tc := range []struct{ name, raw, want string }{
		{"empty", "", "configuration must set"},
		{"bad TOML", "[log", "decode config"},
		{"unknown", in + "bad_field=1", "inbounds.bad_field"},
		{"log", "[log]\nlevel='invalid'\n" + in, "level"},
		{"inbound mode", in + "transport='quic'", "transport"},
		{"outbound mode", out + "transport='bad'", "transport"},
		{"listen", strings.Replace(in, "127.0.0.1", "", 1), "listen"},
		{"listen port", strings.Replace(in, "port=1", "port=0", 1), "listen_port"},
		{"server dest", strings.Replace(in, "example.org", "", 1), "dest"},
		{"dest port", in + "dest_port=65536", "dest_port"},
		{"private missing", strings.Replace(in, private, "", 1), "private_key"},
		{"private invalid", strings.Replace(in, private, "bad", 1), "private_key"},
		{"socks", strings.Replace(out, "::1", "", 1), "socks_listen"},
		{"socks port", strings.Replace(out, "65535", "65536", 1), "socks_listen_port"},
		{"server", strings.Replace(out, "localhost", "", 1), "server"},
		{"server port", strings.Replace(out, "443", "-1", 1), "server_port"},
		{"client dest", strings.Replace(out, "example.org", "", 1), "dest"},
		{"public missing", strings.Replace(out, public, "", 1), "public_key"},
		{"public invalid", strings.Replace(out, public, "bad", 1), "public_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.raw)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error mentioning %q", tc.want)
			}
			if strings.Contains(err.Error(), private) || strings.Contains(err.Error(), public) {
				t.Fatal("key in error message")
			}
		})
	}
}
