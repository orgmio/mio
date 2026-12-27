package command

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/orgmio/mio/v2/protocol"
)

const client = `[outbounds]
socks_listen = "127.0.0.1"
socks_listen_port = 10808
server = "2001:db8::1"
server_port = 443
dest = "example.org"
public_key = "`

const server = `[inbounds]
listen = "::"
listen_port = 8443
dest = "example.org"
private_key = "`

func configs() (string, string) {
	seed := make([]byte, ed25519.SeedSize)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	encode := base64.RawURLEncoding.EncodeToString
	return client + encode(pub) + "\"\n", server + encode(seed) + "\"\n"
}

func writeConfig(t testing.TB, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfig(t *testing.T) {
	out, in := configs()
	cfg, err := loadConfig(writeConfig(t, out))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.In != nil || cfg.Out == nil || cfg.Out.Transport != "auto" || cfg.Out.Socks5UDP ||
		!cfg.Log.Enable || cfg.Log.Timestamp || cfg.Log.Level != "info" {
		t.Fatal("客户端默认配置错误")
	}
	cfg, err = loadConfig(writeConfig(t, in))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Out != nil || cfg.In == nil || cfg.In.Transport != "auto" || *cfg.In.DestPort != 8443 {
		t.Fatal("服务端默认配置错误")
	}

	data := in + "dest_port = 443\ntransport = 'tcp'\n" + out + `transport = "udp"
socks5_udp = true
[log]
enable = false
level = "warn"
output = "mio.log"
timestamp = true
`
	cfg, err = loadConfig(writeConfig(t, data))
	if err != nil {
		t.Fatal(err)
	}
	if *cfg.In.DestPort != 443 || cfg.In.Transport != "tcp" || cfg.Out.Transport != "udp" || !cfg.Out.Socks5UDP ||
		cfg.Log.Enable || !cfg.Log.Timestamp || cfg.Log.Level != "warn" || cfg.Log.Output != "mio.log" {
		t.Fatal("配置中的显式值未生效")
	}
}

func TestInvalidConfig(t *testing.T) {
	out, in := configs()
	for _, tc := range []struct{ name, data, want string }{
		{"empty", "", "missing"},
		{"level", out + "[log]\nlevel='trace'", "log.level"},
		{"unknown", in + "transprot='tcp'", "transprot"},
		{"type", out + "socks5_udp='yes'", "socks5_udp"},
		{"duplicate", in + "listen_port=444", "config.toml:"},
		{"address", strings.Replace(out, "127.0.0.1", "localhost", 1), "socks_listen"},
		{"server", strings.Replace(out, "2001:db8::1", "example.org:443", 1), "server"},
		{"dest", strings.Replace(in, "example.org", "https://example.org", 1), "dest"},
		{"port", in + "dest_port=0", "dest_port"},
		{"overflow", in + "dest_port=65536", "config.toml:"},
		{"negative", strings.Replace(out, "10808", "-1", 1), "config.toml:"},
		{"transport", in + "transport='tls'", "transport"},
		{"seed", server + "SECRET\"", "private_key"},
		{"syntax", server + "SECRET", "config.toml:"},
		{"padding", client + strings.Repeat("A", 43) + "=\"", "public_key"},
		{"trailing bits", client + strings.Repeat("A", 42) + "B\"", "public_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfig(writeConfig(t, tc.data))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("应报告 %s 且不泄露密钥，实际错误为 %v", tc.want, err)
			}
		})
	}
}

func TestUnknownConfigFields(t *testing.T) {
	path := writeConfig(t, `[log]
timestmp = true
[inbounds]
private_key = "SECRET"
  transprot = "tcp"
dest_prt = 443
[outbounds]
sock5_udp = false
`)
	_, err := loadConfig(path)
	want := strings.Join([]string{
		path + `:2:1: unknown field "log.timestmp"`,
		path + `:5:3: unknown field "inbounds.transprot"`,
		path + `:6:1: unknown field "inbounds.dest_prt"`,
		path + `:8:1: unknown field "outbounds.sock5_udp"`,
	}, "\n")
	if err == nil || err.Error() != want {
		t.Fatalf("配置错误 = %v，期望 %s", err, want)
	}
}

func TestCheck(t *testing.T) {
	out, in := configs()
	for flag, data := range map[string]string{"-c": out, "--config": in} {
		var output strings.Builder
		cmd := Check()
		cmd.SetOut(&output)
		cmd.SetArgs([]string{flag, writeConfig(t, data)})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if output.String() != "Configuration OK\n" {
			t.Fatal("检查成功时输出不符合预期")
		}
	}
}

func BenchmarkLoadConfig(b *testing.B) {
	out, in := configs()
	for name, data := range map[string]string{"client": out, "server": in} {
		b.Run(name, func(b *testing.B) {
			path := writeConfig(b, data)
			for b.Loop() {
				if _, err := loadConfig(path); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestPortJumpConfig(t *testing.T) {
	out, _ := configs()
	defaultJump, err := protocol.ParsePortJump("1-65535", "30s")
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"", "jump_time='30s'", "jump_time='30m'", "jump_time='1h'", "jump_time='3s'", "jump_time='30s-60s'", "jump_time='3s-1h'"} {
		cfg, err := loadConfig(writeConfig(t, out+"port_range='1-65535'\n"+extra))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Out.PortRange != "1-65535" {
			t.Fatal("端口范围未加载")
		}
		if (cfg.Out.jump == defaultJump) != (extra == "" || extra == "jump_time='30s'") {
			t.Fatalf("跳跃间隔未生效 %q", extra)
		}
	}
	for _, extra := range []string{"port_range='0-1'", "port_range='2-1'", "port_range='1-1'", "port_range='443'", "port_range='1-65536'", "port_range='1-2-3'", "jump_time='30s'"} {
		if _, err := loadConfig(writeConfig(t, out+extra)); err == nil {
			t.Errorf("错误接受 %s", extra)
		}
	}
	for _, d := range []string{"0s", "-1s", "30", "1h1s", "bad", "2999ms", "2s-5s", "60s-30s", "3s-1h1s", "3s-", "3s-5s-7s"} {
		if _, err := loadConfig(writeConfig(t, out+"port_range='7891-9527'\njump_time='"+d+"'")); err == nil || !strings.Contains(err.Error(), "jump_time") {
			t.Errorf("jump_time=%s: %v", d, err)
		}
	}
}

func TestQUICCertConfig(t *testing.T) {
	_, in := configs()
	cfg, err := loadConfig(writeConfig(t, in+"quic_cert='/path/cert.pem'\nquic_key='/path/key.pem'\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.In.QUICCert != "/path/cert.pem" || cfg.In.QUICKey != "/path/key.pem" {
		t.Fatalf("unexpected cert config: %q %q", cfg.In.QUICCert, cfg.In.QUICKey)
	}
	for _, extra := range []string{"quic_cert='/path/cert.pem'\n", "quic_key='/path/key.pem'\n"} {
		if _, err := loadConfig(writeConfig(t, in+extra)); err == nil || !strings.Contains(err.Error(), "quic_cert") {
			t.Errorf("expected error for %q, got %v", extra, err)
		}
	}
}

func TestNormalizeTrailingDotDest(t *testing.T) {
	out, in := configs()
	out = strings.Replace(out, `dest = "example.org"`, `dest = "example.org."`, 1)
	in = strings.Replace(in, `dest = "example.org"`, `dest = "example.org."`, 1)
	cfg, err := loadConfig(writeConfig(t, in+out))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.In.Dest != "example.org" || cfg.Out.Dest != "example.org" {
		t.Fatalf("未归一化尾随点号: in=%q out=%q", cfg.In.Dest, cfg.Out.Dest)
	}
}
