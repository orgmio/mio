package command

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"

	"github.com/orgmio/mio/v2/protocol"
)

type config struct {
	Log struct {
		Enable    bool   `toml:"enable"`
		Level     string `toml:"level"`
		Output    string `toml:"output"`
		Timestamp bool   `toml:"timestamp"`
	} `toml:"log"`
	In  *inbound  `toml:"inbounds"`
	Out *outbound `toml:"outbounds"`
}

type inbound struct {
	Listen     string  `toml:"listen"`
	ListenPort uint16  `toml:"listen_port"`
	Transport  string  `toml:"transport"`
	Dest       string  `toml:"dest"`
	DestPort   *uint16 `toml:"dest_port"`
	PrivateKey string  `toml:"private_key"`
	QUICCert   string  `toml:"quic_cert"`
	QUICKey    string  `toml:"quic_key"`
}

type outbound struct {
	SocksListen     string `toml:"socks_listen"`
	SocksListenPort uint16 `toml:"socks_listen_port"`
	Socks5UDP       bool   `toml:"socks5_udp"`
	Server          string `toml:"server"`
	ServerPort      uint16 `toml:"server_port"`
	PortRange       string `toml:"port_range"`
	JumpTime        string `toml:"jump_time"`
	jump            protocol.PortJump
	Transport       string `toml:"transport"`
	Dest            string `toml:"dest"`
	PublicKey       string `toml:"public_key"`
}

func Check() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:          "check",
		Short:        "Check configuration",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := loadConfig(path); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "Configuration OK")
			return err
		},
	}
	cmd.Flags().StringVarP(&path, "config", "c", "config.toml", "set configuration file path")
	return cmd
}

func loadConfig(path string) (*config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg config
	cfg.Log.Enable = true
	cfg.Log.Level = "info"
	decoder := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		// 配置可能含有私钥，报错只显示位置和字段，不回显原文。
		var unknown *toml.StrictMissingError
		if errors.As(err, &unknown) && len(unknown.Errors) > 0 {
			errs := make([]error, len(unknown.Errors))
			for i, field := range unknown.Errors {
				line, col := field.Position()
				errs[i] = fmt.Errorf("%s:%d:%d: unknown field %q", path, line, col, strings.Join(field.Key(), "."))
			}
			return nil, errors.Join(errs...)
		}
		var field *toml.DecodeError
		if errors.As(err, &field) {
			line, col := field.Position()
			if len(field.Key()) > 0 {
				return nil, fmt.Errorf("%s:%d:%d: invalid value for %q", path, line, col, strings.Join(field.Key(), "."))
			}
			return nil, fmt.Errorf("%s:%d:%d: invalid TOML syntax or field value", path, line, col)
		}
		return nil, fmt.Errorf("%s: cannot decode TOML (%T)", path, err)
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &cfg, nil
}

func (cfg *config) validate() error {
	switch cfg.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("log.level must be debug, info, warn or error")
	}
	if cfg.In == nil && cfg.Out == nil {
		return errors.New("missing [inbounds] or [outbounds]")
	}
	if in := cfg.In; in != nil {
		in.Transport = cmp.Or(in.Transport, "auto")
		if in.DestPort == nil {
			in.DestPort = new(in.ListenPort)
		}
		if _, err := netip.ParseAddr(in.Listen); err != nil {
			return errors.New("inbounds.listen must be an IP address")
		}
		switch {
		case in.ListenPort == 0:
			return errors.New("inbounds.listen_port must be 1-65535")
		case *in.DestPort == 0:
			return errors.New("inbounds.dest_port must be 1-65535")
		case !validTransport(in.Transport):
			return errors.New("inbounds.transport must be auto, tcp or udp")
		case !validHost(in.Dest):
			return errors.New("inbounds.dest must be a hostname or IP address")
		case !validKey(in.PrivateKey, ed25519.SeedSize):
			return errors.New("inbounds.private_key must be a 32-byte Ed25519 seed in unpadded base64url")
		case (in.QUICCert == "") != (in.QUICKey == ""):
			return errors.New("inbounds.quic_cert and inbounds.quic_key must both be set")
		}
		in.Dest = normalizeHost(in.Dest)
	}
	if out := cfg.Out; out != nil {
		out.Transport = cmp.Or(out.Transport, "auto")
		jump, err := protocol.ParsePortJump(out.PortRange, out.JumpTime)
		if err != nil {
			return fmt.Errorf("outbounds.%w", err)
		}
		out.jump = jump
		if _, err := netip.ParseAddr(out.SocksListen); err != nil {
			return errors.New("outbounds.socks_listen must be an IP address")
		}
		switch {
		case out.SocksListenPort == 0:
			return errors.New("outbounds.socks_listen_port must be 1-65535")
		case !validHost(out.Server):
			return errors.New("outbounds.server must be a hostname or IP address")
		case out.ServerPort == 0:
			return errors.New("outbounds.server_port must be 1-65535")
		case !validTransport(out.Transport):
			return errors.New("outbounds.transport must be auto, tcp or udp")
		case !validHost(out.Dest):
			return errors.New("outbounds.dest must be a hostname or IP address")
		case !validKey(out.PublicKey, ed25519.PublicKeySize):
			return errors.New("outbounds.public_key must be a 32-byte Ed25519 public key in unpadded base64url")
		}
		out.Dest = normalizeHost(out.Dest)
	}
	return nil
}

func validTransport(s string) bool {
	return s == "auto" || s == "tcp" || s == "udp"
}

func validKey(s string, size int) bool {
	enc := base64.RawURLEncoding.Strict()
	if len(s) != enc.EncodedLen(size) {
		return false
	}
	key, err := enc.DecodeString(s)
	return err == nil && len(key) == size
}

func normalizeHost(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	return strings.TrimSuffix(host, ".")
}

func validHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
