package command

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLogHandlerFormatting(t *testing.T) {
	var console bytes.Buffer
	h := newLogHandler(&console, slog.LevelInfo, false, false, false)
	logger := slog.New(h)
	logger.Debug("hidden")
	logger.Info("inbound/tcp: hello\nworld", "k", "v\r1")
	out := console.String()
	if strings.Contains(out, "hidden") {
		t.Fatalf("debug message leaked: %q", out)
	}
	if !strings.HasPrefix(out, "INFO[") || !strings.Contains(out, `inbound/tcp: hello\nworld k=v\r1`) {
		t.Fatalf("unexpected console log format: %q", out)
	}

	var colored bytes.Buffer
	ch := newLogHandler(&colored, slog.LevelDebug, false, false, true)
	clog := slog.New(ch)
	clog.Debug("d")
	clog.Info("i")
	clog.Warn("w")
	clog.Error("e")
	cOut := colored.String()
	for _, want := range []string{"\x1b[37mDEBUG\x1b[0m[", "\x1b[36mINFO\x1b[0m[", "\x1b[33mWARN\x1b[0m[", "\x1b[31mERROR\x1b[0m["} {
		if !strings.Contains(cOut, want) {
			t.Fatalf("missing ANSI level color %q in %q", want, cOut)
		}
	}

	var fileBuf bytes.Buffer
	fh := newLogHandler(&fileBuf, slog.LevelWarn, false, true, false)
	slog.New(fh).Warn("disk")
	if got := fileBuf.String(); got != "WARN disk\n" {
		t.Fatalf("file log without timestamp = %q, want %q", got, "WARN disk\n")
	}

	var tsBuf bytes.Buffer
	th := newLogHandler(&tsBuf, slog.LevelInfo, true, true, false)
	slog.New(th).Info("stamped")
	if !strings.Contains(tsBuf.String(), " INFO stamped\n") {
		t.Fatalf("timestamped log = %q", tsBuf.String())
	}

	var bridgeBuf bytes.Buffer
	closeConsole, err := setupLog(logConfig{Enable: true, Level: "warn", Timestamp: false}, &bridgeBuf)
	if err != nil {
		t.Fatal(err)
	}
	slog.Info("filtered-info")
	log.Print("stdlog-warning")
	if err := closeConsole(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bridgeBuf.String(), "filtered-info") || !strings.Contains(bridgeBuf.String(), "WARN[") || !strings.Contains(bridgeBuf.String(), "stdlog-warning") {
		t.Fatalf("unexpected bridged console log: %q", bridgeBuf.String())
	}

	logPath := filepath.Join(t.TempDir(), "mio.log")
	closeFn, err := setupLog(logConfig{Enable: true, Level: "info", Output: logPath, Timestamp: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	slog.Info("written-to-file")
	if err := closeFn(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(data), "written-to-file") {
		t.Fatalf("log file content = %q, err = %v", data, err)
	}
}

func TestRunCommandQUICEndToEnd(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privStr := base64.RawURLEncoding.EncodeToString(priv.Seed())
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

	// 找空闲端口用于 QUIC 服务端与 SOCKS5 客户端
	udpProbe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	serverPort := uint16(udpProbe.LocalAddr().(*net.UDPAddr).Port)
	_ = udpProbe.Close()

	tcpProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksPort := uint16(tcpProbe.Addr().(*net.TCPAddr).Port)
	_ = tcpProbe.Close()

	// 本地回声目标
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	destPort := uint16(443)
	cfg := &config{
		In: &inbound{
			Listen:     "127.0.0.1",
			ListenPort: serverPort,
			Transport:  "udp",
			Dest:       "example.com",
			DestPort:   &destPort,
			PrivateKey: privStr,
		},
		Out: &outbound{
			SocksListen:     "127.0.0.1",
			SocksListenPort: socksPort,
			Socks5UDP:       true,
			Server:          "127.0.0.1",
			ServerPort:      serverPort,
			Transport:       "udp",
			Dest:            "example.com",
			PublicKey:       pubStr,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runConfig(ctx, cfg) }()

	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(socksPort)))
	var conn net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("tcp", socksAddr, 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("dial SOCKS5 failed: %v", err)
	}
	defer conn.Close()

	// SOCKS5 无认证握手 + CONNECT 回声目标
	echoAddr := echoLn.Addr().(*net.TCPAddr)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
		t.Fatalf("SOCKS5 greeting = %v, %v", greet, err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(echoAddr.Port >> 8), byte(echoAddr.Port)}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT reply = %v, %v", rep, err)
	}

	msg := []byte("hello-from-mio-run")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runConfig exit error: %v", err)
	}
}

func TestRunAutoDegradesWhenUDPUnavailable(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privStr := base64.RawURLEncoding.EncodeToString(priv.Seed())

	// 预先占用 UDP 端口，使 QUIC 绑定失败，验证 auto 模式继续提供 TCP 监听。
	blocker, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	port := uint16(blocker.LocalAddr().(*net.UDPAddr).Port)
	destPort := uint16(443)

	cfg := &config{
		In: &inbound{
			Listen:     "127.0.0.1",
			ListenPort: port,
			Transport:  "auto",
			Dest:       "example.com",
			DestPort:   &destPort,
			PrivateKey: privStr,
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runConfig(ctx, cfg) }()

	// 确认 TCP 端口仍然成功拉起并可连接
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	var c net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err = net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("expected TCP inbound to stay up when UDP port blocked: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runConfig error: %v", err)
	}
}
