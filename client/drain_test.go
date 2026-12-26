package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/orgmio/mio/v2/protocol"
	"github.com/orgmio/mio/v2/server"
)

func TestSoftDrain(t *testing.T) {
	tcp, q := &fakePath{}, &fakePath{}
	started, resume := make(chan struct{}), make(chan struct{})
	a, b := net.Pipe()
	defer b.Close()
	q.onDial = func(ctx context.Context, _ string) (net.Conn, error) {
		close(started)
		select {
		case <-resume:
			return a, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r, err := NewRouter(RouterConfig{TCP: tcp, DisableNetMonitor: true, DialQUIC: func(context.Context) (PathSession, error) { return q, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.promoteQUIC(q, time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	u, err := r.OpenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan net.Conn, 1)
	go func() {
		c, e := r.DialTCP(ctx, "example.com:443")
		if e != nil {
			t.Error(e)
		}
		result <- c
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for range 3 {
		r.ReportQUICQuality(.25, time.Millisecond)
	}
	close(resume)
	c := <-result
	if c == nil {
		t.Fatal("在途建流失败")
	}
	defer c.Close()
	next, err := r.DialTCP(ctx, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if tcp.dialCount.Load() != 1 || q.Closed() {
		t.Fatal("软降级应让新请求走 TCP 并保留原会话")
	}
	if err := u.Close(); err != nil {
		t.Fatal(err)
	}
	if err := u.Close(); err != nil {
		t.Fatal(err)
	}
	if q.Closed() {
		t.Fatal("重复关闭 UDP 关联提前释放了 TCP 流")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if !q.Closed() {
		t.Fatal("最后一条流关闭后没有回收 QUIC")
	}
}

func TestSoftDrainDownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	tls, err := protocol.QUICServerTLS(encode(key.Seed()), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", tls, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	certHash, err := protocol.QUICServerCertHash(tls)
	if err != nil {
		t.Fatal(err)
	}
	go server.ServeQUIC(ctx, ln, "127.0.0.1", "127.0.0.1:1", encode(key.Seed()), certHash, nil)
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	r, err := NewRouter(RouterConfig{TCP: &fakePath{}, Server: ln.Addr().String(), Dest: "127.0.0.1", PublicKey: encode(pub), DisableNetMonitor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	q, err := r.cfg.DialQUIC(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.promoteQUIC(q, time.Millisecond)
	c, err := r.DialTCP(ctx, target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := target.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if i == 2 {
			for range 3 {
				r.ReportQUICQuality(.25, time.Millisecond)
			}
			if r.State() != StateQUICBroken {
				t.Fatal("未触发软降级")
			}
		}
		data := bytes.Repeat([]byte{byte(i)}, 32<<10)
		if _, err := peer.Write(data); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(data))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf, data) {
			t.Fatal("在途数据损坏")
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if !q.Closed() {
		t.Fatal("会话未回收")
	}
}
