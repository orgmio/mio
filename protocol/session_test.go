package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"testing"
)

func testServer(t *testing.T, handle func(context.Context, *Conn) error) *Server {
	t.Helper()
	s, err := NewServer(base64.RawURLEncoding.EncodeToString(make([]byte, 32)), handle)
	requireOK(t, err)
	return s
}

func TestSession(t *testing.T) {
	server := testServer(t, func(context.Context, *Conn) error { t.Fatal("不应进入回调"); return nil })
	client, site := [32]byte{1}, [32]byte{2}
	salt := saltFor(client, site)
	k, err := boot(server.pub, salt)
	requireOK(t, err)
	local, err := ephemeral()
	requireOK(t, err)
	req, err := message(local.PublicKey().Bytes(), ephEnd)
	requireOK(t, err)
	request := sealSwitch(k, 0, req)
	start := func(t *testing.T) *Session {
		t.Helper()
		s := server.Session()
		first := tlsRecord(22, helloBytes(1, client))
		n, take, err := s.Inspect(bufio.NewReader(bytes.NewReader(first)))
		requireOK(t, err)
		if n != len(first) || take || s.Observe(tlsRecord(22, helloBytes(2, site))) {
			t.Fatal("未正确观察握手")
		}
		return s
	}
	t.Run("fallback", func(t *testing.T) {
		s := start(t)
		first := tlsRecord(23, []byte("finished"))
		second := bytes.Clone(request)
		second[len(second)-1] ^= 1
		data := bytes.Join([][]byte{first, second, request}, nil)
		r := bufio.NewReader(bytes.NewReader(bytes.Clone(data)))
		n, take, err := s.Inspect(r)
		requireOK(t, err)
		if n != len(first) || take {
			t.Fatal("第一次失败应转发原记录")
		}
		var out bytes.Buffer
		_, err = io.CopyN(&out, r, int64(n))
		requireOK(t, err)
		n, take, err = s.Inspect(r)
		requireOK(t, err)
		if n != 0 || take || s.response != nil {
			t.Fatal("第二次失败应退出判定")
		}
		_, err = out.ReadFrom(r)
		requireOK(t, err)
		if !bytes.Equal(out.Bytes(), data) {
			t.Fatal("回落数据被修改")
		}
	})
	var old []byte
	for range 2 {
		s := start(t)
		first := tlsRecord(23, []byte("finished"))
		r := bufio.NewReader(bytes.NewReader(append(append(first, request...), "next"...)))
		n, take, err := s.Inspect(r)
		requireOK(t, err)
		if take || n != len(first) {
			t.Fatal("未透传 Finished")
		}
		_, err = r.Discard(n)
		requireOK(t, err)
		n, take, err = s.Inspect(r)
		requireOK(t, err)
		if !take || n != len(request) {
			t.Fatal("切换请求未接管")
		}
		_, err = r.Discard(n)
		requireOK(t, err)
		tail, err := io.ReadAll(r)
		requireOK(t, err)
		if string(tail) != "next" {
			t.Fatal("预读数据丢失")
		}
		resp, err := openSwitch(k, 1, s.response)
		requireOK(t, err)
		digest := transcript(salt, server.pub, req, resp)
		requireOK(t, verify(server.pub, digest, resp[ephEnd:sigEnd]))
		keys, err := sessionKeys(local, resp[2:ephEnd], digest)
		requireOK(t, err)
		if old != nil {
			if _, err := s.keys.c2s.aead.Open(nil, s.keys.c2s.iv[:], old, nil); err == nil {
				t.Fatal("新会话接受了旧密文")
			}
		}
		for _, pair := range [][2]trafficKey{{keys.c2s, s.keys.c2s}, {s.keys.s2c, keys.s2c}} {
			tx, rx := pair[0], pair[1]
			data := tx.aead.Seal(nil, tx.iv[:], []byte("test"), nil)
			got, err := rx.aead.Open(nil, rx.iv[:], data, nil)
			requireOK(t, err)
			if string(got) != "test" {
				t.Fatal("会话数据不一致")
			}
			if old == nil {
				old = data
			}
		}
	}
}

func clientHelloWithSNI(random [32]byte, sni string) []byte {
	var ext []byte
	if sni != "" {
		nameLen := len(sni)
		listLen := 3 + nameLen
		ext = make([]byte, 4+2+listLen)
		// extension type 0x0000 (server_name)
		ext[2] = byte((2 + listLen) >> 8)
		ext[3] = byte(2 + listLen)
		ext[4] = byte(listLen >> 8)
		ext[5] = byte(listLen)
		ext[6] = 0 // host_name
		ext[7] = byte(nameLen >> 8)
		ext[8] = byte(nameLen)
		copy(ext[9:], sni)
	}
	var body bytes.Buffer
	body.Write([]byte{3, 3})           // legacy_version
	body.Write(random[:])              // random
	body.WriteByte(0)                  // session_id len
	body.Write([]byte{0, 2, 0x13, 1})  // cipher_suites (TLS_AES_128_GCM_SHA256)
	body.Write([]byte{1, 0})           // compression_methods
	body.Write([]byte{byte(len(ext) >> 8), byte(len(ext))})
	body.Write(ext)
	msg := make([]byte, 4+body.Len())
	msg[0] = 1
	msg[1] = byte(body.Len() >> 16)
	msg[2] = byte(body.Len() >> 8)
	msg[3] = byte(body.Len())
	copy(msg[4:], body.Bytes())
	return msg
}

func TestSessionDestSNI(t *testing.T) {
	srv := testServer(t, func(context.Context, *Conn) error { return nil })
	srv.SetDest("developer.nvidia.com")

	check := func(sni string, wantPass bool) {
		t.Helper()
		s := srv.Session()
		rec := tlsRecord(22, clientHelloWithSNI([32]byte{7}, sni))
		n, take, err := s.Inspect(bufio.NewReader(bytes.NewReader(rec)))
		requireOK(t, err)
		if take {
			t.Fatal("ClientHello 不应直接接管")
		}
		if wantPass && n != len(rec) {
			t.Fatalf("SNI=%q 期望放行继续判定，got n=%d", sni, n)
		}
		if !wantPass && n != 0 {
			t.Fatalf("SNI=%q 期望立即退出判定透传回落，got n=%d", sni, n)
		}
	}

	check("developer.nvidia.com", true)
	check("Developer.NVIDIA.com", true)
	check("evil.example.com", false)
	check("", false)

	// IP 目标不携带 SNI 应允许，携带不匹配域名应拒绝。
	srv.SetDest("127.0.0.1")
	check("", true)
	check("evil.example.com", false)
}
