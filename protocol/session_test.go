package protocol

import (
	"crypto/cipher"
	"errors"
	"io"
	"math"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func testAEADPair(t *testing.T) (cSend, cRecv, sSend, sRecv cipher.AEAD) {
	t.Helper()
	shared := make([]byte, 32)
	secret := make([]byte, 64)
	cr := make([]byte, 32)
	sr := make([]byte, 32)
	var err error
	cSend, cRecv, err = DeriveKeys(shared, secret, cr, sr, true)
	if err != nil {
		t.Fatal(err)
	}
	sSend, sRecv, err = DeriveKeys(shared, secret, cr, sr, false)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestSessionRejectsInvalidFrames(t *testing.T) {
	cases := []struct {
		name    string
		typ     byte
		id      uint32
		payload []byte
	}{
		{"ready_after_handshake", FrameReady, 0, []byte{1, 2, 3}},
		{"data_stream_zero", FrameData, 0, []byte("hello")},
		{"close_stream_zero", FrameClose, 0, nil},
		{"close_nonempty_payload", FrameClose, 1, []byte{1}},
		{"reset_stream_zero", FrameReset, 0, nil},
		{"reset_nonempty_payload", FrameReset, 1, []byte{1}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cConn, sConn := net.Pipe()
			defer cConn.Close()
			defer sConn.Close()

			cSend, cRecv, sSend, sRecv := testAEADPair(t)
			client := newSession(cConn, nil, cSend, cRecv, true)
			server := newSession(sConn, nil, sSend, sRecv, false)
			server.start()
			defer server.Close()

			go func() {
				_ = client.writeFrame(tc.typ, tc.id, tc.payload, 0)
			}()

			if _, err := server.Accept(); err == nil {
				t.Fatalf("expected server session to close on %s", tc.name)
			}
		})
	}
}

func TestSessionStreamIDExhaustionDoesNotWrap(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	cSend, cRecv, sSend, sRecv := testAEADPair(t)
	client := newSession(cConn, nil, cSend, cRecv, true)
	server := newSession(sConn, nil, sSend, sRecv, false)
	client.nextID = math.MaxUint32
	client.start()
	server.start()
	defer client.Close()
	defer server.Close()

	// Drain accepted stream on server.
	go func() {
		for {
			st, err := server.Accept()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, st)
			st.Close()
		}
	}()

	st1, err := client.Open()
	if err != nil {
		t.Fatalf("first Open failed: %v", err)
	}
	if _, err := st1.Write([]byte("ok")); err != nil {
		t.Fatalf("Write on MaxUint32 stream failed: %v", err)
	}
	if !client.Retiring() {
		t.Fatalf("expected session to mark retiring after allocating MaxUint32")
	}
	if _, err := client.Open(); !errors.Is(err, ErrStreamLimit) {
		t.Fatalf("expected ErrStreamLimit after MaxUint32, got %v", err)
	}
}

func TestSessionRejectsNonAppDataRecordHeader(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	cSend, cRecv, sSend, sRecv := testAEADPair(t)
	_ = cSend
	_ = cRecv
	server := newSession(sConn, nil, sSend, sRecv, false)
	server.start()
	defer server.Close()

	// Send a TLS Alert record header (0x15 0x03 0x03) after handshake; session must reject and close.
	go func() {
		_, _ = cConn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00})
	}()

	if _, err := server.Accept(); err == nil {
		t.Fatal("expected session to reject non-0x170303 record header after handshake")
	}
}

func TestServerSessionIdleTimeout(t *testing.T) {
	for _, active := range []bool{false, true} {
		name := "never opened"
		if active {
			name = "last stream removed"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				peer, conn := net.Pipe()
				defer peer.Close()
				_, _, send, recv := testAEADPair(t)
				s := newSession(conn, nil, send, recv, false)
				defer s.Close()
				s.SetIdleTimeout(time.Minute)
				if active {
					time.Sleep(30 * time.Second)
					if s.lookup(1, true) == nil {
						t.Fatal("stream rejected")
					}
					time.Sleep(time.Minute)
					synctest.Wait()
					select {
					case <-s.Done():
						t.Fatal("closed with active stream")
					default:
					}
					s.removeStream(1)
				}
				time.Sleep(time.Minute - time.Second)
				synctest.Wait()
				select {
				case <-s.Done():
					t.Fatal("closed early")
				default:
				}
				time.Sleep(time.Second)
				synctest.Wait()
				select {
				case <-s.Done():
				default:
					t.Fatal("idle session still open")
				}
			})
		})
	}
}
