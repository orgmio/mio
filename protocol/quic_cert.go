package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"time"

	"github.com/apernet/quic-go"
)

const (
	quicStreamWindow = 8 << 20  // 8 MiB
	quicConnWindow   = 20 << 20 // 20 MiB，保持流窗口与连接窗口 2:5 比例
)

// DefaultQUICConfig 返回对齐 Hysteria 2 实战窗口比例的 Go 原生 QUIC 配置（禁用 0-RTT，开启 Datagram）。
func DefaultQUICConfig() *quic.Config {
	return &quic.Config{
		InitialStreamReceiveWindow:     quicStreamWindow,
		MaxStreamReceiveWindow:         quicStreamWindow,
		InitialConnectionReceiveWindow: quicConnWindow,
		MaxConnectionReceiveWindow:     quicConnWindow,
		MaxIncomingStreams:             1024,
		MaxIncomingUniStreams:          128,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		EnableDatagrams:                true,
		Allow0RTT:                      false,
	}
}

// QUICServerTLS 使用服务端 Ed25519 私钥种子在内存中动态签发自签 X.509 证书（ALPN=h3）。
func QUICServerTLS(privateKey, dest string) (*tls.Config, error) {
	seed, err := decodeKey(privateKey)
	if err != nil {
		return nil, err
	}
	defer clear(seed[:])
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: dest},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(dest); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else if dest != "" {
		tmpl.DNSNames = []string{dest}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		NextProtos:             []string{"h3"},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}, nil
}

// QUICClientTLS 构造客户端 QUIC TLS 1.3 配置：跳过 CA 校验但严格比对叶证书的预共享 Ed25519 公钥。
func QUICClientTLS(publicKey, dest string) (*tls.Config, error) {
	keyArr, err := decodeKey(publicKey)
	if err != nil {
		return nil, err
	}
	expected := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(expected, keyArr[:])

	return &tls.Config{
		ServerName:             dest,
		NextProtos:             []string{"h3"},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("missing MIO QUIC server certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || len(pub) != ed25519.PublicKeySize {
				return errors.New("invalid MIO QUIC server public key type")
			}
			if subtle.ConstantTimeCompare(pub, expected) != 1 {
				return errors.New("mismatched MIO QUIC server public key")
			}
			return nil
		},
	}, nil
}
