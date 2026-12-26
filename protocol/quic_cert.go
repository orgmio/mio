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

// DefaultQUICConfig 返回客户端和服务端共用的 QUIC 配置。
func DefaultQUICConfig() *quic.Config {
	return &quic.Config{
		InitialStreamReceiveWindow:     8 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 24 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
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
	return QUICServerTLSWithCert(privateKey, dest, "", "")
}

// QUICServerTLSWithCert 构造服务端 QUIC TLS 1.3 配置。
// 当 certFile 与 keyFile 均非空时直接加载指定路径证书；均为空时使用 privateKey 动态自签。
func QUICServerTLSWithCert(privateKey, dest, certFile, keyFile string) (*tls.Config, error) {
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("quic_cert and quic_key must both be set")
	}
	var cert tls.Certificate
	if certFile != "" {
		var err error
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
	} else {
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
		cert = tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		NextProtos:             []string{"h3"},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}, nil
}

// QUICClientTLS 构造客户端 QUIC TLS 1.3 配置：优先比对叶证书的预共享 Ed25519 公钥，
// 不匹配时回退至系统 CA 与 dest 域名的标准 X.509 校验。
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
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok && len(pub) == ed25519.PublicKeySize && subtle.ConstantTimeCompare(pub, expected) == 1 {
				return nil
			}
			opts := x509.VerifyOptions{
				DNSName:       dest,
				Intermediates: x509.NewCertPool(),
			}
			for _, raw := range rawCerts[1:] {
				inter, err := x509.ParseCertificate(raw)
				if err != nil {
					return err
				}
				opts.Intermediates.AddCert(inter)
			}
			if _, err := cert.Verify(opts); err != nil {
				return err
			}
			return nil
		},
	}, nil
}
