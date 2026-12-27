package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
		// 仅作用于服务端：端口跳跃换源端口时直接切换对端地址，避免触发连接迁移重置在途包、RTT 并将 Cubo 覆盖为 NewReno。
		DisablePathManager: true,
	}
}

// QUICServerTLS 在内存中动态签发标准 ECDSA P-256 自签 X.509 证书（ALPN=h3）。
func QUICServerTLS(privateKey, dest string) (*tls.Config, error) {
	return QUICServerTLSWithCert(privateKey, dest, "", "")
}

// QUICServerTLSWithCert 构造服务端 QUIC TLS 1.3 配置。
// 当 certFile 与 keyFile 均非空时直接加载指定路径证书；均为空时动态签发标准 ECDSA P-256 自签证书。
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
		if _, err := decodeKey(privateKey); err != nil {
			return nil, err
		}
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}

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

		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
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

// QUICClientTLS 构造客户端 QUIC TLS 1.3 配置。
// 服务端身份在握手后的 HTTP/3 /auth 阶段通过叶证书 SHA-256 指纹与客户端 nonce 的 Ed25519 签名信道绑定严格验证。
func QUICClientTLS(publicKey, dest string) (*tls.Config, error) {
	if _, err := decodeKey(publicKey); err != nil {
		return nil, err
	}
	return &tls.Config{
		ServerName:             dest,
		NextProtos:             []string{"h3"},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
	}, nil
}
