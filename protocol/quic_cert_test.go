package protocol

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTempSelfSignedCert(t *testing.T, dnsName string) (certFile, keyFile string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestQUICServerTLSWithCert(t *testing.T) {
	pubRaw, privRaw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(pubRaw)
	priv := base64.RawURLEncoding.EncodeToString(privRaw.Seed())

	// 留空时默认自签，客户端预共享公钥校验通过。
	selfConf, err := QUICServerTLSWithCert(priv, "example.com", "", "")
	if err != nil {
		t.Fatalf("self-signed failed: %v", err)
	}
	cliConf, err := QUICClientTLS(pub, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := cliConf.VerifyPeerCertificate(selfConf.Certificates[0].Certificate, nil); err != nil {
		t.Fatalf("client rejected matching self-signed cert: %v", err)
	}

	// 只传一个路径应报错。
	if _, err := QUICServerTLSWithCert(priv, "example.com", "/tmp/cert.pem", ""); err == nil {
		t.Fatal("expected error when only certFile is set")
	}
	if _, err := QUICServerTLSWithCert(priv, "example.com", "", "/tmp/key.pem"); err == nil {
		t.Fatal("expected error when only keyFile is set")
	}

	// 加载自定义路径的 ECDSA 自签证书：服务端加载成功，但客户端既不匹配公钥也不受系统 CA 信任，必须拒连。
	certFile, keyFile := writeTempSelfSignedCert(t, "example.com")
	customConf, err := QUICServerTLSWithCert(priv, "example.com", certFile, keyFile)
	if err != nil {
		t.Fatalf("custom cert load failed: %v", err)
	}
	if err := cliConf.VerifyPeerCertificate(customConf.Certificates[0].Certificate, nil); err == nil {
		t.Fatal("expected client to reject untrusted custom cert")
	}
}
