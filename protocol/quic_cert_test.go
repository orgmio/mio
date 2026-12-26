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

	// 留空时默认生成标准 ECDSA P-256 自签证书。
	selfConf, err := QUICServerTLSWithCert(priv, "example.com", "", "")
	if err != nil {
		t.Fatalf("self-signed failed: %v", err)
	}
	leaf, err := x509.ParseCertificate(selfConf.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("expected ECDSA self-signed cert, got %T", leaf.PublicKey)
	}

	// 只传一个路径应报错。
	if _, err := QUICServerTLSWithCert(priv, "example.com", "/tmp/cert.pem", ""); err == nil {
		t.Fatal("expected error when only certFile is set")
	}
	if _, err := QUICServerTLSWithCert(priv, "example.com", "", "/tmp/key.pem"); err == nil {
		t.Fatal("expected error when only keyFile is set")
	}

	// 加载自定义路径的证书成功，并验证证书指纹 + Ed25519 绑定签名。
	certFile, keyFile := writeTempSelfSignedCert(t, "example.com")
	customConf, err := QUICServerTLSWithCert(priv, "example.com", certFile, keyFile)
	if err != nil {
		t.Fatalf("custom cert load failed: %v", err)
	}
	certHash, err := QUICServerCertHash(customConf)
	if err != nil {
		t.Fatal(err)
	}
	nonce, encodedNonce, err := GenerateQUICAuthNonce()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeQUICAuthNonce(encodedNonce); err != nil {
		t.Fatalf("decode nonce failed: %v", err)
	}
	sig, err := SignQUICAuthBinding(priv, certHash, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyQUICAuthBinding(pub, certHash, nonce, sig); err != nil {
		t.Fatalf("verify valid binding failed: %v", err)
	}
	badHash := append([]byte(nil), certHash...)
	badHash[0] ^= 0xff
	if err := VerifyQUICAuthBinding(pub, badHash, nonce, sig); err == nil {
		t.Fatal("expected verify to fail on tampered cert hash")
	}
}
