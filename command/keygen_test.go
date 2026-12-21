package command

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestKeygenCertificate(t *testing.T) {
	var output strings.Builder
	cmd := Keygen()
	cmd.SetArgs([]string{})
	cmd.SetOut(&output)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	keys := regexp.MustCompile(`^PrivateKey: ([\w-]{43})\nPublicKey: ([\w-]{43})\n$`).FindStringSubmatch(output.String())
	if keys == nil {
		t.Fatal("密钥输出格式不符合安装脚本约定")
	}
	encoding := base64.RawURLEncoding.Strict()
	seed, err := encoding.DecodeString(keys[1])
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("私钥种子编码或长度错误")
	}
	rawPublic, err := encoding.DecodeString(keys[2])
	if err != nil || len(rawPublic) != ed25519.PublicKeySize {
		t.Fatal("公钥编码或长度错误")
	}

	private := ed25519.NewKeyFromSeed(seed)
	public := ed25519.PublicKey(rawPublic)
	if !public.Equal(private.Public()) {
		t.Fatal("公钥与私钥种子不匹配")
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now,
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !public.Equal(cert.PublicKey) {
		t.Fatal("证书公钥与命令输出不匹配")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Fatal(err)
	}
}
