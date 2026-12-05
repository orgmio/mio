package protocol

import (
	"slices"

	"github.com/orgmio/mio/protocol/padding"
	utls "github.com/refraction-networking/utls"
)

// mlDSASignatureSchemes 是 Chrome 在签名算法列表开头声明的三个后量子签名算法：ML-DSA-44、ML-DSA-65、ML-DSA-87。
var mlDSASignatureSchemes = []utls.SignatureScheme{0x0904, 0x0905, 0x0906}

// chromeSpec 返回客户端使用的 ClientHello 规格：uTLS 自带的 Chrome 指纹，再补上它还没跟进的部分。
// 用 Brave 157（Chromium 157）实测，signature_algorithms 比 uTLS 的 Chrome 133 多出开头的四项：
// 一个 GREASE 值和三个 ML-DSA 算法。uTLS 跟进之后这里不会重复添加。
func chromeSpec() (utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return spec, err
	}
	for _, extension := range spec.Extensions {
		sig, ok := extension.(*utls.SignatureAlgorithmsExtension)
		if !ok || slices.Contains(sig.SupportedSignatureAlgorithms, mlDSASignatureSchemes[0]) {
			continue
		}
		// GREASE 值形如 0x?a?a，每条连接随机取一个。
		n, err := padding.RandomInt(0, 15)
		if err != nil {
			return spec, err
		}
		schemes := []utls.SignatureScheme{utls.SignatureScheme(0x0a0a + 0x1010*n)}
		schemes = append(schemes, mlDSASignatureSchemes...)
		sig.SupportedSignatureAlgorithms = append(schemes, sig.SupportedSignatureAlgorithms...)
	}
	return spec, nil
}
