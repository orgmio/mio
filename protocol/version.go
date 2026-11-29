package protocol

import "strings"

// 这里是 mio 的协议版本。

const Version = "2.0.0"

var kdfVersion = protocolKDFVersion(Version)

// KDFVersion 返回认证用的主版本标签。
// 示例：
// 版本 "1.0.6" 对应的 KDFVersion 为 "1"。

func KDFVersion() string { return kdfVersion }

func protocolKDFVersion(version string) string {
	major, _, _ := strings.Cut(strings.TrimPrefix(version, "v"), ".")
	if major == "" || major[0] == '0' || strings.ContainsFunc(major, func(c rune) bool {
		return c < '0' || c > '9'
	}) {
		panic("invalid mio protocol major version: " + version)
	}
	return major
}
