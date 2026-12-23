module github.com/orgmio/mio/v2

go 1.27.5

require (
	github.com/apernet/quic-go v0.65.1-0.20261109005002-2895f039137a
	github.com/pelletier/go-toml/v2 v2.4.3
	github.com/spf13/cobra v1.10.2 // direct
	github.com/things-go/go-socks5 v0.1.4
	golang.org/x/net v0.65.0
)

require (
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/klauspost/compress v1.21.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace github.com/apernet/quic-go => github.com/HyNetworks/quic-go v0.65.1-0.20261109005002-2895f039137a
