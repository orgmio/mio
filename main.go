// Mio 根据 TOML 配置启动代理客户端、服务端或两者。
//
// 常用命令如下。
//
//	mio keygen
//	mio run -c config.toml
//	mio help run
package main

import "github.com/orgmio/mio/cmd"

func main() {
	cmd.Execute()
}
