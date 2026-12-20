# 编译

本章节介绍如何编译 mio。

## 前提条件

go语言环境，请先确保您装有最新稳定版。

## 编译步骤

1. 克隆项目：

```bash
git clone https://github.com/orgmio/mio.git
cd mio
```

2. 编译：

```bash
go build
```

编译完成后，会生成可执行文件 `mio`。

3. 验证:

```bash
./mio version
```

使用上方命令来验证编译是否成功，如果正常输出版本信息，则表示编译成功。

## Linux 发布文件

- `mio-linux-amd64` 和 `mio-linux-arm64` 关闭 CGO，无需系统动态加载器。一键安装脚本使用这两个文件。
- 文件名以 `-glibc` 或 `-musl` 结尾的版本启用 CGO，需要对应的动态加载器。发布工作流在编译后使用 `readelf -lW` 验证加载器路径。
- `mio-linux-amd64-glibc` 使用 GOAMD64=v1，替代原先重复的 `mio-linux-amd64v1-glibc`。文件名中的 v2、v3、v4 和 ARM64 的 v9.2 表示目标 CPU 需要支持的指令集级别。
