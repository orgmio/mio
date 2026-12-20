# MIO 代理协议

## 开始

欢迎来到该MIO项目的文档页。

一个兼顾性能与抗审查的新型易用代理协议。

## 🚀 特性

![mio测速结果](https://cdn.jsdelivr.net/gh/orgmio/mio@main/docs/benchmark.png)

- **自动选路** 支持在TCP和QUIC路径之间自动切换有效防止单协议被干扰导致的无法连接。
- **自研流控** QUIC路径集成自研cubo拥塞控制算法，有效撑满带宽。
- **易于部署** 一个脚本即可快速搭建。

## 🏗️ 配置

使用`mio help`以获取命令行帮助。

转到 [文档](https://github.com/orgmio/mio/tree/main/docs) 以获取详细说明。

## N 关于名称

之前他的仓库叫做ixa-go，名称是我随便想的。

后面更名为mio。因为我感觉ixa不太方便输入；

而m i o三个拉丁字母非常方便，

因为m可以理解为machine（机器）

i可以理解为input（输入）

o可以理解为output（输出）

很符合mio作为代理协议的功能。

在哥伦比亚正好也是卡利（Cali）著名的快速公交系统 MIO (Masivo Integrado de Occidente)的缩写；

还可以寓意MIO像快速公交一样传递你的数据包，而你的真实意图隐藏在公交线路中无法被追踪。

## ⚖️ 条款与授权

此项目基于`GNU AGPL-v3-or-later`授权，但是`cubo`由于Linux内核只认`GPL-v2-only`，所以切换成了仅GPL-v2。

在这个项目中二次实现的用户态`cubo`和`mio`一样基于AGPL-v3或更新版本授权。

使用时需遵循您所在地区的法律和上述许可条款。

作者不对使用该项目造成的任何后果承担责任，切勿用于非法用途。
