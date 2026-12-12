# MyTunnel 使用说明

这是参考 [Tsubasa](https://github.com/AFK-in-RL/tsubasa) 丢包恢复和多路径思路，使用 Rust 独立编写的项目。原项目使用非商业许可证，本仓库的 MIT 授权只覆盖自行编写的代码。两个项目的线路协议不互通。

## 选择运行方式

- 手机或桌面客户端直接连接时，部署 hy2。它原生处理 QUIC、HTTP/3 认证、TCP 代理及 UDP 分片。无需安装 sing-box 服务端。
- 在路由器和出口机之间部署成对的 link，可以使用双端口探测、XOR 纠错、乱序缓冲和 TLS 回退。普通 Hy2 节点不会让手机自动获得这些能力。
- mytunnel 用于本地诊断。它没有身份认证，请勿开放公网。

## 编译、部署和回滚

准备稳定版 Rust、C 编译器、Python 3 和 OpenSSL。执行以下命令。

```sh
cargo build --locked
cargo test --locked
python3 scripts/loss.py
python3 scripts/link.py
cargo build --release --locked
```

为服务器准备域名、可信的完整 PEM 证书链和私钥。在仓库外用 openssl rand -hex 32 生成独立密码，保存为仅服务账户可读的文件。每台服务器使用不同密码。确认防火墙及上游 NAT 开放所选 UDP 端口。

```sh
target/release/hy2 '[::]:8443' /secure/fullchain.pem /secure/privkey.pem /secure/password
```

生产试点可参考 [systemd 示例](../examples/hy2.service)，需要支持 LoadCredential 和命名空间。将二进制复制到 /usr/local/bin/hy2，证书、密钥、密码文件放入 /etc/mytunnel，服务文件安装为 /etc/systemd/system/mytunnel-hy2.service。执行 systemctl daemon-reload 和 systemctl enable --now mytunnel-hy2。证书续期后需重启服务。回退时执行 systemctl disable --now mytunnel-hy2，并移除新增订阅条目。建议保留原入口，验证新节点后再迁移。

## 客户端

将 [Mihomo 示例](../examples/mihomo.yaml) 中的域名、端口、密码和 SNI 改为实际值。小火箭和 v2rayN 可导入下列格式。IPv6 地址要加中括号，SNI 仍填写证书域名。密码含特殊字符时先做 URL 编码。避免把真实链接发到公开讨论区。

```text
hysteria2://PASSWORD@proxy.example.org:8443/?sni=proxy.example.org&insecure=0#MyTunnel
```

已通过 Mihomo 实测。小火箭和 v2rayN 已核对订阅输出，尚未完成对应应用实机验收。旧版 Clash 不适用。若连接失败，先检查端口映射、客户端内核、证书有效期、SNI 和密码，再分别验证 TCP 与 UDP。不要关闭证书校验。

## 双端增强链路

两端需持有专用 CA 签发的独立证书，分别包含 serverAuth 和 clientAuth。服务端证书 SAN 必须包含客户端填写的域名。示例允许 TCP 9443 和 UDP 9443、9444。请替换文档示例地址。

```sh
link server 127.0.0.1:8443 0.0.0.0:9443 ca.crt server.crt server.key link.example.org
link client 127.0.0.1:18443 192.0.2.1:9443 ca.crt client.crt client.key link.example.org
```

本地应用连接 127.0.0.1:18443。每个进程仅处理一个对端和一个本地来源，断开后需重启。每 500 毫秒探测两条路径，探测丢包估计达到 2% 时每两个数据帧补一个校验帧。超过 1350 字节或没有可用 UDP 路径时通过 TLS 传输，最大应用包 2048 字节。建立链路必须有 TCP。详见[协议说明](transport.md)和[安全边界](../SECURITY.md)。
