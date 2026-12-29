<!-- source-sha256: 3fe468f895a479053f9b5c2217b25823101b55a87a297f7a0443bcd8c00beaa1 -->
# Latchet

给程序和机器用的私有网络，不在公网开任何端口。

## 开始

- [接入一台机器](operator/install.md)
- [接入一个程序](quickstart.md) · [其他语言的 SDK](reference/install-sdk.md)
- [用 Agent 接入](AGENT.md)

## 常用操作

- [让一个程序访问另一个](reference/policy-guide.md)
- [给私网服务起名字](reference/recipe-split-domain.md)
- [用自己的反向代理把私网里的 TCP/UDP 服务开放到公网](reference/recipe-public-tcp-udp.md)
- [通过客户侧连接器访问客户私网内的服务](reference/recipe-customer-connector.md)
- [通过双签授权跨组织访问客户私网服务](reference/recipe-cross-org.md)
- [在 Kubernetes 里运行](operator/kubernetes.md)
- [接入 AWS VPC](operator/aws-vpc.md)
- [把单片机接入网络](operator/mcu-gateway.md)
- [从 Tailscale 迁移](operator/migrate-from-tailscale.md)
- [从 WireGuard 迁移](operator/migrate-from-wireguard.md)
- [排查问题](troubleshooting.md)
- [不用托管服务，自己运行服务端](operator/server.md#run-a-server)

## 参考

[CLI](reference/cli.md) · [错误码](reference/error-codes.md) ·
[协议规范](spec/README.md) · [威胁模型](threat-model.md) ·
[体积与内存](resource-usage.md) · [校验发布包](verify.md) · [更新记录](changelog.md)
