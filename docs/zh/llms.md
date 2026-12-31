<!-- source-sha256: aff25e23c02f809cbeece2395737f26c8326a2d038e42eed17e3a9ac42ffd7a0 -->
# Latchet

> Latchet 给应用和 AI Agent 提供私有网络。进程引入库就能加入一个端到端加密的网络。没发布的端口访问不到，已发布的端口谁能访问由网络策略决定。不需要 root、虚拟网卡或公网端口。

要把 Latchet 接入项目，先看 Agent 工具包；要实现或审查协议，看协议规范。

## 开始使用

- [把 Latchet 接入项目](AGENT.md)：给不支持 skill 的 Agent 看的简短指引。
- [Latchet Agent skill](skill/SKILL.md)：接入流程和参考资料，以 Agent Skill 的形式提供。
- [快速开始](quickstart.md)：把两个 Python 进程接入托管网络，并从一个访问另一个。

## 运维

- [安装 Latchet 节点](operator/install.md)：用安装脚本，在浏览器里确认后把 Linux、macOS 或 Windows 主机接入网络；无人值守时用加入密钥。
- [Android 版 Latchet](operator/android.md)：安装 APK，加入网络，通过系统 VPN 访问私网服务。
- [在 Kubernetes 里运行节点](operator/kubernetes.md)：用 Helm 或一份清单在集群里跑一个节点。
- [Kubernetes operator](operator/kubernetes-operator.md)：发布 Service，注入 sidecar，从集群访问私网节点，用 Connector 提供路由。
- [接入 AWS VPC](operator/aws-vpc.md)：用 Terraform 在 VPC 里放一个小路由节点，让其他节点按策略访问那里的私有地址。
- [在浏览器、curl 和 git 里使用私有域名](operator/local-proxy.md)：浏览器和命令行程序经本机 HTTP 代理用私有域名访问私网服务，不开 TUN，不改系统 DNS。
- [TUN、DNS 与声明式节点配置](operator/node-networking.md)：系统 DNS 集成、TUN 排查、声明式配置和容器健康检查。
- [从 Tailscale 迁移](operator/migrate-from-tailscale.md)：将 Tailscale 命令、MagicDNS、ACL、子网路由、出口节点和 tsnet 映射到 Latchet，并在切换期间并行运行。
- [从 WireGuard 迁移](operator/migrate-from-wireguard.md)：用 Latchet 加入密钥、默认拒绝策略和 QUIC NAT 穿透替代静态 wg0.conf、AllowedIPs 和保活配置。

## 参考与背景

- [安装 SDK](reference/install-sdk.md) · [CLI 参考](reference/cli.md) · [策略编写指南](reference/policy-guide.md) · [用自己的反向代理把私网里的 TCP/UDP 服务开放到公网](reference/recipe-public-tcp-udp.md)
- [防火墙端口与 NAT 穿透](reference/firewall-ports.md) · [错误码说明](reference/error-codes.md) · [故障排查](troubleshooting.md)
- [校验发布包](verify.md) · [接口稳定性](stability.md) · [更新记录](changelog.md) · [威胁模型](threat-model.md)
- [集成后体积与内存开销](resource-usage.md)：按语言和平台实测，接入 Latchet 后增加的体积，以及空闲和 100 条连接时增加的内存。
- [共享节点](spec/sharing.md)：让另一个网络访问这个网络里的一个节点，只开放指定的端口。
- [多副本服务](spec/multi-replica-services.md)：多个节点共用一个服务名。新连接会选取可用副本。

## 自建服务器

- [运维 Latchet 控制服务器](operator/server.md)：运行服务端，数据目录、备份、文件描述符上限和事件导出。
- [运维 Latchet 中继](operator/relay.md)：部署中继、轮换中继密钥、Docker 的 host 网络模式、限流和统计。
- [冷备控制面](reference/cold-standby.md)：定期备份、手动切换，同一时间只运行一台。
- [校验审批日志](audit.md)：离线校验策略审批日志。
- [把打印机、摄像头等设备接入网络](operator/lan-devices.md)：装不了 Latchet 的机器由同一子网的网关代理，每台一个节点，涵盖添加、放行、换地址和移除。
- [MCU gateway](operator/mcu-gateway.md)：让局域网里的每个单片机成为一个节点，涵盖构建、启动、批准和移除设备。
