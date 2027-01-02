<!-- source-sha256: 5f069940975a86025be378416e14294618dabc1f37834bc55be2031d3d14ff13 -->
# 快速开始

把两个 Python 进程接入你的网络，并让一个进程访问另一个进程提供的 HTTP 服务。需要 Python 3.9 或更新版本，以及一个邮箱地址。

## 1. 打开你的网络

1. 打开 <https://app.latchet.dev>，用邮箱地址登录。
2. 打开面板为你创建好的网络。没有规则允许之前，节点之间互不相通。

## 2. 连通两个节点

空网络会显示**连通两个节点**。它给两个进程各生成一把加入密钥，再加一条规则，只允许前者访问后者的一个端口。

1. 选择**Agent 调用内部服务**。
2. **谁去连接**填 `client`，**连接到**填 `web`，**端口**填 `8000`，然后选择**生成命令**。
3. 两步都选 **Python**。`export LATCHET_JOIN="..."` 这一行里就是密钥。面板只显示一次。

在两个终端里，各按提示粘贴一把密钥（引号里的部分）：第一个终端用 `web` 的，第二个用 `client` 的。密钥不会写进文件或 shell 历史。

```sh
read -rs LATCHET_JOIN && export LATCHET_JOIN
```

## 3. 安装 SDK

```sh
pip install latchet
```

## 4. 提供一个服务

`server.py` 在 `127.0.0.1:8080` 启动一个 HTTP 服务，并把它作为节点 `web` 的 8000 端口发布到网络里。

```python
import asyncio, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import latchet

class Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello\n")

threading.Thread(target=HTTPServer(("127.0.0.1", 8080), Hello).serve_forever, daemon=True).start()

async def main():
    node = await latchet.up(name="web", state_dir="./web-state")  # reads LATCHET_JOIN
    handle = await node.expose(8000, "127.0.0.1:8080")
    print("web is up", flush=True)
    await asyncio.sleep(3600)

try:
    asyncio.run(main())
except KeyboardInterrupt:
    pass
```

目录 `./web-state` 保存节点的密钥和名称，不要放进版本控制。单次密钥只能用一次，所以每次都在同一个文件夹里运行 `server.py`。节点会从这个目录重新连接。

在第一个终端里运行：

```sh
python server.py
```

```text
web is up
```

## 5. 从另一个进程访问

`client.py` 以 `client` 的身份加入网络，请求 `web:8000`。

```python
import asyncio
import latchet

async def main():
    node = await latchet.up(name="client", state_dir="./client-state")  # reads LATCHET_JOIN
    conn = await node.dial("web", 8000)
    await conn.write(b"GET / HTTP/1.0\r\n\r\n")
    print((await conn.read(200)).decode().splitlines()[0])
    await conn.close()
    await node.shutdown()

asyncio.run(main())
```

在第二个终端里，把第二把密钥设为 `LATCHET_JOIN`，然后运行。每次都在同一个文件夹里运行：

```sh
python client.py
```

```text
HTTP/1.0 200 OK
```

第一个终端会记录这次请求。用 Ctrl+C 停掉 `server.py`。下次启动它时，节点仍以 `web` 的身份回来。

SDK 的调用见 [Python 参考](reference/api-python.md)。其他语言见[安装 SDK](reference/install-sdk.md)。要接入真实机器，见[安装 Latchet 节点](operator/install.md)。

## 下一步

- 用[安装 Latchet 节点](operator/install.md)接入真实的 Linux、macOS 或 Windows 主机（页面里也有卸载命令）。
- 接入更多机器时，用[策略规则](reference/policy-guide.md)允许更多访问。
- 连不通时，看[故障排查](troubleshooting.md)，或者运行 `latchet doctor --report`。
