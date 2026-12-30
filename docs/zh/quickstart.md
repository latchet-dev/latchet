<!-- source-sha256: 8e6bb267451e2be6a735ea38d0241ccbf7adca193aa689bbbc03bb069b7307f8 -->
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
from http.server import HTTPServer, SimpleHTTPRequestHandler
import latchet

threading.Thread(target=HTTPServer(("127.0.0.1", 8080), SimpleHTTPRequestHandler).serve_forever, daemon=True).start()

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

## 自己运行服务端

这个演示在你本机运行自己的控制服务器，接入两个节点，再从一个节点访问另一个节点发布的服务。它用的是这台服务器给出的加入密钥，不是托管服务的密钥。

请在同一个 Bash 会话里做完。需要 `latchet` CLI（见[安装 Latchet 节点](operator/install.md)）、`latchet-server`（从容器镜像 `ghcr.io/latchet-dev/latchet-server` 获取或用 Rust 源码构建，见[运行控制服务器](operator/server.md#run-a-server)；安装脚本只装 `latchet` 客户端）、Python 3 和 `curl`。

### 1. 准备临时工作目录

建一个临时目录，再写一个清理函数，退出时停掉演示进程。

```sh
DEMO="$(mktemp -d)"
pids=()
cleanup() {
    if (( ${#pids[@]} )); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT
```

### 2. 创建网络

初始化网络并启动控制服务器。加入密钥放在 `LATCHET_JOIN` 里，不写进文件。和托管的网络不同，新初始化的网络默认带有一条允许网内互通已发布端口的规则；接入正式环境前请用 `admin policy propose` 和 `admin policy apply` 收紧规则。

```sh
LATCHET_JOIN="$(latchet-server --json --data "$DEMO/server" init \
    --listen 127.0.0.1:17300 --relay 127.0.0.1:17301 --advertise 127.0.0.1 \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["join_key"])')"
latchet-server --data "$DEMO/server" run > "$DEMO/server.log" 2>&1 &
pids+=("$!")
```

服务端日志在 `$DEMO/server.log`。

### 3. 接入两个节点

启动 `alice` 和 `bob`，等两者都上线，再从 `alice` ping `bob`。

```sh
LATCHET_JOIN="$LATCHET_JOIN" latchet up --state-dir "$DEMO/alice" --name alice > "$DEMO/alice.log" 2>&1 &
pids+=("$!")
LATCHET_JOIN="$LATCHET_JOIN" latchet up --state-dir "$DEMO/bob" --name bob > "$DEMO/bob.log" 2>&1 &
pids+=("$!")
wait_for() {
    local deadline=$((SECONDS + 30))
    until "$@"; do
        if (( SECONDS >= deadline )); then
            printf 'Timed out. Check the logs in %s.\n' "$DEMO" >&2
            return 1
        fi
        sleep 0.2
    done
}
registered() {
    latchet status --json --state-dir "$1" 2>/dev/null | grep '"registered"' >/dev/null
}
wait_for registered "$DEMO/alice"
wait_for registered "$DEMO/bob"
latchet ping bob --json --state-dir "$DEMO/alice"
```

`latchet ping bob --json` 的输出类似：

```json
{"node":"<64-hex>","name":"bob","path":"direct","rtt_ms":1,"elapsed_ms":2}
```

### 4. 发布并访问服务

在 `alice` 的 18080 端口起一个 HTTP 服务并发布出去。在 `bob` 上把本地 18081 端口转发到它，然后请求：

```sh
mkdir "$DEMO/www"
printf 'hello from Latchet\n' > "$DEMO/www/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$DEMO/www" > "$DEMO/web.log" 2>&1 &
pids+=("$!")
wait_for curl -fs -o /dev/null http://127.0.0.1:18080/
latchet expose add 18080 --target 127.0.0.1:18080 --state-dir "$DEMO/alice"
latchet forward add 18081 alice:18080 --state-dir "$DEMO/bob"
curl -fsS http://127.0.0.1:18081/
```

输出类似：

```text
hello from Latchet
```

### 5. 停止并清理

```sh
latchet down --state-dir "$DEMO/alice"
latchet down --state-dir "$DEMO/bob"
cleanup
trap - EXIT
unset LATCHET_JOIN
rm -r -- "${DEMO:?}"
```

## 下一步

- 用[安装 Latchet 节点](operator/install.md)接入真实的 Linux、macOS 或 Windows 主机（页面里也有卸载命令）。
- 接入更多机器时，用[策略规则](reference/policy-guide.md)允许更多访问。
- 连不通时，看[故障排查](troubleshooting.md)，或者运行 `latchet doctor --report`。
