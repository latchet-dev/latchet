<!-- source-sha256: 3ad7b32000fee4f3d9a0a67164dea7bec1f47bcd3d2d3b0e36f21d7702d42198 -->
# 快速开始

把两个 Python 进程接入托管服务上的私有网络，并让一个进程访问另一个进程提供的 HTTP 服务。想自己运行控制服务器，看[自己运行服务端](#自己运行服务端)。

需要 Python 3.9 或更新版本，以及一个邮箱地址。

## 1. 打开你的网络

1. 打开 <https://app.latchet.dev>，用邮箱地址登录。
2. 面板会在第一次登录时创建你的第一个网络，打开它。这第一个网络允许所有节点互相访问；之后可以用[策略规则](reference/policy-guide.md)收窄。通过 API 创建的网络一开始没有任何规则。

## 2. 创建两把加入密钥

加入密钥让一个进程加入网络。每个进程各创建一把。

1. 打开这个网络，选择**加入密钥**，再选择**新建密钥**。
2. 输入名称，**使用次数**保持为**一个节点（单次使用）**，选择**创建密钥**。
3. 复制密钥。面板只显示一次。
4. 重复一次，创建第二把。

在两个终端里各设置一把密钥。不要把密钥写进文件或 shell 历史。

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

asyncio.run(main())
```

目录 `./web-state` 保存节点的密钥和名称，不要放进版本控制。单次密钥只能用一次；再次运行时节点从这个目录重新连接，所以每次都在同一个文件夹里运行 `server.py`。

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

在第二个终端里，把第二把密钥设为 `LATCHET_JOIN`，然后运行。每次都在同一个文件夹里运行，这样才能再次找到 `./client-state`：

```sh
python client.py
```

```text
HTTP/1.0 200 OK
```

第一个终端会记录这次请求。用 Ctrl+C 停掉 `server.py`。节点 `web` 的身份保存在 `./web-state`，下次启动 `server.py` 时仍以 `web` 的身份回来。SDK 的调用见 [Python 参考](reference/api-python.md)，其他语言见[安装 SDK](reference/install-sdk.md)。

## 自己运行服务端

在本机建一个网络，接入两个节点，再从一个节点访问另一个节点发布的服务。

这个演示会在你本机起一个自己的控制服务器，所以用的是这台服务器给出的加入密钥。要把真实机器接入托管服务，看[安装 Latchet 节点](operator/install.md)，在浏览器里登录确认就行，不需要密钥。下面的步骤要在同一个 Bash 会话里做完。开始前先装好 `latchet` CLI（见[安装 Latchet 节点](operator/install.md)）和 `latchet-server`（用容器镜像，或者在 [`latchet-dev/latchet`](https://github.com/latchet-dev/latchet) 里运行 `cargo build --release -p latchet-server`，见[运行控制服务器](operator/server.md#run-a-server)），并确认 `PATH` 里有 Python 3 和 `curl`。

### 1. 准备临时工作目录

建一个临时目录，再写一个退出时停掉演示进程的函数。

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

初始化网络并启动控制服务器。加入密钥放在环境变量 `LATCHET_JOIN` 里，不要写进文件。

```sh
LATCHET_JOIN="$(latchet-server --json --data "$DEMO/server" init \
    --listen 127.0.0.1:17300 --relay 127.0.0.1:17301 --advertise 127.0.0.1 \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["join_token"])')"
latchet-server --data "$DEMO/server" run > "$DEMO/server.log" 2>&1 &
pids+=("$!")
```

服务端日志在 `$DEMO/server.log`。

### 3. 接入两个节点

启动 `alice` 和 `bob`，等它们注册完，再从 `alice` ping `bob`。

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

在 `alice` 的 `18080` 端口起一个 HTTP 服务并发布出去，再在 `bob` 上把本地 `18081` 转发到 `alice:18080`，然后请求它：

```sh
mkdir "$DEMO/www"
printf 'hello from Latchet\n' > "$DEMO/www/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$DEMO/www" > "$DEMO/web.log" 2>&1 &
pids+=("$!")
wait_for curl -fsS -o /dev/null http://127.0.0.1:18080/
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
- 接入更多机器之前，先按[策略编写指南](reference/policy-guide.md)把演示用的策略换成只放行必要访问的规则。
- 连不通时，看[故障排查](troubleshooting.md)，或者运行 `latchet doctor --report`。
