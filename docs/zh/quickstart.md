<!-- source-sha256: feb145b73266526b1145580b462b971c58ae0baf9946dc5e5c1791c22469262e -->
# 在一台机器上试用 Latchet

在本机建一个网络，接入两个节点，再从一个节点访问另一个节点发布的服务。

这个演示会在你本机起一个自己的控制服务器，所以用的是这台服务器给出的加入密钥。要把真实机器接入托管服务，看[安装 Latchet 节点](operator/install.md)，在浏览器里登录确认就行，不需要密钥。下面的步骤要在同一个 Bash 会话里做完。开始前先装好 `latchet` CLI（见[安装 Latchet 节点](operator/install.md)）和 `latchet-server`（用容器镜像，或者在 [`latchet-dev/latchet`](https://github.com/latchet-dev/latchet) 里运行 `cargo build --release -p latchet-server`，见[运行控制服务器](operator/server.md#run-a-server)），并确认 `PATH` 里有 Python 3 和 `curl`。

## 快速开始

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
