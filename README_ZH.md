# portpeek

<p align="center">
  <strong>看清谁在监听端口、找出所属进程，并安全地释放被占用的端口。</strong>
</p>

<p align="center">
  <a href="https://github.com/Mahoro-Kano/portpeek/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Mahoro-Kano/portpeek/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python versions" src="https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-0-brightgreen">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

<p align="center"><a href="README.md">English</a></p>

**“Error: listen EADDRINUSE: address already in use :::3000”** —— 每个开发者都遇到过。
想知道*到底是哪个*进程占着端口，往往要记住各个系统不同的命令
（`lsof -i :3000`、`ss -tulpn | grep 3000`、`netstat -ano | findstr 3000`），
再去对照 PID，最后小心翼翼地结束进程。

**portpeek** 用一条在 Linux、macOS 和 Windows 上完全一致的命令解决这一切：

```console
$ portpeek 3000
PROTO  PORT  ADDRESS    STATE   PID   PROCESS  USER   COMMAND
tcp    3000  127.0.0.1  LISTEN  48213  node     alice  node server.js
tcp6   3000  ::1        LISTEN  48213  node     alice  node server.js

$ portpeek kill 3000
Processes occupying port(s) 3000:
  PID 48213 (node) [node server.js] on port 3000  user=alice
Are you sure you want to terminate 1 process(es)? [y/N] y
[ok] PID 48213 (node) [node server.js] on port 3000: terminated gracefully
```

## 特性

- 🌍 **跨平台** —— Linux（`ss`，回退到 `/proc/net` 和 `lsof`）、macOS（`lsof` + `ps`）、
  Windows（`netstat -ano` + `tasklist` / CIM）。各平台命令与输出一致。
- 🪶 **零依赖** —— 仅使用 Python 3.9+ 标准库，`pip install` 或直接运行均可。
- 🔎 **完整的进程信息** —— PID、进程名、完整命令行、用户、协议
  （`tcp`/`tcp6`/`udp`/`udp6`）、绑定地址、状态、父进程 PID 以及父进程链（`--tree`）。
- 🎯 **灵活查询** —— 单个端口、多个端口、端口范围（`8000-8099`），并可按名称/命令行（`--name`）、
  协议（`--proto`）和用户（`--user`）过滤。
- 🛡️ **安全释放端口** —— `portpeek kill 3000` 先发送 SIGTERM 并等待，只有加上 `--force` 才会升级为
  SIGKILL。默认需要确认（`--yes` 可跳过），`--dry-run` 可预览，并拒绝结束 PID 1、自身或你的 shell。
- 🤖 **便于脚本调用** —— `--json` 输出和明确的退出码（`0` 端口被占用/成功，
  `1` 端口空闲/失败，`2` 用法错误）。
- 📡 **实时视图** —— `--watch 2` 每 2 秒刷新一次。
- 🎨 **清爽表格** —— 对齐的彩色输出，遵循 `NO_COLOR`、`--no-color`，管道输出时自动关闭颜色。

## 安装

```bash
pip install git+https://github.com/Mahoro-Kano/portpeek.git
```

或从源码安装：

```bash
git clone https://github.com/Mahoro-Kano/portpeek.git
cd portpeek
pip install .
```

也可以不安装直接运行：

```bash
PYTHONPATH=src python -m portpeek 3000
```

需要 Python 3.9 或更高版本。Linux 上优先使用 `ss`（iproute2），否则直接读取 `/proc/net`；
macOS 自带 `lsof`；Windows 自带 `netstat` 和 `tasklist`。

## 快速上手

```bash
portpeek                      # 列出所有监听中的 TCP 和已绑定的 UDP 套接字
portpeek 3000                 # 谁在使用 3000 端口？
portpeek 3000 8080            # 一次检查多个端口
portpeek 8000-8099            # 扫描一个端口范围
portpeek --name node          # 只看进程名/命令行匹配 "node" 的套接字
portpeek --proto udp          # 只看 UDP 套接字
portpeek --user alice         # 只看 alice 拥有的套接字
portpeek 3000 --tree          # 显示父进程链
portpeek --json               # 输出 JSON，便于脚本处理
portpeek --watch 2            # 每 2 秒刷新

portpeek kill 3000            # 确认后优雅地结束占用 3000 端口的进程
portpeek kill 3000 --dry-run  # 预览将会结束哪些进程
portpeek kill 3000 -y --force # 不询问；若忽略 SIGTERM 则 SIGKILL
portpeek 3000 --kill -y       # --kill 参数形式
```

## 输出示例

列出全部：

```console
$ portpeek
PROTO  PORT  ADDRESS      STATE   PID    PROCESS       USER   COMMAND
tcp    22    0.0.0.0      LISTEN  812    sshd          root   /usr/sbin/sshd -D
tcp6   22    ::           LISTEN  812    sshd          root   /usr/sbin/sshd -D
udp    5353  0.0.0.0      UNCONN  640    avahi-daemon  avahi  avahi-daemon: running
tcp    3000  127.0.0.1    LISTEN  48213  node          alice  node server.js
tcp    5432  127.0.0.1    LISTEN  1102  postgres      postgres /usr/lib/postgresql/16/bin/postgres -D …
tcp    8080  0.0.0.0      LISTEN  49001  python3       alice  python3 -m http.server 8080
6 socket(s)
```

追溯进程来源：

```console
$ portpeek 3000 --tree
PROTO  PORT  ADDRESS    STATE   PID    PROCESS  USER   COMMAND
tcp    3000  127.0.0.1  LISTEN  48213  node     alice  node server.js
    └─ owner: 48213 node  (node server.js)
       └─ 48190 bash  (-bash)
          └─ 1200 sshd  (sshd: alice@pts/0)
             └─ 812 sshd  (/usr/sbin/sshd -D)
                └─ 1 systemd  (/sbin/init)
```

在脚本中使用：

```bash
# 退出码为 1 表示端口空闲
if portpeek 3000 --json > ports.json; then
  echo "3000 端口被占用"
fi

# 输出占用某端口的 PID
portpeek 3000 --json | python -c "import json,sys; print(json.load(sys.stdin)[0]['pid'])"
```

JSON 输出（每个套接字一个对象）：

```json
[
  {
    "proto": "tcp",
    "address": "127.0.0.1",
    "port": 3000,
    "state": "LISTEN",
    "pid": 48213,
    "process": "node",
    "cmdline": "node server.js",
    "user": "alice",
    "ppid": 48190,
    "ancestry": [
      {"pid": 48190, "name": "bash", "cmdline": "-bash"},
      {"pid": 1200, "name": "sshd", "cmdline": "sshd: alice@pts/0"}
    ]
  }
]
```

## 命令参考

| 命令 / 选项 | 说明 |
| --- | --- |
| `portpeek` | 列出所有监听中的 TCP 和已绑定的 UDP 套接字 |
| `portpeek PORT [PORT ...]` | 查看指定端口上的套接字 |
| `portpeek START-END` | 查看端口范围内的套接字（含两端） |
| `-n, --name SUBSTR` | 按进程名或命令行过滤（不区分大小写） |
| `-p, --proto {tcp,udp,tcp6,udp6}` | 按协议过滤（`tcp`/`udp` 包含 IPv6） |
| `-u, --user USER` | 按所属用户过滤 |
| `-t, --tree` | 显示每个进程的父进程链 |
| `-w, --watch SEC` | 每 SEC 秒刷新一次（Ctrl-C 退出） |
| `-j, --json` | 输出 JSON |
| `--no-color` | 关闭颜色（设置 `NO_COLOR` 或非终端输出时也会关闭） |
| `portpeek kill PORT` / `--kill` | 结束监听指定端口的进程 |
| `-y, --yes` | 跳过确认提示 |
| `--dry-run` | 只显示将会结束的进程，不实际执行 |
| `-f, --force` | 若进程忽略 SIGTERM，则升级为 SIGKILL（Windows 上为 `taskkill /F`） |
| `--timeout SEC` | 发送 SIGTERM 后等待的秒数（默认 3） |
| `-V, --version` | 显示版本 |

### 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 找到匹配的套接字、结束进程成功或完成 dry-run |
| `1` | 查询的端口空闲、没有匹配结果，或结束进程失败/被取消 |
| `2` | 用法错误（例如端口号无效） |

## 权限说明

在大多数系统上，普通用户只能看到**自己**套接字的进程信息。其他用户的套接字仍会列出，
但 PID 和进程显示为 `-`。使用 `sudo portpeek`（Linux/macOS）或以管理员身份打开终端（Windows）
即可查看所有进程归属，也可以结束不属于你的进程。

## 工作原理

| 平台 | 套接字列表 | 进程信息 |
| --- | --- | --- |
| Linux | `ss -tulpnH` → `/proc/net/{tcp,tcp6,udp,udp6}`（通过 `/proc/*/fd` 将 inode 映射到 PID）→ `lsof` | `/proc/<pid>/{status,cmdline}` |
| macOS | `lsof -nP -iTCP -sTCP:LISTEN -F pcLnPt` 和 `lsof -nP -iUDP -F pcLnPt` | `ps -axo pid=,ppid=,user=,command=` |
| Windows | `netstat -ano` | `Get-CimInstance Win32_Process`（回退到 `tasklist`），用 `tasklist /V` 获取用户 |

所有解析函数都是纯函数，并使用各平台的样例输出进行了单元测试。

## 安全提示

- `kill` 只会针对当时*正在监听*指定端口的进程。
- 默认需要确认；在非交互环境中必须传入 `--yes`。
- 永远不会结束 PID 1、系统进程、portpeek 自身及其父 shell。
- 结束一个进程时，它占用的其他端口也会一并释放。

## 开发

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

参见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

[MIT](LICENSE) © 2026 portpeek contributors
