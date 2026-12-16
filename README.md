<!-- LOGO -->
<p align="center">
  <img src="app_icon.ico" alt="Logo" width="64">
</p>

<h1 align="center">Ghost Proxifier</h1>

<p align="center">
  <a href="README-EN.md">English</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/deepseek-io/ghost-proxifier/actions" target="_blank"><b>GitHub Actions 下载</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/liliBestCoder/ghost-proxifier" target="_blank">上游开源内核</a>
</p>

<p align="center">
  进程级透明代理工具（开源图形界面版）—— 通过 DLL 注入接管指定程序的网络连接，把流量转发到你的代理客户端。不用改系统代理，不用开 TUN 虚拟网卡，也不会影响公司 VPN。
</p>

<p align="center">
  <a href="#背景">背景</a>
  ·
  <a href="#界面预览">界面预览</a>
  ·
  <a href="#主要功能">主要功能</a>
  ·
  <a href="#核心机制">核心机制</a>
  ·
  <a href="#下载与构建">下载与构建</a>
  ·
  <a href="#命令行用法">命令行用法</a>
</p>

---

> [!NOTE]
> 本项目基于 [liliBestCoder/ghost-proxifier](https://github.com/liliBestCoder/ghost-proxifier) 开源内核，提供 Windows 桌面图形界面与命令行工具，支持进程级透明代理、DNS 防漏以及 HTTP / Mixed / SOCKS5 上游代理。

## 背景

平时写代码时，经常会同时用到**外网代理**和**公司 VPN**：

- 一边要用 Clash / v2rayN / NekoBox 跑开发工具、浏览器或查资料
- 一边又要挂着公司 VPN 连内网、拉代码、进办公系统

很多代理工具一开 **TUN 模式（全局虚拟网卡）**，就会和公司 VPN 的路由表打架——要么公司内网连不上，要么 VPN 动不动自己断线，在配置里一条条加排除规则也很折腾。

而如果只开**系统代理 / PAC**，又会遇到很多桌面程序、终端、后台进程根本不理会系统代理设置，流量照样直连出去。

Ghost Proxifier 的做法很简单：**不动路由表，也不管系统代理**。你只需要在常见的代理软件里开着普通端口（HTTP / Mixed / SOCKS5 都行），想让哪个软件走代理，就在 Ghost Proxifier 里点一下它；其他没选的软件和公司 VPN 该怎么走还怎么走，各走各的。

## 界面预览

### 1. 主界面与实时配置详情
点一下某个应用卡片，右侧就能直接切换它的监听模式、单独绑定的上游节点、DNS 防漏方式和握手模式，当前注入的进程数和实例 PID 一目了然。

![活动进程与右侧详情面板](docs/screenshots/ui-processes.png)

### 2. 上游代理节点（支持 HTTP / Mixed / SOCKS5 与认证）
内置常见代理客户端图标，支持添加多个 HTTP、Mixed 或 SOCKS5 节点，支持填写用户名/密码认证，也能单节点或批量测延迟、开启后台自动检测。

![上游代理节点列表](docs/screenshots/ui-upstreams.png)

### 3. 任务管理器选择进程
按应用程序归类展示正在运行的进程，附带应用图标、窗口标题与路径信息，点击「选择代理」即可直接配置并启动接管。

![任务管理器](docs/screenshots/ui-taskmgr.png)

### 4. 实时流量统计与诊断
查看各被代理进程的下载/上传速度、实时吞吐量柱状图与连接排行，并内置诊断工具排查代理握手和 DNS 隧道连通情况。

![流量统计页面](docs/screenshots/ui-traffic.png)

## 主要功能

- **拖进来就能用**：支持把桌面快捷方式（`.lnk`）或 `.exe` 直接拖进主窗口，也可以通过「智能探测」扫描本机已安装的软件，或点「手动选择」。
- **内置代理终端**：在主界面一键打开自带代理环境的 CMD 或 PowerShell 终端，里面执行的 `git`、`curl`、`pip`、`npm` 等命令都会走代理隧道。
- **多进程自动追踪**：针对 Chrome、VS Code 等会派生多个子进程的程序，开启「智能探测」后会自动接管后续新建的子进程。
- **单应用指定节点**：可以为不同应用分别绑定不同的上游代理节点、DNS 模式和握手方式。
- **防 DNS 泄露与污染**：将目标进程的域名解析转入代理隧道处理，并自动阻断 DoH 和 QUIC（UDP 443），避免绕过隧道直连。

## 核心机制

下面这张图基本能看清整个流程：

```text
                       目标进程（比如 Chrome / VS Code）
  ┌──────────────────────────────────────────────────────────────────────┐
  │  DNS 查询 (getaddrinfo / DnsQuery)     TCP 连接 (connect / ConnectEx) │
  └───────────────┬──────────────────────────────────────────┬───────────┘
                  │  ghost_core_x64/x86.dll 拦截              │
                  ▼                                          ▼
          本地伪装 DNS 转发                            重定向到上游代理端口
      (记录 IP <-> 域名对应关系)                   (HTTP CONNECT 或 SOCKS5 握手)
                  │                                          │
                  └────────────────────┬─────────────────────┘
                                       ▼
                        你的代理软件 (Clash / v2rayN / NekoBox)
```

几个实际使用中比较关键的细节：

1. **优先带域名去连代理**：拦截到 `connect()` 时原本只有 IP，内核会结合前面 DNS 查到的记录反查出真实域名，再发给上游代理，这样代理软件里的域名分流规则就能正常命中。
2. **延迟握手不卡死界面**：如果在 `connect()` 阶段硬等代理握手，现代浏览器的非阻塞 IO 会以为网络线程卡死而报错重连。Ghost Proxifier 会先把连接先登记下来，等应用真正发第一包数据时再完成代理握手。
3. **支持 HTTP 和 SOCKS5**：既支持常规的 HTTP / Mixed 端口（带可选 `Proxy-Authorization: Basic` 认证），也支持标准 SOCKS5（RFC 1928）和用户名密码认证（RFC 1929）。

## 下载与构建

### 1. 下载便携版

可在 [GitHub Actions](https://github.com/deepseek-io/ghost-proxifier/actions) 页面选择最近的成功构建，在底部 **Artifacts** 下载压缩包，解压后运行 `ghost-proxifier-gui.exe`。

> [!TIP]
> 运行环境要求 Windows 10 / 11（64 位界面可同时管理 64 位和 32 位目标进程）。Windows 11 默认自带 WebView2 运行时；如旧版 Windows 10 提示缺失，安装微软官方 WebView2 Runtime 即可。

### 2. 本地从源码构建

**环境要求：**
- Windows 10+
- Visual Studio 2022（勾选「使用 C++ 的桌面开发」）
- CMake 3.15+

克隆代码时注意加上 `--recursive` 拉取 `minhook` 子模块：

```cmd
git clone --recursive -b gui https://github.com/deepseek-io/ghost-proxifier.git
cd ghost-proxifier
```

用 CMake 编译（64 位界面 + 32/64 位注入核心）：

```cmd
cmake -S . -B build_x64 -G "Visual Studio 17 2022" -A x64
cmake --build build_x64 --config Release --parallel

cmake -S . -B build_x86 -G "Visual Studio 17 2022" -A Win32
cmake --build build_x86 --config Release --parallel
```

编译完成后产物会统一输出在 `bin/` 目录里：
- `ghost-proxifier-gui.exe` + `ui/` — 桌面图形界面程序与前端资源
- `ghost_core_x64.dll` / `ghost_core_x86.dll` — 注入到目标进程的网络拦截核心
- `ghost_launcher_x64.exe` / `ghost_launcher_x86.exe` — 跨架构注入辅助程序
- `ghost-proxifier.exe` — 命令行管理端（CLI）
- `ghost_dns_dump.exe` — DNS 调试诊断工具

## 命令行用法

除了桌面图形界面，输出目录里的 `ghost-proxifier.exe` 也提供命令行管理功能：

```cmd
# 等待进程启动后立即注入（推荐，最干净）
ghost-proxifier inject chrome.exe

# 连同后续子进程一起注入
ghost-proxifier inject --tree chrome.exe

# 直接注入一个已经在运行的 PID
ghost-proxifier inject 1234

# 从指定 PID 卸载 DLL
ghost-proxifier eject 1234

# 查看状态 / 实时监控流量
ghost-proxifier status
ghost-proxifier monitor
```

代理节点与 DNS 管理命令：

```cmd
ghost-proxifier config show
ghost-proxifier config upstream add myproxy 127.0.0.1:7897
ghost-proxifier config upstream use myproxy
ghost-proxifier config dns 8.8.8.8
```

## 致谢与协议

- 上游核心项目：[liliBestCoder/ghost-proxifier](https://github.com/liliBestCoder/ghost-proxifier)
- 开源协议：MIT License
