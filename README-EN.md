<!-- LOGO -->
<p align="center">
  <img src="app_icon.ico" alt="Logo" width="64">
</p>

<h1 align="center">Ghost Proxifier</h1>

<p align="center">
  <a href="README.md">中文</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/deepseek-io/ghost-proxifier/actions" target="_blank"><b>GitHub Actions Download</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/liliBestCoder/ghost-proxifier" target="_blank">Upstream Core</a>
</p>

<p align="center">
  Process-level transparent proxy for Windows — Hook Winsock APIs via DLL injection to route only selected apps through your proxy client. No system proxy changes, no TUN adapter, and no conflicts with corporate VPNs.
</p>

<p align="center">
  <a href="#background">Background</a>
  ·
  <a href="#screenshots">Screenshots</a>
  ·
  <a href="#features">Features</a>
  ·
  <a href="#how-it-works">How It Works</a>
  ·
  <a href="#download--build">Download &amp; Build</a>
  ·
  <a href="#cli-usage">CLI Usage</a>
</p>

---

> [!NOTE]
> Built on the open-source core from [liliBestCoder/ghost-proxifier](https://github.com/liliBestCoder/ghost-proxifier), this project provides both a Windows desktop GUI and CLI tool for per-process transparent proxying, DNS leak protection, and HTTP / Mixed / SOCKS5 upstream proxies.

## Background

In daily development, you often need both a **proxy for external traffic** and a **corporate VPN** running at the same time:

- Running Clash / v2rayN / NekoBox for dev tools, browsers, or package downloads
- Staying connected to a corporate VPN for internal services and code repositories

Turning on a **TUN virtual adapter** often conflicts with the corporate VPN's routing table—either internal hosts become unreachable or the VPN keeps dropping, and maintaining exclusion IP rules by hand is brittle.

Using a **System Proxy / PAC** has the opposite problem: plenty of desktop apps, CLI tools, and background helpers ignore system proxy settings and leak traffic directly.

Ghost Proxifier takes a simpler route: **leave routing tables and system proxy alone**. Keep an HTTP, Mixed, or SOCKS5 inbound port open in your proxy client, pick the apps you want to proxy inside Ghost Proxifier, and everything else—including your corporate VPN—continues working untouched.

## Screenshots

### 1. Active Processes & Inline App Settings
Click any app card to adjust its child-process tracking mode, bound upstream node, DNS protection, and handshake mode directly from the side panel, while viewing active PIDs in real time.

![Active Processes & Detail Drawer](docs/screenshots/ui-processes-en.png)

### 2. Upstream Proxy Nodes (HTTP / Mixed / SOCKS5 & Auth)
Includes icons for common proxy clients, supports multiple HTTP, Mixed, and SOCKS5 endpoints with optional username/password authentication, latency testing, and background health checks.

![Upstream Proxy Nodes](docs/screenshots/ui-upstreams-en.png)

### 3. Grouped Task Manager
Groups running processes by application with app icons, window titles, and executable paths so you can pick a root app and start proxying cleanly with one click.

![Task Manager](docs/screenshots/ui-taskmgr-en.png)

### 4. Real-Time Traffic & Diagnostics
Monitor download/upload throughput per process, live bandwidth charts, connection counts, and run built-in diagnostics for proxy handshakes and DNS tunneling.

![Traffic & Diagnostics](docs/screenshots/ui-traffic-en.png)

## Features

- **Drag & Drop or Smart Discovery**: Drop `.lnk` shortcuts or `.exe` files straight onto the window, scan installed apps with Smart Discovery, or pick an executable manually.
- **Built-in Proxy Terminals**: Open an injected CMD or PowerShell session in one click so `git`, `curl`, `pip`, or `npm` commands run through the proxy tunnel automatically.
- **Automatic Child-Process Tracking**: Keeps track of multi-process apps such as Chrome and VS Code, automatically injecting newly spawned child processes.
- **Per-App Upstream Binding**: Route different apps through different upstream proxy nodes, DNS modes, and handshake settings.
- **DNS Leak & Poisoning Prevention**: Forwards DNS queries from proxied apps through the upstream tunnel and blocks direct DoH / QUIC (UDP 443) fallback attempts.

## How It Works

```text
                      Target Process (e.g. Chrome / VS Code)
  ┌──────────────────────────────────────────────────────────────────────┐
  │  DNS Lookup (getaddrinfo / DnsQuery)   TCP Connect (connect / ConnectEx) │
  └───────────────┬──────────────────────────────────────────┬───────────┘
                  │  Intercepted by ghost_core_x64/x86.dll   │
                  ▼                                          ▼
          Local DNS Tunnel                          Redirect to Proxy Port
      (Maps IP <-> Domain Name)                 (HTTP CONNECT or SOCKS5 Tunnel)
                  │                                          │
                  └────────────────────┬─────────────────────┘
                                       ▼
                     Your Proxy Client (Clash / v2rayN / NekoBox)
```

Key design choices:

1. **Domain-First Proxy Requests**: `connect()` only sees an IP address, so the core checks its DNS `IP → Domain` map first and sends the hostname when available, keeping domain-based rules working in your upstream proxy.
2. **Non-Blocking Lazy Handshake**: Waiting on a proxy handshake inside `connect()` can stall modern non-blocking IO loops. Ghost Proxifier records the pending target on `connect()` and completes the tunnel handshake right before the first `send()`.
3. **HTTP & SOCKS5 Support**: Works with standard HTTP / Mixed ports (including `Proxy-Authorization: Basic`) as well as SOCKS5 (RFC 1928) with username/password authentication (RFC 1929).

## Download & Build

### 1. Download Portable Build

Grab the latest successful build from the [GitHub Actions](https://github.com/deepseek-io/ghost-proxifier/actions) page under **Artifacts**, extract the archive, and launch `ghost-proxifier-gui.exe`.

> [!TIP]
> Requires Windows 10 / 11 (the x64 GUI manages both x64 and x86 target processes). Windows 11 includes the WebView2 Runtime out of the box; on older Windows 10 systems, install Microsoft's WebView2 Runtime if prompted.

### 2. Build from Source

**Requirements:**
- Windows 10+
- Visual Studio 2022 (Desktop development with C++)
- CMake 3.15+

Clone with `--recursive` to fetch the `minhook` submodule:

```cmd
git clone --recursive -b gui https://github.com/deepseek-io/ghost-proxifier.git
cd ghost-proxifier
```

Build with CMake (x64 GUI + x64/x86 injection core):

```cmd
cmake -S . -B build_x64 -G "Visual Studio 17 2022" -A x64
cmake --build build_x64 --config Release --parallel

cmake -S . -B build_x86 -G "Visual Studio 17 2022" -A Win32
cmake --build build_x86 --config Release --parallel
```

Build outputs are placed in `bin/`:
- `ghost-proxifier-gui.exe` + `ui/` — Desktop GUI and frontend assets
- `ghost_core_x64.dll` / `ghost_core_x86.dll` — Hook DLLs injected into target processes
- `ghost_launcher_x64.exe` / `ghost_launcher_x86.exe` — Cross-architecture injection helpers
- `ghost-proxifier.exe` — Command-line interface (CLI)
- `ghost_dns_dump.exe` — DNS diagnostic tool

## CLI Usage

Alongside the desktop UI, `ghost-proxifier.exe` provides full CLI controls for scripting and automation:

```cmd
# Wait for process launch and inject cleanly from start (recommended)
ghost-proxifier inject chrome.exe

# Inject process together with its child processes
ghost-proxifier inject --tree chrome.exe

# Inject into a running PID
ghost-proxifier inject 1234

# Eject DLL from a running PID
ghost-proxifier eject 1234

# Show proxy status or live traffic monitor
ghost-proxifier status
ghost-proxifier monitor
```

Upstream and DNS configuration commands:

```cmd
ghost-proxifier config show
ghost-proxifier config upstream add myproxy 127.0.0.1:7897
ghost-proxifier config upstream use myproxy
ghost-proxifier config dns 8.8.8.8
```

## Acknowledgements & License

- Upstream core project: [liliBestCoder/ghost-proxifier](https://github.com/liliBestCoder/ghost-proxifier)
- License: MIT
