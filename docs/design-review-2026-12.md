# Ghost Proxifier 设计缺陷与 Bug 清单（2026-12 审查）

> 审查范围：`core/`、`cli/`、`gui/`、`ui/`、`.github/workflows/`、`compile.bat`、`tests/`。
> 审查方式：只读代码审查，**未编译、未实际复现**。行号基于 `gui` 分支 `a963c73` 加上当时的未提交改动。
> 核实标记：✅ = 已回到源码逐行确认；🔍 = 子代理审查结论，部分抽查过，修复前需再确认。
>
> 约定：`core/`、`cli/` 下的条目按 AGENTS.md 要求，需用户明确同意后才改。修完一条就把 `[ ]` 改成 `[x]`，并在"修复记录"里写上提交号。

## 建议修复顺序

1. G-01、G-02（改动小、影响大，只动 `gui/`）
2. C-02、C-03、C-04（内核高危，需同意改 `core/`）
3. G-03、G-04、G-05
4. C-01（DllMain 初始化，改动大，需要单独设计）
5. 其余中、低优先级

---

## 一、高优先级

### GUI 宿主

- [x] **G-01 未捕获异常会让整个 GUI 退出** ✅
  - 位置：`gui/webview_host.cpp:250-257`（`EmitEvent` 的 `dump()`）、`webview_host.cpp:272-310`（RPC 在 detach 线程里执行、`req.value()`）；`gui/backend.cpp:386-387`、`407`（UDP 原始字节直接存储）
  - 问题：`HandleRpc` 和 `dump()` 外面都没有 try。nlohmann 默认遇到非法 UTF-8 就抛 `type_error.316`；`params.value("pid", DWORD)` 收到字符串时也会抛异常。
  - 后果：本机任意进程往 `127.0.0.1:45002` 发一个带非法 UTF-8 的包，GUI 就会 `std::terminate`。前端传错参数类型同样会崩。
  - 修复思路：RPC 线程和 `EmitEvent` 都包一层 try/catch，出错时回 `{ok:false,error}`；`dump()` 改用 `error_handler_t::replace`，或者在入库时做 UTF-8 清洗；`HandleWebMessage` 先检查 `req.is_object()`。

- [x] **G-02 停止和注入时按文件名匹配，误伤同名进程** ✅
  - 位置：`gui/backend.cpp:1860-1872`（`targets/injectRunning`）、`1892-1903`（`targets/stop`）、`1924-1938`（`targets/stopByPath`），以及 `targets/checkRunning`、`BuildTargetsJson` 里的 `byName` 回退
  - 问题：完整路径对不上时，会退回按 exe 文件名匹配。
  - 后果：目标是 `python.exe`、`node.exe`、便携版 `chrome.exe` 这类程序时，点"停止"会结束系统里所有同名进程，"注入运行中实例"也会把 DLL 注入到无关进程。
  - 修复思路：杀进程和注入只按完整路径匹配（路径大小写不敏感，并做规范化）；拿不到路径（权限不足）的进程跳过，不再回退按名称匹配。只读展示可以保留名称匹配，但要标明"仅名称匹配"。

- [x] **G-03 注入配置靠全局共享状态传递，并发时会串台** ✅
  - 位置：`gui/process_manager.cpp:229-286`（`WriteDllConfigFile`、`ApplyGhostEnvToSelf`、`InjectProcessByPid`）
  - 问题：给运行中进程注入时，配置写在 GUI 自身进程的环境变量里，并且所有目标共用 exe 目录下同一个 `ghost_config.ini`。`GHOST_GUID` 设置后从不清除；`WriteDllConfigFile` 的返回值没有检查。
  - 后果：watcher 线程和 RPC 线程同时注入时，A 目标可能用上 B 的上游或账号密码。之后启动的代理终端会继承上一个目标的 GUID，流量会算到错误的卡片上。安装在 Program Files 等不可写目录时，ini 写入失败也不报错，DLL 会用旧配置或默认配置。
  - 修复思路：短期先给注入流程加全局锁，并且每次都完整设置或清除所有 `GHOST_*` 变量。长期改为按 PID 传配置（例如带 PID 或 GUID 后缀的命名共享内存或文件，路径放到用户可写目录）。写入失败要报错。

- [x] **G-04 注入失败后照样恢复运行，流量直连** ✅
  - 位置：`gui/process_manager.cpp:384-400`（`LaunchProcessSuspendedAndInject`）、`443-455`（`LaunchProxyTerminal`；这里还缺少对 DLL 文件是否存在的检查）
  - 后果：目标程序在没有代理的情况下正常运行，用户以为流量走了代理。
  - 修复思路：注入失败时 `TerminateProcess` 掉挂起的进程，并返回错误；或者把这个行为做成可选项（"失败时终止 / 允许直连"），默认终止。

- [x] **G-05 配置文件可能被写坏，用户配置会被清空** ✅
  - 位置：`gui/backend.cpp:107-216`（`LoadConfig`）、`218-289`（`SaveConfig`）
  - 问题：
    - RPC 并发执行，多个 `SaveConfig` 会同时写同一个 `config.json.tmp`；写入结果和 `MoveFileExW` 的返回值都不检查。
    - `LoadConfig` 只给 `parse` 包了 try，`value()` 遇到类型不符照样抛异常，启动就崩；`upstream` 数组没有做 `is_object()` 检查。
    - 解析失败时静默退回默认配置，下一次保存就把原配置覆盖掉。
  - 修复思路：`SaveConfig` 加专用写锁，并检查写入和替换的返回值；`LoadConfig` 整体加 try，对每一项做类型校验；解析失败时先把原文件备份成 `config.json.bad-<时间>`，再用默认配置，并在界面上提示用户。

### 内核（core）——需用户同意后再改

- [ ] **C-01 DllMain 在 loader lock 下同步执行完整初始化** ✅
  - 位置：`core/ghost_core.cpp:171-183`
  - 问题：注释写的是"起工作线程"，代码实际直接调用 `GhostInit()`。WSAStartup、建 socket、`LoadLibraryA("dnsapi.dll")`、`MH_EnableHook`（会冻结所有线程）、`WaitForSingleObject(Global mutex, INFINITE)`（`dns_cache.cpp:34`）全都在 loader lock 下执行。
  - 附带问题：`SetThreadContextInject`（`injector.cpp:9`）全仓库没有调用方，"首线程执行 GhostInit" 这条路径从未生效。
  - 后果：注入到正在运行的多线程进程时，可能死锁或初始化失败。
  - 修复思路：CreateRemoteThread 注入时改为由远程线程调用导出的 `GhostInit`（注入器 `LoadLibrary` 后再 `GetProcAddress` 调用），或者在 DllMain 里只 `CreateThread`。挂起启动的场景需要确保 hook 在主线程恢复前装好，所以要单独设计并测试。
  - **状态（2026-12-20）：未修复。** 本轮没有改动 DllMain/GhostInit，留待单独处理并在真实进程上测试。

- [x] **C-02 Direct 模式和入站连接被 I/O 闸门误拦** ✅
  - 位置：`core/hooks_socket.cpp:54-79`（`IsNonProxyExternalTcpSocket`）、`127-172`（`GateSocketIo`）、`212`、`324`、`453`
  - 问题：
    - (a) Direct 节点的 connect 直接放行，不登记状态。第一次 send/recv 时会被判成"注入前就存在的非代理 TCP"，返回 `WSAECONNRESET`，导致 Direct 模式下所有外网 TCP 都不通。
    - (b) `accept()` 得到的入站连接同样会被拦。
    - (c) `port != proxyPort` 只比较了端口，没比较 IP。目标端口恰好等于代理端口的连接会绕过重定向，之后在闸门里被拦，必定失败。
  - 修复思路：Direct 放行的连接和 accept 得到的连接要登记为 PassThrough 状态（或者 hook `accept`/`AcceptEx`）；判断"是否连代理"时同时比较 IP 和端口；"注入前已存在的连接"改用注入时刻的快照来判定。

- [x] **C-03 NetLog 内容超过 1024 字节会终止宿主进程** ✅
  - 位置：`core/utils.cpp:57-60`
  - 问题：`vsprintf_s(body[1024])` 在缓冲区不够时调用 invalid parameter handler，静态 CRT 下默认直接终止进程。
  - 触发点：`proxy.cpp:244-245`（代理返回的首行）、`dns.cpp:109`、`274`、`285`、`332`，以及 `hooks_socket.cpp:715`、`786`（A 记录列表）。
  - 修复思路：改用 `_vsnprintf_s(body, sizeof(body), _TRUNCATE, ...)` 截断输出。

- [x] **C-04 UDP 的 connect/WSAConnect 被当成 TCP 转发到代理** 🔍
  - 位置：`core/hooks_socket.cpp:415-435`、`453-509`、`285-387`
  - 问题：`hook_connect` 只在 AF_INET 分支里检查 `SOCK_DGRAM`，并且只特判了 53 和 443 端口；`hook_WSAConnect` 完全不检查 socket 类型。
  - 后果：已连接 UDP（WebRTC/STUN、游戏、NTP、IPv6 DNS）会被重定向到代理，并在 UDP 上发出 HTTP CONNECT，5 秒后超时，socket 被标成 Blocked。
  - 修复思路：所有 connect 入口先取 `SO_TYPE`，非 `SOCK_STREAM` 的一律不走 TCP 代理流程（按模式选择直连或拦截）。

- [x] **C-05 DNS 应答解析没有边界检查** 🔍
  - 位置：`core/dns.cpp:63-106`（`DnsWorkerThread`）、`200-217`（`DnsQueryOnSocket`）
  - 问题：`rlen < 12` 时就会越界读；question 和 answer 循环都没有检查 `off < rlen`；读 `type`、`dlen` 之前没有检查 `off + 10 <= rlen`。
  - 后果：上游返回畸形应答时堆越界读，进程可能崩溃。
  - 修复思路：统一写一个带边界检查的 DNS 解析函数（含压缩指针的环路保护）。

- [x] **C-06 eject 后目标进程必然崩溃** 🔍
  - 位置：`cli/commands_inject.cpp:640-662`、`gui/process_manager.cpp:458-511`；DllMain 没有处理 `DLL_PROCESS_DETACH`
  - 问题：卸载 DLL 时不禁用 hook、不调用 `MH_Uninitialize`；`DnsProxyThread`、`StatsThread` 是无限循环，停不下来。引用计数大于 1 时，`FreeLibrary` 返回非零，界面会误报"已卸载"。
  - 修复思路：导出一个 `GhostShutdown` 函数（停线程、`MH_DisableHook(MH_ALL_HOOKS)`、`MH_Uninitialize`），eject 时先调用它再卸载；在做好之前，界面上先禁用 eject 或给出风险提示。

---

## 二、中优先级

- [x] **G-06 退出时访问已销毁的对象** ✅
  - 位置：`gui/backend.cpp:961-976`（自动测速线程 detach 且捕获 `this`）、`gui/webview_host.cpp:302-310`（RPC 线程 detach）、`gui/main.cpp:313-314`
  - 修复思路：用计数器跟踪在途线程，析构前等它们结束（或者改成线程池并 join）；RPC 回包前检查宿主是否还存活。

- [x] **G-07 watcher 可能把无关进程当成子进程注入** ✅
  - 位置：`gui/process_manager.cpp:201-226`（`CollectProcessTree`）
  - 问题：只看 `th32ParentProcessID`，不校验子进程的创建时间是否晚于父进程。PID 被复用后，无关进程也会被认成子进程。
  - 修复思路：子进程的创建时间必须晚于父进程的创建时间。

- [x] **G-08 并发 RPC 没有顺序保证，旧 tick 会覆盖新状态** 🔍
  - 位置：`gui/webview_host.cpp:302`；`ui/app.js:701-708`（`applyState` 无条件替换状态，并且每次都 `setLang`）
  - 后果：快速连续切换开关时，最后保存的可能是旧值；界面会回退大约 1 秒（刚删掉的项又出现，语言切回旧值）。
  - 修复思路：后端给状态加单调递增的 `revision`，前端只接受更新的版本；同一个目标的修改类 RPC 串行执行。

- [x] **G-09 前端每秒全量重绘** ✅
  - 位置：`ui/app.js:691-699`（`renderAll`），由每次 tick 触发
  - 后果：所有页面每秒都重建 `innerHTML`，导致按钮点击偶尔丢失、日志和 DNS 表里的文字无法选中复制；base64 图标也每秒重新发送、重新解码。
  - 修复思路：只渲染当前显示的页面；列表按 key 做差量更新；图标改成按路径缓存或单独接口获取，不再放进每次 tick 的数据里。

- [x] **G-10 每次 tick 都把上游明文密码推给页面，WebView 缺少加固** 🔍
  - 位置：`gui/backend.cpp:1152`；`gui/webview_host.cpp:194`（DevTools 常开）、`87-122`（不校验消息来源）、`209-219`（不限制导航）；`ui/index.html` 没有 CSP
  - 修复思路：状态里只返回 `hasPassword`，编辑时留空表示不修改密码；Release 版关闭 DevTools；校验消息来源必须是 `https://app.ghost.local`；拦截 `NavigationStarting` 和 `NewWindowRequested`；加上 CSP。

- [x] **G-11 m_logSeq 在加锁前自增** ✅
  - 位置：`gui/backend.cpp:405`
  - 后果：多线程同时写日志时会出现重复序号。修复思路：在锁内自增，或者改成 atomic。

- [x] **G-12 TelemetryLoop 持锁调用 ExtractIconDataUri** ✅
  - 位置：`gui/backend.cpp:1029`、`1075`、`1135`
  - 修复思路：把图标的获取移到锁外。

- [x] **C-07 握手推迟到第一次 send/recv，服务器先发数据的协议会卡住** 🔍
  - 位置：`core/proxy.cpp:405`、`core/hooks_socket.cpp:127-131`
  - 后果：非阻塞的 SMTP、FTP、POP3、IMAP、MySQL 等协议会一直挂起（只有 `GHOST_SYNC=1` 能规避）。
  - 修复思路：connect 完成后主动做握手（异步状态机），或者 hook `select`、`WSAPoll`、`WSAEventSelect`。

- [x] **C-08 阻塞 socket 上的握手没有超时** 🔍
  - 位置：`core/utils.cpp:133-178`、`core/proxy.cpp:10-27`
  - 修复思路：握手期间临时设置 `SO_RCVTIMEO` 和 `SO_SNDTIMEO`，结束后恢复原值。

- [x] **C-09 IPv6 socket 重定向到 v4-mapped 地址时没有关闭 IPV6_V6ONLY** 🔍
  - 位置：`core/hooks_socket.cpp:236-249`、`350-363`、`472-485`
  - 另外：IPv6 分支不调用 `GetDomainByRealIp`，CONNECT 时只能带 IP 字面量。

- [x] **C-10 GHOST_DNS_PORT 两边理解不一致** 🔍
  - 位置：`core/config.cpp:65-67`（DLL 当作本地网关端口）；`cli/commands_inject.cpp:555`、`gui/process_manager.cpp:256`、`315`（当作上游 DNS 端口）
  - 修复思路：拆成 `GHOST_DNS_UPSTREAM_PORT` 和 `GHOST_DNS_GATEWAY_PORT` 两个变量，三方统一。

- [x] **C-11 DNS 网关每个请求开一个线程，句柄不关、数量不限、connect 无超时** 🔍
  - 位置：`core/dns.cpp:149-154`、`32-33`；`core/dns_pool.cpp:23`

- [x] **C-12 DNS 共享缓存和映射表的问题** 🔍
  - 位置：`core/dns_cache.cpp:29-46`、`89-91`、`126`；`core/utils.cpp:4-8`
  - 问题：(a) 创建 `Global\` 映射失败后，每次解析都泄漏一个 mutex 句柄；(b) 只比较 32 位 hash，碰撞时返回错误的 IP；(c) IP 到域名的映射没有上限，后写覆盖先写；(d) 跨进程 mutex 用 INFINITE 等待。

- [x] **C-13 子进程注入超时太短** 🔍
  - 位置：`core/injector.cpp:179-188`、`141`；`core/hooks_process.cpp:62-81`；`core/ghost_injector.cpp:46`、`63` 与 `ghost_launcher.cpp:69` 的超时互相对不上
  - 后果：负载高时远程内存可能被提前释放，注入成功却被记成失败；还可能多弹一次 UAC，甚至重复注入。

- [x] **C-14 ConnectEx 携带的初始数据被报告为 0 字节** 🔍
  - 位置：`core/hooks_socket.cpp:220-224`、`252`、`272-273`

- [ ] **C-15 hook_WSARecvFrom 只处理同步完成** 🔍
  - 位置：`core/hooks_socket.cpp:729-790`
  - 问题：overlapped 完成时源地址不会改回 DNS 服务器地址；`751-752` 行只解析 `lpBuffers[0]`，长度却取总字节数，多缓冲区时会越界读。
  - **状态（2026-12-20）：部分修复。** 越界读已修（解析长度限制在 `lpBuffers[0].len` 内并做边界检查）；overlapped 完成时的源地址回写仍未做。

- [x] **C-16 伪造的 DNS_RECORD 字段错误** 🔍
  - 位置：`core/hooks_dns.cpp:281`、`287-290`、`356-359`、`427-430`
  - 问题：Section 被标成 Question；`DnsQuery_A` 返回的是宽字符名；AAAA 查询返回的是 A 记录。

- [x] **C-17 DNS 和 QUIC 存在泄漏，处理不一致** 🔍
  - 问题：dot 模式下代理 DNS 失败会静默回退到系统 DNS（`hooks_dns.cpp:44-46`、`99-101`）；只有 dot 模式拦截 UDP 443；`WSASendTo` 只处理 AF_INET；ConnectEx 不做 DoH 检查；`IsKnownDoHServer` 忽略端口（`utils.cpp:181`）。

- [x] **C-18 DLL 路径先转成 CP_ACP 再用 LoadLibraryA 加载** 🔍
  - 位置：`core/ghost_injector.cpp:95-110`、`core/ghost_launcher.cpp:40-59`、`cli/commands_inject.cpp:152-165`
  - 修复思路：统一改用 `LoadLibraryW` 和宽字符路径。

- [x] **C-19 CLI 配置读写问题** 🔍
  - 位置：`cli/utils.cpp:31-52`
  - 问题：解析失败时返回空对象，之后保存会覆盖整个 config.json；UTF-8 路径被交给窄字符版的流，目录里有非 ASCII 字符时读写失败。

- [x] **C-20 子进程配置来源不可靠** 🔍
  - 位置：`core/hooks_process.cpp:101-104`、`core/config.cpp:86-132`、`cli/commands_inject.cpp:111-141`
  - 问题：调用方传了自定义环境块时，子进程拿不到 `GHOST_*` 变量，只能回退读全局 ini；CLI 写的 ini 缺少 `proxy_type`、账号密码、`auto_tree`；密码明文写在环境变量里，会被所有子进程继承。与 G-03 一起设计。

- [x] **C-21 closesocket 和正在进行的握手之间有竞争** 🔍
  - 位置：`core/hooks_socket.cpp:794-800`、`core/proxy.cpp:439`、`459-463`

---

## 三、低优先级

- [ ] **L-01 HTTP 测速只要收到字节就算成功** ✅ —— `gui/backend.cpp:918-924`。407、502 也会显示"可用"；应解析状态码（2xx 或 204 才算成功）。
- [ ] **L-02 HTTP CONNECT 只用 `" 200 "` 判断成功** 🔍 —— `core/proxy.cpp:240`；`gui/backend.cpp:1766` 同样如此。另外域名可能含 CR/LF，拼进请求头会造成头注入（`proxy.cpp:211-224`）。
- [ ] **L-03 DnsProxyThread 不检查 bind 返回值** 🔍 —— `core/dns.cpp:133-156`，bind 失败后会 100% CPU 空转。
- [ ] **L-04 shellcode 没有对 GetProcAddress 判空** 🔍 —— `core/shellcode.cpp:44-50`。目前是死代码，启用前必须先补上。
- [ ] **L-05 CLI 解析 stats 时 guid 永远读不到** 🔍 —— `cli/utils.cpp:162`，第一个 key 带前导空格。
- [ ] **L-06 前端不看 res.ok** 🔍 —— `ui/app.js:898`、`924`、`1511`、`1527`、`1547`、`1700`、`1724`、`1749`，后端返回失败也提示成功；测速失败没有处理。
- [ ] **L-07 rpc() 没有超时，异步事件处理函数没有 catch** 🔍 —— `ui/app.js:5-15`。
- [ ] **L-08 设置页控件每秒被 tick 覆盖** 🔍 —— `ui/app.js:682-688`、`564`，只有 `setCheckUrl` 有焦点判断。
- [ ] **L-09 弹窗请求存在竞态** 🔍 —— `ui/app.js:929-948`、`1200-1213`、`1012-1019`。
- [ ] **L-10 renderIconHtml 没有转义 src，escapeHtml 不转义单引号** 🔍 —— `ui/app.js:127-129`、`52-58`。目前不可利用。
- [ ] **L-11 i18n 有写死的文本** 🔍 —— `ui/app.js:167`、`186`；后端的中文错误文案会原样显示在英文界面里。
- [ ] **L-12 CSV 导出问题** 🔍 —— `ui/app.js:1764`、`1770`：引号没转义、没防公式注入、`revokeObjectURL` 调用过早。
- [ ] **L-13 工作流加固** 🔍 —— `.github/workflows/build.yml:14`、`54`、`61`：action 固定到 commit SHA、声明最小 `permissions`、checkout 设 `persist-credentials: false`、产物附 SHA256 校验文件，并考虑代码签名。
- [ ] **L-14 compile.bat 不会同步更新子模块** 🔍 —— `compile.bat:8`。
- [ ] **L-15 测试脚本比较脆弱** 🔍 —— `tests/dashboard-scan.mjs` 是对源码文本做断言；`tests/process-status.mjs:82` 用固定的 profile 目录，跑完也不清理。

---

## 已核对、没有问题的地方

- 未提交的 `gui/dashboard_cache.h` 和 `DashboardCache` 改动没有发现明显错误。
- 前端没有发现可利用的 XSS，外部字符串都经过了 `escapeHtml`。
- i18n 的 key 中英文齐全，各 332 个。
- 后端对未知 RPC 方法会回错误；窗口隐藏或最小化时会跳过 tick。
- 前后端消息字段一致；submodule 已固定版本（`1e9ad1e`）。

## 修复记录

| 编号 | 提交 | 日期 | 备注 |
|------|------|------|------|
| G-01 | 未提交 | 2026-12-20 | UDP 文本先校验 UTF-8，不合法时按 CP_ACP 转码；dump 用 replace；RPC/事件/tick 全部 try/catch，异常转成 `{ok:false}` 回包。**未编译验证** |
| G-02 | 未提交 | 2026-12-20 | 停止、注入、检测只按完整路径（规范化后）匹配；读不到路径的进程只展示、不操作。**未编译验证** |
| G-03 | 未提交 | 2026-12-20 | `g_injectMutex` 串行化写 ini 和注入；GHOST_GUID 每次设置或清除；注入运行中进程时 ini 写失败直接报错。**未编译验证** |
| G-04 | 未提交 | 2026-12-20 | 挂起启动后 DLL 缺失或注入失败时 TerminateProcess，不再 Resume；终端启动补上 DLL 检查。**未编译验证** |
| G-05 | 未提交 | 2026-12-20 | LoadConfig 逐字段类型校验，损坏文件备份为 `.bad-<时间>` 并写日志；SaveConfig 加 `m_saveMutex`，检查写入和替换结果。**未编译验证** |
| G-06 | 未提交 | 2026-12-20 | Backend 和 WebViewHost 统计在途后台线程，析构时等待（分别最多 10s 和 15s）。**未编译验证** |
| G-07 | 未提交 | 2026-12-20 | CollectProcessTree 排除创建时间早于父进程的"子进程"（PID 复用）。**未编译验证** |
| G-08 | 未提交 | 2026-12-20 | 状态带单调递增的 `rev`（在最早一次读取时分配），前端丢弃旧版本；修改类 RPC 用 `m_mutationMutex` 串行。**未编译验证** |
| G-09 | 未提交 | 2026-12-20 | tick 只渲染侧边栏和当前页；切页时补渲染；applyStaticDom 只在语言变化时执行。**未在界面中验证** |
| G-10 | 未提交 | 2026-12-20 | 状态只给 `hasPassword`，编辑留空表示不改、清空用户名表示清除密码；Release 版关闭 DevTools；校验消息来源；拦截外部导航和新窗口（http(s) 交给系统浏览器）；加 CSP。**未编译验证** |
| G-11 | 未提交 | 2026-12-20 | `m_logSeq` 自增挪到 `m_mutex` 内。**未编译验证** |
| G-12 | 未提交 | 2026-12-20 | 图标提取全部挪到锁外。**未编译验证** |
| C-01 | — | — | **未修复**。DllMain/GhostInit 本轮未改动，需单独设计并在真实进程上测试。 |
| C-02 | 未提交 | 2026-12-20 | 新增 `Direct` 状态和 `PassThrough` 结果；Direct 节点、连代理本身（IP+端口都比较）、入站连接（按监听表判定）登记为 Direct。"注入前连接"没用快照方案。**未编译验证** |
| C-03 | 未提交 | 2026-12-20 | NetLog、StatsThread 改用 `_vsnprintf_s(..., _TRUNCATE, ...)`。**未编译验证** |
| C-04 | 未提交 | 2026-12-20 | 三个 connect 入口先取 `SO_TYPE`，非 TCP 不走代理；UDP 443 一律拦截，UDP 53 仅 dot 模式重定向到网关。ConnectEx 只处理 SOCK_STREAM。**未编译验证** |
| C-05 | 未提交 | 2026-12-20 | 新增带边界检查和压缩指针环路保护的 `ParseDnsResponse`，DNS worker、池查询、recvfrom/WSARecvFrom 统一使用。**未编译验证** |
| C-06 | 未提交 | 2026-12-20 | 改为"原地停用"：新增 `core/ghost_control.h` 命名事件通道（Stop/Start/Inactive），DLL 控制线程收到 Stop 后 `MH_DisableHook(MH_ALL_HOOKS)`、停 stats 上报，DLL 用 PIN 常驻、不再 FreeLibrary；再次注入时发 Start 重读 ini 并重新启用。CLI/GUI 的 eject 改走该通道，旧版 DLL 或沙箱/提权进程会明确报错。停用前已建立但尚未握手的连接可能失效；DnsProxyThread 不停（hook 关闭后无人使用）。**未编译验证** |
| C-07 | 未提交 | 2026-12-20 | 非 sync 模式下 connect/WSAConnect 返回 WSAEWOULDBLOCK 时，起后台线程主动握手（上限 256 个，超限退回延迟握手；线程持有模块引用；只处理本次登记的条目）。ConnectEx 异步路径与阻塞 socket 不变。**未编译验证** |
| C-08 | 未提交 | 2026-12-20 | 握手期间用 `ScopedSocketIoTimeout` 设置 5s 的 SO_RCVTIMEO/SO_SNDTIMEO；DNS 池和 worker 的 connect 用 `ConnectWithTimeout`。DNS 池 `DnsQueryOnSocket` 的 IO 未单独加超时。**未编译验证** |
| C-09 | 未提交 | 2026-12-20 | `BuildProxySockaddr` 对 IPv6 socket 使用 v4-mapped 地址并清 `IPV6_V6ONLY`；v4-mapped 目标补查域名。纯 IPv6 目标仍只带 IP 字面量。**未编译验证** |
| C-10 | 未提交 | 2026-12-20 | 没有拆成两个变量，改为统一语义：`GHOST_DNS_PORT` 和 ini `dns_port` 一律是上游端口；本地网关端口只在运行时绑定。**未编译验证** |
| C-11 | 未提交 | 2026-12-20 | worker 上限 64（超出丢弃请求），RAII 计数，CloseHandle，CreateThread 失败回滚；connect 5s 超时。**未编译验证** |
| C-12 | 未提交 | 2026-12-20 | dns_cache 重写：call_once 初始化，Global→Local 回退，mutex 等 2s（WAIT_ABANDONED 视为获得），hash+域名双重比较，校验 entry_count；IP→域名映射上限 16384，按 FIFO 淘汰。**未编译验证** |
| C-13 | 未提交 | 2026-12-20 | 远程加载等待 10s、launcher 等待 15s，三处统一；超时不释放远程内存（会泄漏一小块）；每次回退前检查是否已加载。**未编译验证** |
| C-14 | 未提交 | 2026-12-20 | 只有 sync 模式保存 ConnectEx 初始数据，并通过 `lpBytesSent` 报告真实长度；异步 ConnectEx 不再代发初始数据。**未编译验证** |
| C-15 | 未提交 | 2026-12-20 | **部分修复**：越界读已修；overlapped 完成时的源地址回写未做。**未编译验证** |
| C-16 | 未提交 | 2026-12-20 | 伪造记录 Section 改为 Answer，A/W 版分别构造窄/宽名称，AAAA 查询返回 `DNS_INFO_NO_RECORDS`。**未编译验证** |
| C-17 | 未提交 | 2026-12-20 | dot 模式代理 DNS 失败不再回退系统 DNS（本地名称和 Direct 节点除外）；QUIC 各模式都拦截；WSASendTo 支持 IPv6；ConnectEx 加 DoH 检查；`IsKnownDoHServer` 只看 443/853。**未编译验证** |
| C-18 | 未提交 | 2026-12-20 | 注入器、launcher、CLI 统一用 `LoadLibraryW` 和宽字符路径。**未编译验证** |
| C-19 | 未提交 | 2026-12-20 | 宽字符路径读写；损坏文件备份为 `.bad-<时间>`；保存先写 `.tmp` 再 `MoveFileExW` 替换；dump 用 replace。**未编译验证** |
| C-20 | 未提交 | 2026-12-20 | DLL 初始化后清掉自身的 GHOST_* 环境变量；AutoTree 子进程用显式构造的 Unicode 环境块；CLI ini 补 `proxy_type`、账号密码、`auto_tree`（**ini 中密码为明文**，与 GUI 一致）。**未编译验证** |
| C-21 | 未提交 | 2026-12-20 | closesocket 碰到握手中的连接最多等 12s，解锁后再写日志。**未编译验证** |
