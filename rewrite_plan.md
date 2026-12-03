# Lite-Plus 生态 Rust + Go 混编重写方案（严格 1:1 对等版）

## 1. 铁律与范围边界

### 核心原则：重写部分「不多加功能，也不少写功能」
1. **不少写**：凡纳入重写范围的模块，以基线版本源码和现有测试为唯一规格，**子命令、CLI 参数、`AGENT_*` 环境变量、配置文件字段、RPC 方法、错误语义、各平台分支（Linux / Windows / macOS / FreeBSD）、自更新、路径迁移、Btrfs/GPU 采集等全部 1:1 补齐**，不擅自裁剪。
2. **不多加**：不发明原版没有的新参数、新配置、新接口、新抽象或“顺手优化出来的新特性”。唯一的跨语言适配层（Rust Agent ↔ Go 代理双核进程）只做 `nodemgt_hook.go` 的**最小透明转发**，不借机增加额外能力。

### 锁定目标基线
- 主控参考实现：`Lite-Plus` `0.2.2`
- 被控参考实现：`Lite-Plus-agent` `0.2.2.2`
- 前端与主题：`Lite-Plus-web` `0.2.2`、`Lite-theme` `1.3.1`
- 同步策略：先完整啃下 `0.2.2` / `0.2.2.2` 基线，后续按需慢速跟进上游，不追主干日更。

### 明确不做的事（仅限已确认的 3 条边界）
1. **不碰代理双核**：不重写 `xray-core`、`sing-box` 以及 `Lite-Plus-agent` 中的 `nodemgt/*`（39 个生产 Go 文件原样保留为 Go 进程）。
2. **不做旧库迁移**：第二阶段主控跳过所有历史版本（Lite 1.x / Komari / V1–V8 `metrics.db` 及历史 flate T-Digest）原地升级逻辑，直接按 `0.2.2` 当前 schema 建库。
3. **不重写前端与主题**：直接复用官方 `Lite-Plus-web` 与 `Lite-theme` 构建产物。

### 不改动的范围
- 第一阶段联调期间，官方 Go 版 `Lite-Plus 0.2.2` 主控**零改动**，作为对拍基准。
- `Lite-Plus-agent/nodemgt/*` 内部业务逻辑**零改动**，仅外包一个极薄进程入口供 Rust Agent 透明桥接。

---

## 2. 第一阶段详细方案：`Lite-Plus-agent`（194 个生产文件全量归属）

### 2.1 全量文件归属清单（零遗漏）

| 归属 | 原仓库目录 / 文件 | 数量 | 说明 |
| --- | --- | --- | --- |
| **保留 Go（不碰）** | `nodemgt/{coreadapter,runtime,certstore,geostore,quota,limiter,sessions}/*` + `cmd/memory.go`（代理内存模式钩子） | 39 文件 | 原样编译为独立 Go 二进制 `nodemgt-runner`，外部仅包一层 <150 行的本机 IPC 转发入口 |
| **Rust 1:1 重写** | `main.go`、`cmd/{root,checkMem,listDisk,savedtoken,thp_linux,flags/flag}` | 7 文件 | 全部命令（主服务、`check-mem`、`list-disk`）、全部 flags/env/JSON 配置与迁移语义、token 保存、Linux THP 禁用 |
| **Rust 1:1 重写** | `protocol/transport/compress.go`、`protocol/v2/*` | 5 文件 | JSON-RPC 2.0 全部方法、结构体、事件去重、gzip 压缩 |
| **Rust 1:1 重写** | `dnsresolver/`、`requestheaders/`、`remotecontrol/`、`runtimeconfig/`、`ws/`、`tasklog/`、`utils/` | 10 文件 | 自定义 DNS 与 IP 栈偏好、鉴权/CF Access 头、远程控制开关原子持久化、运行配置、安全 WS 封装、任务日志恢复、IDNA 工具 |
| **Rust 1:1 重写** | `server/*`（除 `nodemgt_hook.go` 改为 IPC 桥） | 16 文件 | `auth`、`basicInfo`（含 30s IP 变更监听）、`v2_http`（含 gzip 网关拦截自动降级）、`v2_rpc`、`websocket`、`runtime_config*`、`task`、`route`、`mcp*`、`firewall`、`protection`、`decode_output` |
| **Rust 1:1 重写** | `monitoring/monitoring.go`、`monitoring/netstatic/`、`monitoring/unit/*` | 37 文件 | CPU/内存（含全部内存统计模式）/磁盘（含 Linux Btrfs）/网卡（含通配符过滤）/月重置流量统计/负载/连接数/进程数/Uptime/虚拟化/IP/OS 信息/GPU（NVIDIA/AMD rocm-smi & sysfs + 全平台分支） |
| **Rust 1:1 重写** | `terminal/*` | 11 文件 | Unix PTY + Windows ConPTY、shell 选择、根目录枚举、远程保活、完整文件管理二进制帧协议、`mcp_file` |
| **Rust 1:1 重写** | `firewall/*` | 46 文件 | 通用引擎、规则解析、Linux（`nft`/`iptables`/`ufw`/`firewalld`、boot 恢复、安装计划、防漂移 watch、SSH 端口探测）、Windows 防火墙、服务防护防火墙联动层 |
| **Rust 1:1 重写** | `protection/*` | 11 文件 | `sshd`/`nginx`/`caddy` 日志 tail、inode 变更追踪、`journald` 读取、解析器、频控计数器 |
| **Rust 1:1 重写** | `relocate/*`、`update/update.go` | 11 文件 | 目录/服务迁移（Unix/Windows/macOS 服务识别）、在线自更新校验与替换 |

> 合计：**39（Go 保留）+ 154（Rust 重写）+ 1（`cmd/plusversion` 构建版本辅助工具）= 194 个生产 Go 文件，100% 覆盖无遗漏。**

### 2.2 架构与最小透明 IPC 边界

```mermaid
flowchart LR
    Server["Lite-Plus 0.2.2 主控"]
    Agent["Rust Agent (全部非代理功能 1:1 实现)"]
    Runner["Go nodemgt-runner (原样封装 nodemgt/*)"]

    Server <-->|"WS + HTTP POST /api/clients/v2/rpc"| Agent
    Server <-->|"WS /api/clients/remote"| Agent
    Agent <-->|"本机 IPC (NDJSON 透明转发 nodemgt_hook)"| Runner
```

严格对齐 [server/nodemgt_hook.go](https://github.com/nuomiiiii/Lite-Plus-agent/blob/main/server/nodemgt_hook.go) 与 [cmd/root.go](https://github.com/nuomiiiii/Lite-Plus-agent/blob/main/cmd/root.go) 的现有调用点，**不多做任何额外设计**：
- **启动时机与行为**：与原版 `StartNodemgtRuntime(flags.ConfigFile)` 对齐，传入 `configFile` 和 `NodemgtUDPProbe`；Go Runner 内保留 `SetLiveInboundsHook(setProxyMemoryMode)`。
- **本机传输**：Unix 用 Unix Domain Socket（`0600`），Windows 用本机 Named Pipe（或仅绑定 `127.0.0.1` + 一次性随机鉴权 token），帧格式为 NDJSON。
- **仅转发 2 个方向**：
  - 下行：`nodemgt.control`、`nodemgt.probe`（连同 `event_id`）→ 调用 Go 原 `rt.HandleControl(params, eventID)` 并返回 `bool`；
  - 上行：Go 原 `result`/`sender` 回调（`nodemgt.controlResult`、`nodemgt.usage`、`nodemgt.presence`）→ Rust 调原逻辑发往 `POST /api/clients/v2/rpc` 并回传成功或错误（保留原用量去重与重试行为）。
- **无额外概念**：不新增对外 CLI 开关或面向用户的配置项；进程退出时保证子进程随父进程一并清理。

### 2.3 第一阶段开发节奏（分批落地，最终 100% 齐平）

按依赖关系分 5 个批次推进，**批次只是实现与验证顺序，不是功能裁剪**，全部批次完成才算阶段一验收通过：

| 批次 | 实现模块 | 对齐验收方式（连官方 `Lite-Plus 0.2.2` 主控） |
| --- | --- | --- |
| **B1：入口、配置与通信骨架** | `cmd/*`、`flags`、`savedtoken`、`remotecontrol`、`runtimeconfig`、`dnsresolver`、`requestheaders`、`protocol/v2`、`ws`、`server/{auth,basicInfo,v2_http,v2_rpc,websocket,runtime_config*}`、`utils` | 全参数/环境变量/配置加载与原版行为一致；成功接入官方主控、`basicInfo` / `agent.pull` / `agent.config` / gzip 降级 / 断线重连全部对拍通过 |
| **B2：全量监控、探测与流量统计** | `monitoring/*`（含 `netstatic`、Btrfs、全平台 GPU/OS/Process/Net/Uptime/Virtualization）、`server/route.go`、`server/task.go`（Ping 部分） | 逐字段对比 `agent.report`、`agent.pingResult`、`agent.routeResult`；`check-mem` 与 `list-disk` 子命令输出对齐；月重置流量统计对齐 |
| **B3：代理双核透明桥接** | `nodemgt-runner`（Go 极薄入口）+ Rust `nodemgt_hook` 桥接 | 官方主控下发入站/出站/转发链/按用户路由/用户热更新/出站探活、`nodemgt.usage` 与 `nodemgt.presence` 上报全部与原版行为一致 |
| **B4：远程管理、文件管理与 MCP** | `terminal/*`、`tasklog`、`server/{task,mcp*,decode_output}` | 命令执行与任务恢复、Web 终端（PTY/ConPTY）、文件管理全操作、MCP 命令/取消/续期/撤销/文件操作、`remote_control_enabled` 门控全部对齐 |
| **B5：防火墙、服务防护、迁移、自更新与全平台收口** | `firewall/*`、`protection/*`、`server/{firewall,protection}`、`relocate/*`、`update/*` + Windows/macOS/FreeBSD 分支编译与核验 | Linux 防火墙（nft/iptables/ufw/firewalld）与启动恢复、Windows 防火墙、f2b 服务防护、服务迁移、自更新校验与替换全部对齐；对照原仓库 130 个 `_test.go` 补齐对应行为回归测试 |

### 2.4 第一阶段最终验收标准
1. **功能 1:1 清单打勾完成**：上述 154 个 Rust 映射模块 + 39 个 Go 保留模块逐项对齐 `0.2.2.2`，**零删减、零私自加料**。
2. **协议黑盒对拍通过**：接入未修改的官方 `Lite-Plus 0.2.2` 主控，所有面板页面（监控、探测、回程、终端、文件、定时任务、MCP、节点管理、防火墙、服务防护）端到端通过。
3. **行为回归覆盖**：原 `Lite-Plus-agent` 130 个测试文件中覆盖的协议、解析、状态机和边界条件，在 Rust 侧具备等价测试且全绿。

### 2.5 已登记暂缓项（保留 `shortcut:`，先搁置待后续确认）
以下三项在不引入新生产依赖的前提下暂作降级处理，源码已保留 `shortcut:` 注释，待后续阶段或出现实际部署需求时再决定是否补齐：
1. **WebSocket 帧级压缩（RFC 7692 `permessage-deflate`）**：[websocket.rs](file:///e:/lite-plus/agent/src/server/websocket.rs#L487)（`dial_websocket`）当前未协商 `permessage-deflate`（HTTP JSON-RPC gzip 压缩与网关 HTML 报错自动降级已完整实装）；如服务端要求 WS 帧压缩再追加 RFC 7692 支持。
2. **TLS 加载宿主机系统/私有 CA**：[dnsresolver.rs](file:///e:/lite-plus/agent/src/dnsresolver.rs#L971)（`build_tls_client_config`）当前仅加载内置 `webpki-roots`（适配 musl 静态构建、零额外证书库依赖）；如不带 `-u` 时需要信任宿主机自签或私有 CA，再授权引入 `rustls-native-certs` 生产依赖。
3. **musl / macOS / FreeBSD 平台 GB18030 命令输出解码**：[decode_output.rs](file:///e:/lite-plus/agent/src/server/decode_output.rs#L147) 在 Windows（`MultiByteToWideChar(54936/936)`）与 Linux glibc（`libc::iconv("UTF-8", "GB18030")`）上完整支持 GB18030，但在无内置 GB18030 iconv 的 musl / macOS / FreeBSD 目标上暂返回 `None` 并安全回退至 UTF-16LE（仅限带 BOM 或含 `\0` 字节）/ lossy UTF-8；如需 musl/BSD 静态二进制全平台解码 GB18030，再由用户授权引入 `encoding_rs` 生产依赖。

### 2.6 B2/B3 复核登记的非阻塞小瑕疵与 B5 联动提醒（留待 B5 跨平台收口一并处理）
以下三项不阻塞当前批次收口，统一纳入 B5 跨平台收口阶段处理：
1. **FreeBSD 多 swap 设备汇总行双计**：[mem.rs](file:///e:/lite-plus/agent/src/monitoring/unit/mem.rs#L379-L400) 中 `parse_freebsd_swapinfo` 在多块 swap 设备输出末尾 `Total` 行时会累加汇总行导致翻倍；B5 补 `if fields[0].eq_ignore_ascii_case("Total") { continue; }` 及单测。
2. **macOS `mach_host_self()` 端口引用计数累积**：[cpu.rs](file:///e:/lite-plus/agent/src/monitoring/unit/cpu.rs#L407-L413) 每次采样调用 `libc::mach_host_self()` 会递增 Mach send-right 引用计数；B5 改用 `OnceLock<libc::mach_port_t>` 缓存（或调用 `mach_port_deallocate` 释放）。
3. **B5 `relocate` / `update` 同步携带 `nodemgt-runner`**：B5 实现目录迁移与在线自更新时，需将同目录的 `nodemgt-runner`（Windows 为 `nodemgt-runner.exe`）二进制一并迁移/更新，保持 `resolve_nodemgt_runner_binary()` 可发现。

---

## 3. 第二阶段蓝图（后置，Agent 验收后再细化）：`Lite-Plus` 主控

同样严格遵守 **「重写部分不多加、不少写」**，仅保留已明确的「不做旧库迁移」边界：
- **架构**：Rust 主进程 + 极薄 Go 无状态 Helper（仅原样承接 `nodemgt/subtpl` 的 `proxyparser` 渲染与 `utils/messageSender/javascript` 的 `goja` 脚本执行，**不砍任何现有订阅或通知功能**）。
- **数据库**：按 `0.2.2` 当前主库 SQLite 与指标库（含 SQLite V9 / MySQL / PostgreSQL 方言）新建运行，仅跳过历史版本旧库迁移代码。
- **验证方式**：用第一阶段完成的 Agent 与官方 Go Agent 同时对接，并与官方 `Lite-Plus 0.2.2` 主控逐接口对拍。

---

## 4. 下一步确认

既然范围已明确为 **Agent 全量 1:1（不碰代理双核、不增不减）**，开工前只需确认 1 件事：
- **代码仓库与本地目录放在哪里？**（例如在 `e:\general` 下新建目录，并克隆 `Lite-Plus-agent 0.2.2.2` 作为只读对照源码）
