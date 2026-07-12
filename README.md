# Upkk Source Engine Firewall

[简体中文](README.md) | [English](README.en.md)

Upkk Source Engine Firewall 是面向 CS2、CS:GO 及其他 Source Engine 服务器、基于深度包检测的 Linux 网络防护与转发网关，也是旧版 NDIS 过滤器的 Linux 高性能重构版。项目使用 XDP/TC eBPF 在尽可能靠近网卡的位置识别和处理数据包，C++20 守护进程负责配置、BPF map 更新、统计、主动 A2S 探测和 Web API，正常流量不需要逐包往返用户态。

通过协议识别、Challenge/重试门控、分层限速、临时封禁和查询缓存，本项目可以在一定程度上减缓 A2S 查询洪泛、QConnect 连接攻击和 UDP 伪造报文攻击，减少恶意数据包进入主机协议栈或到达游戏后端。同时支持 UDP 端口转发、本机或远端后端代理，以及多前端端点的统一管理。

> [!IMPORTANT]
> 本项目不是流量清洗中心，也不能解决以占满服务器公网带宽、运营商线路或上游链路为目的的纯流量型 DDoS。链路一旦在到达服务器之前已经拥塞，本机 XDP 无法恢复被占满的带宽。此类攻击不在本项目研究范围内，应配合运营商清洗、高防 IP、Anycast/BGP 清洗或其他上游防护服务。本项目的目标是尽早丢弃可识别的恶意包、降低主机与后端处理压力，不承诺完全阻断所有攻击。

当前版本默认关闭过滤数据面。安装完成后先确认网卡、保护端口、转发规则和白名单，再从 Web UI 启用。

## 界面预览

### 运行概览

![Linux Filter Web UI 运行概览](docs/images/web-dashboard.png)

实时查看包速率、带宽、放行/拦截、活动封禁、A2S/QConnect 来源、转发统计和当前策略。

### A2S 缓存与玩家人数调整

![A2S 缓存与玩家人数调整](docs/images/web-a2s-cache.png)

每个公开端点可以独立配置 INFO、PLAYER、RULES 缓存、主动后端探测和 INFO 玩家人数调整。截图中的地址为文档保留示例，并非真实服务器。

## 核心特性

### A2S 防护与查询缓存

- 严格识别 `A2S_INFO`、`A2S_PLAYER` 和 `A2S_RULES`，支持全局及单来源 PPS 限制、临时封禁和按公开端点隔离状态。
- 守护进程可主动探测本机转发器或远端 Source 后端，处理 Challenge 后缓存 INFO、PLAYER、RULES 单包回应。
- 缓存命中后可由 XDP 直接回复客户端，减少查询洪泛对游戏进程和后端网络的影响；支持 hard TTL、回复带宽预算和最大并发探测数。
- 支持仅缓存回应模式。非白名单来源遇到缓存 miss、过期、split/compressed 或不兼容回应时可直接丢弃，不再把查询转发到后端。

### 自定义玩家人数与服务器 MaxPlayers

- 可对缓存的合法单包 `A2S_INFO` 回应调整显示玩家人数，支持最多 16 档阈值和带符号百分比，例如 `10:+50, 30:+20`。
- 支持设置最低显示人数和最高显示人数；调整结果始终限制在协议允许范围以及后端返回的 `MaxPlayers` 内。
- 可独立启用“修改服务器 MaxPlayers”，直接改写缓存 A2S_INFO 返回的服务器最大人数；当前玩家数会同步限制为不超过新的 `MaxPlayers`。
- 人数转换只在主动探测写入缓存前执行一次，XDP 热路径只复制已经生成的回应，不增加逐包复杂计算。
- 只调整 INFO 中的显示人数，不伪造 `A2S_PLAYER` 玩家列表。

### QConnect 与 UDP 攻击缓解

- 支持 CS2 与 CS:GO QConnect 格式识别、重试次数门控、合法重试间隔、独立洪泛窗口和临时封禁。
- 通过 Challenge/重试状态、来源临时信任、默认拒绝和分级信任降低伪造来源直接建立连接的效果。
- 通用包速率、字节速率、大包速率、自适应攻击模式和自定义端口窗口规则可按公开端点、目标端口或整机作用域统计。
- 支持 IPv4/CIDR 黑白名单、GeoIP2 国家策略、UDP 分片处理和有界 DPI 特征规则，可对匹配流量丢弃、封禁或执行重发门控。

### 端口转发与后端代理

- 最多配置 256 条 IPv4 UDP 转发规则，防护、A2S 缓存和转发可以在同一数据路径协同工作。
- `xdp_route` 适用于双网卡远端后端的高性能直接路由，`tc_nat` 支持本机服务和远端后端的有状态 DNAT/SNAT。
- 支持多个入口网卡、通配或精确 Bind IP、独立前端/后端端口、连接超时和源端口池。
- A2S 主动 Probe 可直接查询转发器或真实后端；缓存 miss 放行时再进入所选转发路径，避免查询流量绕过防护。

### 运维与可观测性

- Web UI 支持配置热更新、实时统计、封禁解封、黑白名单、GeoIP 数据库更新和模块化规则导入导出。
- 实时抓包页面可采样指定端口的 IPv4 UDP 元数据及前 128 字节 L4 内容，用于编写和验证 DPI 规则。
- systemd 服务、异常退出后的 XDP 清理、API Token、默认本机监听和 HTTPS 反向代理部署方式均已集成。
- 数据结构和循环均设置固定上限，避免在 XDP 热路径中引入无界扫描或用户态逐包处理。

## 完整功能列表

- Native XDP，驱动不支持时可自动回退到 Generic XDP。
- IPv4 UDP 目标端口范围过滤，支持最多两层 802.1Q/802.1ad VLAN。
- IPv4/CIDR 黑名单和最高优先级白名单，使用 BPF LPM Trie。
- 严格识别 `A2S_INFO`、`A2S_PLAYER`、`A2S_RULES` 与完整 QCONNECT token。
- A2S 全局 PPS、单来源 PPS 和临时封禁。
- QCONNECT 重试门控与独立洪泛窗口/封禁。
- 可按公开端点、目标端口或全局汇总通用/A2S/QConnect 限速与自适应状态。
- 默认按 `{来源 IPv4, 目标 IPv4, 目标端口}` 隔离，保护端口分片跟踪和封禁表保持固定容量。
- ABI v9 四阶段 XDP tail-call 数据面：入口、通用限速、信任/托底、缓存/转发各自保持 verifier 有界。
- 最多 64 条端口速率规则，支持多个端口/范围、独立窗口、丢弃或临时封禁。
- 内核 LRU 信任等级和按公开端点隔离的 CS2 自动托底，支持 UDP/A2S/QConnect 独立迟滞阈值。
- 最多 256 条 IPv4 UDP 转发规则，支持 `xdp_route` 和本机/远端兼容的 `tc_nat`。
- 262144 项有界 LRU 客户状态表，无整表同步清空。
- Web 热更新、配置持久化、实时统计、黑白名单管理；各功能页使用独立表单和部分 `PUT /api/config`，不会覆盖其他页面配置段。
- A2S 仅缓存回应模式：缓存 miss、过期、不兼容或未配置类型直接丢弃，不把非白名单查询送至后端。
- WebUI 指定单端口实时抓取 IPv4 UDP 元数据及 L4 报文前 128 字节，支持 Hex/String、Length、条件搜索和当前模式复制。
- 最多 8 条有界 UDP DPI 规则：可选目标端口、L4 长度比较、完全/包含匹配、`??` 通配字节、单 IP/全局 PPS、丢弃/封禁/重发门控。
- A2S_INFO 缓存支持最多 16 档玩家人数百分比调整及最低/最高人数；PLAYER 列表不会被伪造。
- GeoIP2 黑名单/白名单国家模式：把 Loyalsoldier `Country.mmdb` 的所选国家网段展开并合并进 XDP LPM Trie，逐包不读取 MMDB。
- systemd 安装、能力收敛、异常退出后的遗留 XDP 清理。
- API Token 保护远程管理。

## 支持范围

- 协议范围：仅 IPv4 UDP。本项目暂未往 TCP 方向扩展，专注于 UDP 协议及 Source 游戏服务防护。
- 当前数据面：IPv4 ingress。
- 当前不包含：IPv6、AF_XDP 用户态慢路径和 split/compressed 多包缓存。

## 重要：系统要求

以下要求直接决定 eBPF 程序能否加载、XDP/TC 能否附加以及转发路径能否工作。编译成功不代表目标服务器满足运行条件。

| 项目 | 要求 | 原因 |
|---|---|---|
| 操作系统 | 推荐 Ubuntu 24.04 LTS 或 Debian 13，并使用 systemd。CURL 一键安装仅支持 Ubuntu/Debian | 安装脚本使用 `apt` 包名、systemd 服务和对应的目录布局；其他发行版需自行解决依赖并手动安装，当前未作为标准部署路径验证 |
| Linux 内核 | 6.8 或更新版本，推荐使用发行版官方通用内核 | 数据面使用 `bpf_loop` 完成有界扫描、缓存复制和校验和计算，并依赖现代 verifier、XDP 与 TC eBPF 能力；旧内核即使能完成用户态编译，也可能在加载 BPF 对象时被内核拒绝 |
| CPU 架构 | `x86_64` 或 `aarch64/arm64` | 构建系统只为这两种架构设置 BPF 目标宏，其他架构会在 CMake 配置阶段直接停止 |
| 内核 eBPF 能力 | 内核必须启用 BPF syscall、XDP、TC-BPF；生产环境应启用 BPF JIT | 所有过滤、限速、缓存回复和转发判定都在内核 eBPF 数据面执行；缺少相关能力时程序无法加载或附加，未启用 JIT 会显著影响高 PPS 场景性能 |
| 权限 | 安装和完整测试需要 root；运行服务需要 `CAP_BPF`、`CAP_NET_ADMIN`、`CAP_PERFMON` | 加载 BPF 程序、创建 map、附加 XDP/TC 和管理网络命名空间都属于特权操作；项目提供的 systemd unit 已收敛到这些运行能力 |
| 锁定内存 | 必须允许服务锁定足够的内存；使用项目提供的 systemd unit 时已设置 `LimitMEMLOCK=infinity` | BPF 程序及有界 LRU、缓存、连接和统计 map 必须常驻内核内存；限制过低会导致 map 创建或 BPF 对象加载失败 |
| 网卡与驱动 | 生产环境推荐支持 Native XDP 的物理网卡和驱动；不支持时可使用 Generic XDP | Native XDP 在驱动早期处理报文，才是高 PPS 部署的首选；Generic XDP 走内核 SKB 路径，适合兼容和功能验证，但性能较低 |
| XDP 程序占用 | 目标网卡不能已有需要保留的 XDP 程序 | 本项目使用“不替换已有程序”的方式附加，检测到占用时会拒绝启动，避免静默覆盖其他网络组件 |
| 转发网络条件 | 使用 `xdp_route` 时必须启用 `net.ipv4.ip_forward=1` 并具备正确的路由、邻居表和回程路径；`tc_nat` 指向 `127.0.0.1` 时还需在入口网卡启用 `route_localnet=1` | XDP FIB 重定向依赖主机三层转发条件；本机回环 DNAT 默认会被 Linux 的路由安全策略拒绝 |
| 源码构建环境 | CMake 3.20+、支持 C++20 的编译器、带 BPF target 的 Clang、Ninja、pkg-config、libbpf 0.8+ 及安装章节列出的开发包 | 守护进程使用 C++20，数据面必须由 Clang 以 `-target bpf` 单独生成 BPF 对象，运行库和 Web/API/GeoIP 功能也需要对应依赖 |

默认部署方式是直接安装到 Linux 宿主机并由 systemd 管理。普通容器通常没有宿主机网卡、BPF、TC 和所需 capabilities 的完整访问权限，因此不属于推荐部署方式；如必须容器化，需要自行提供 host network、BPF 文件系统和上述内核权限，并在宿主机验证实际附加状态。

部署前建议先检查：

```bash
uname -r
uname -m
systemctl --version
sudo bpftool feature probe kernel
ip -details link show dev <网卡>
sudo bpftool net show dev <网卡>
```

`uname -r` 应为 6.8 或更新版本，`uname -m` 应为 `x86_64`、`aarch64` 或 `arm64`。`bpftool feature probe kernel` 用于确认内核 BPF/XDP 能力；最后两条命令用于确认生产网卡存在、驱动状态正常且没有冲突的 XDP 程序。虚拟机或 WSL2 可以用于功能验证，但其虚拟网卡与调度结果不能代表物理机 Native XDP 的 PPS、时延或丢包表现。

## 可独立部署为防护网关

本项目可以作为单独的 Linux 防护节点部署，防护节点本机无需安装或运行 CS2 服务端、SteamCMD 或任何 Source 游戏进程。XDP/TC 在网卡数据路径中处理 UDP，因此不会创建游戏端口的用户态监听 socket；`ss` 或 `netstat` 看不到 Bind 端口属于正常现象。

如果只需要验证过滤、统计和 Web 管理，可以不配置游戏后端。若需要让玩家正常进入服务器，则仍需有一台网络可达的 CS2 后端，但它可以部署在另一台主机、内网或其他受保护网络中：

```text
玩家 / A2S 查询
       │ IPv4 UDP
       ▼
公网 IP:27015
Linux Filter 独立防护节点
  ├─ 黑白名单、GeoIP、限速、DPI、QConnect
  ├─ A2S 缓存命中 ─────────────► XDP_TX 直接回复
  └─ 合法游戏流量 / 缓存 miss
                  │ UDP 转发
                  ▼
          远端 CS2 后端:27015
```

### 选择 UDP 转发方式

| 方式 | 适用场景 | 流量方法与要求 |
|---|---|---|
| `xdp_route` | 防护节点通过独立出口网卡连接远端后端，优先追求最高转发性能 | XDP 完成过滤和地址/端口转换后，通过内核 FIB 查找直接重定向到出口网卡。必须启用 `net.ipv4.ip_forward=1`，配置正确的路由、邻居表和回程路径，并确保后端回应仍经过防护节点 |
| `tc_nat` | 远端后端、本机转发器或本机回环服务，需要更灵活的有状态 DNAT/SNAT | XDP 先完成防护，再放行到 TC ingress/egress 转换地址和端口。指向本机 `127.0.0.1` 时必须为入口网卡启用 `route_localnet=1` |

独立防护节点转发到远端 CS2 的最小配置示例：

```json
{
  "interface": "eth0",
  "port_min": 27015,
  "port_max": 27015,
  "port_forwarding": {
    "enabled": true,
    "interfaces": ["eth1"],
    "source_port_min": 40000,
    "source_port_max": 60999,
    "udp_timeout_seconds": 120,
    "rules": [{
      "enabled": true,
      "protocol": "udp",
      "dataplane": "xdp_route",
      "bind_ip": "203.0.113.10",
      "bind_port": 27015,
      "backend_ip": "10.20.0.20",
      "backend_port": 27015
    }]
  }
}
```

配置时需要注意：

1. `interface` 是玩家流量进入防护节点的入口网卡，`interfaces` 列出转发可能使用的其他网卡。
2. `bind_ip` 必须填写 XDP ingress 实际看到的目标 IPv4。防护节点直接持有公网 IP 时填写公网 IP；若上游 NAT 已改写目标地址，则填写改写后的入口地址。
3. `bind_port` 是对外公开的 UDP 端口，`backend_ip/backend_port` 是远端 CS2 实际监听地址。
4. 示例使用 `xdp_route`；需要 `tc_nat` 时把 `dataplane` 改为 `tc_nat`，并按后端位置满足对应的路由条件。
5. 主机防火墙、安全组和上游网络必须允许公开 UDP 端口进入防护节点，并允许防护节点与后端双向通信。
6. 保存配置后通过 Web“端口转发”页或 `/api/stats` 确认规则已安装、数据面为 ready，并从外部网络实际测试 A2S 查询和游戏连接。

A2S 主动 Probe 也是可选模块。启用后，守护进程按 INFO/PLAYER/RULES 周期查询 `probe_ip:probe_port`，处理后端 Challenge 后写入 XDP map；`probe_ip` 可以直接指向远端 CS2 后端，因此同样不要求防护节点本机运行游戏服务。缓存总开关和主动 Probe 默认均关闭。

## 架构

```text
网卡 RX
  │
  ▼
XDP/eBPF 入口阶段
  ├─ 最高优先级静态白名单 ───► 尾调用核心
  ├─ 临时封禁/静态黑名单 ────► XDP_DROP
  ├─ GeoIP2 LPM 国家策略 ────► XDP_DROP/继续
  ├─ 端口速率策略 ───────────► XDP_DROP/临时封禁
  └─ 有界 DPI 规则 ──────────► XDP_DROP/临时封禁/门控/尾调用
                                  │
                                  ▼
XDP/eBPF 核心阶段
  ├─ 非目标流量 ──────────────► XDP_PASS
  ├─ 白名单 ─────────────────► XDP_PASS / 转发
  ├─ 黑名单/严格白名单 ──────► XDP_DROP
  ├─ PPS/字节/大包限制 ──────► XDP_DROP/PASS
  ├─ A2S/QCONNECT 状态机 ────► XDP_DROP/PASS
  ├─ 信任等级/CS2 托底 ──────► XDP_DROP/PASS
  ├─ 查询缓存命中 ───────────► XDP_TX
  ├─ 缓存 miss 且防火墙放行 ─► XDP route 或 PASS 到 TC NAT
  └─ Backend 回程 ───────────► XDP 反向 NAT → Client

C++20 守护进程
  ├─ JSON 配置持久化
  ├─ libbpf 加载与 map 热更新
  ├─ 主动 A2S Probe / challenge / hard TTL
  ├─ REST API / 实时统计
  └─ 静态 Web UI
```

## 安装

### CURL 一键安装（Ubuntu/Debian）

在目标服务器执行：

```bash
curl -fsSL https://raw.githubusercontent.com/e54385991/Upkk-Source-A2SCache-FireWall/main/scripts/quick-install.sh | sudo bash
```

脚本会询问是否允许 Web 管理界面直接监听公网。直接回车采用安全默认值：只监听 `127.0.0.1:8787`；需要远程访问时，请使用 Nginx/Caddy 等 HTTPS 反向代理或 SSH 端口转发。只有明确输入 `y` 才会监听 `0.0.0.0:8787`，这种公网直连模式使用明文 HTTP，不建议用于生产环境。

脚本会自动安装构建依赖、从本 GitHub 仓库的 `main` 分支下载源码、执行 Release 构建与测试、安装并启动 systemd 服务。每次执行都会生成新的 256 位随机访问密钥，并在完成后输出监听地址、访问地址、访问密钥、配置文件位置和服务检查命令。浏览器首次访问 API 时会提示输入密钥，密钥只保存在当前浏览器的 `localStorage`。

Web UI 支持中文和英文。首次打开时，浏览器语言以 `zh` 开头则使用中文，其他语言默认使用英文；顶部的 `中文 / EN` 可随时切换，选择会保存在当前浏览器的 `localStorage`。

无人值守安装可显式选择监听模式：

```bash
curl -fsSL https://raw.githubusercontent.com/e54385991/Upkk-Source-A2SCache-FireWall/main/scripts/quick-install.sh \
  | sudo env LINUX_FILTER_PUBLIC_ACCESS=no bash
```

### 手动安装

#### 1. 安装构建依赖

Ubuntu/Debian：

```bash
sudo apt update
sudo apt install -y build-essential clang llvm cmake ninja-build pkg-config libbpf-dev libelf-dev zlib1g-dev bpftool libcpp-httplib-dev nlohmann-json3-dev libmaxminddb-dev libcurl4-openssl-dev
```

目标机如果直接使用预编译产物，不需要 Clang 和内核头文件，但仍需要对应的 libbpf、cpp-httplib、libelf 和 zlib 运行库。

#### 2. 构建、测试并安装

```bash
git clone https://github.com/e54385991/Upkk-Source-A2SCache-FireWall.git
cd Upkk-Source-A2SCache-FireWall
chmod +x ./scripts/install.sh
sudo ./scripts/install.sh
```

安装脚本会执行 Release 构建、单元测试、安装 systemd 服务并启动管理界面。过滤引擎仍保持默认关闭。
重复安装时会强制覆盖并逐文件校验 Web 静态资源，然后明确重启已有服务；输出的 `index.html SHA256` 可用于确认实际部署版本。
Web 静态响应同时发送 `no-store/no-cache/must-revalidate/max-age=0`，HTML 内的 JS/CSS 使用版本化 URL，更新后不依赖浏览器强制刷新。

只安装、不立即启动：

```bash
sudo ./scripts/install.sh --no-start
```

手动构建：

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

#### 3. 打开 Web UI

默认仅监听 `127.0.0.1:8787`：

```text
http://127.0.0.1:8787
```

默认监听地址不会接受公网连接。临时管理远程服务器时可使用 SSH 转发：

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

随后在本机打开 `http://127.0.0.1:8787`。长期远程管理应使用下文的 HTTPS 反向代理。

## 首次启用

> [!IMPORTANT]
> **填写主网卡是必须完成的配置。** 先在服务器执行 `ip a`，找到承载公网或游戏流量的主要网卡名称，例如 `eth0`、`ens3` 或 `enp1s0`，再把该名称准确填写到 Web UI 的“基础/端口防护” -> “基础设置” -> “监听网卡”。不要填写 `lo`。同时必须填写实际需要保护的 UDP 起始端口和结束端口，然后保存配置；网卡或端口范围填错时，XDP 无法保护真实入口流量。
>
> 多网卡服务器可再执行 `ip route show default` 确认默认出口网卡，并根据实际网络拓扑确认游戏流量进入的接口。启用后必须回到“运行概览”确认状态为“XDP 过滤引擎在线”，不能只以保存成功作为已生效依据。

```bash
ip a
ip route show default
```

1. 用 `ip -brief link` 确认生产网卡名称。
2. 在“基础/端口防护”中填写网卡和 UDP 端口范围。
3. 先添加管理节点、监控节点等可信来源到白名单。
4. 设置适合服务器容量的阈值。
5. 开启“启用过滤引擎”并保存。
6. 在概览页确认状态为“XDP 过滤引擎在线”。

配置文件位于 `/etc/linux-filter/config.json`。Web 保存采用临时文件加原子替换，并立即更新 BPF map，不需要重启。

## XDP 模式

- `auto`：先尝试 Native；驱动明确不支持时回退 Generic。
- `native`：只允许驱动 Native XDP。性能优先的生产环境推荐此模式。
- `generic`：走内核 SKB 通用路径，兼容性高，但性能低于 Native。

`auto` 不会覆盖网卡上已有的其他 XDP 程序。如果发现已有程序，服务会报告错误并保持未附加状态。

## PPS / 速率计算作用域

基础设置中的 `rate_calculation_mode` 统一控制自适应攻击模式、A2S 查询防护、QConnect 防护和通用流量限制：

- `per_endpoint`：按目标 IPv4 + 目标端口独立统计，默认值，最适合多公网 IP 或相同端口的多实例。
- `per_port`：按目标端口独立统计；相同端口即使目标 IPv4 不同也共享窗口，不同端口互不影响。
- `global`：所有全局保护端口共享窗口，保持整机汇总限速语义。

单 IP 阈值在所选作用域内再按来源 IPv4 区分。`a2s_global_pps` 中的“全局”表示不区分来源 IP，但仍遵守所选端点/端口/整机作用域。端口速率防护有自己的规则和精确端点计数，不受此开关改变。切换作用域只改变后续查找使用的有界 BPF map 键，不引入用户态逐包处理。

## 规则优先级

目标端口范围内的 IPv4 UDP 按以下顺序处理：

1. 白名单命中：立即放行。
2. 已存在的临时封禁或静态黑名单命中：丢弃。
3. GeoIP2 黑/白名单国家策略。
4. 端口速率防护。
5. 自定义 DPI 匹配、限速与处置。
6. `whitelist_only` / `drop_all_udp`。
7. 通用、A2S、QConnect 限速与门控。
8. 信任等级和 CS2 托底准入。
9. 有效缓存的 challenge、回复预算与 XDP_TX；miss/过期/不兼容按配置回源或丢弃。
10. `xdp_route` 直接重定向，或放行到 TC 执行 `tc_nat`。
11. 其余流量进入本机协议栈。

阈值为 `0` 时关闭对应限制。达到阈值的包仍会放行，从下一包开始丢弃。

保护端口的首分片会登记 tuple 并丢弃，已登记的后续分片也会丢弃。`drop_ipv4_fragments` 额外控制无法归属到保护端口的未知 UDP 后续分片。

## 主要配置字段

| 字段 | 含义 |
|---|---|
| `interface` | XDP 挂载网卡 |
| `xdp_mode` | `auto`、`native` 或 `generic` |
| `rate_calculation_mode` | `per_endpoint`、`per_port` 或 `global`；统一控制通用/A2S/QConnect/自适应统计作用域 |
| `port_min` / `port_max` | 保护的 UDP 目标端口范围 |
| `enabled` | 总开关 |
| `drop_all_udp` | 丢弃保护端口内全部 UDP，白名单除外 |
| `whitelist_only` | 保护端口只允许白名单来源 |
| `a2s_global_pps` | 所选计算作用域内、不区分来源 IP 的 A2S 每秒上限 |
| `a2s_per_ip_pps` | 所选计算作用域内的单来源 A2S 每秒上限 |
| `a2s_ban_seconds` | A2S 超限封禁时间 |
| `qconnect_game_mode` | `cs2`（默认：520 字节 UDP 报文 / 512 字节 payload，且偏移 27-511 全零）或 `csgo`（额外在前 1500 字节搜索 QCONNECT） |
| `qconnect_attempts` | 满足连接间隔时先丢弃的连接尝试次数 |
| `qconnect_delay_min_ms` / `qconnect_delay_max_ms` | 合法重连毫秒区间；过快或过慢都会重置门控计数，降低重放攻击效果 |
| `qconnect_flood_pps` / `qconnect_flood_window_ms` | 独立洪泛阈值与窗口 |
| `qconnect_ban_seconds` | QCONNECT 洪泛封禁时间 |
| `qconnect_allow_hours` | 通过门控后的来源 IP 临时白名单时长，默认 6 小时 |
| `qconnect_default_deny` | 非静态白名单来源通过 QCONNECT 门控前拒绝其他 UDP |
| `overview_stats_enabled` | 维护活跃 A2S/QConnect IP 和查询排行；关闭后停止额外 XDP map 更新与 API 枚举 |
| `max_packets_per_sec` | 所选计算作用域内的单来源包数上限 |
| `max_bytes_per_sec` | 所选计算作用域内的单来源帧字节上限 |
| `max_large_packets_per_sec` | 单来源大包数上限 |
| `large_packet_bytes` | UDP payload 大包判定长度 |
| `rate_ban_seconds` | 通用流量超限封禁时间 |
| `adaptive_protection` | 所选计算作用域内的攻击检测阈值、保持时间和 overlay 限制 |
| `port_rate_protection` | 最多 64 条端口/范围单 IP 窗口限速规则 |
| `cs2_failsafe` | 信任 TTL、正常准入等级和 UDP/A2S/QConnect 托底迟滞阈值 |
| `query_cache` | Challenge、XDP_TX、探测周期、hard TTL、回复预算和 endpoint 数组 |
| `port_forwarding` | 多网卡、源端口池、连接超时和 UDP 转发规则 |
| `packet_capture` | 指定端口实时抓包开关、端口和用户态事件上限 |
| `dpi_protection` | DPI 总开关和最多 8 条 UDP 深度包规则 |
| `geoip` | GeoIP2 模式、`Country.mmdb` 路径和 ISO 国家代码数组 |

`query_cache.endpoints` 中 `frontend_ip/frontend_port` 是 XDP ingress 看到的公开端点，`probe_ip/probe_port` 是后续 probe 实际查询的本机转发器或远端 Source 后端。`probe_mode` 只能为 `forwarder` 或 `backend`；仅接受 IPv4 单播地址，且 frontend tuple 必须唯一。

`query_cache.enabled` 控制 XDP 是否使用缓存，`query_cache.active_probe_enabled` 独立控制守护进程是否主动查询后端。主动查询要求两个开关同时开启。`max_concurrent_probes` 可在 1-64 之间调整。

`query_cache.cache_only=true` 时，非白名单 A2S 请求只有缓存命中或有效 Challenge 流程会得到 XDP 回复；miss、hard TTL 过期、不兼容、未启用的查询类型和不可发送状态都直接丢弃，端口转发也不会回源。主动 Probe 使用守护进程独立 socket，不受该入口策略影响。白名单仍保持最高优先级，可用于可信运维节点直连后端。

端点的 `player_count_adjustment` 只处理合法单包 A2S_INFO。多档同时命中时选择阈值最高的一档，按带符号百分比四舍五入后依次应用最低人数和显示人数上限。启用 `server_max_players_enabled` 时会把 A2S_INFO 的 `MaxPlayers` 改为 `server_max_players`；最终当前玩家数限制在 `0..MaxPlayers`。转换在主动探测写缓存前执行一次，XDP 热路径只复制结果。例如：

```json
"player_count_adjustment": {
  "enabled": true,
  "minimum_enabled": true,
  "minimum_players": 8,
  "maximum_enabled": true,
  "maximum_players": 64,
  "server_max_players_enabled": true,
  "server_max_players": 64,
  "tiers": [
    {"threshold": 10, "percent": 50},
    {"threshold": 30, "percent": 20}
  ]
}
```

### 基于 A2S 缓存修改显示玩家人数

玩家人数修改依赖主动获取并缓存合法的 `A2S_INFO` 回应。开始前应先在“基础/端口防护”中正确填写监听网卡和保护端口、启用过滤引擎，并确认防护节点能够通过 UDP 访问 Source 后端。

1. 打开 Web UI 的“A2S 查询缓存”页面，启用“A2S 查询缓存”“允许 XDP_TX 回复”和“主动查询后端”。公网环境建议保持“客户端 Challenge”开启。“仅回应缓存”是可选的严格模式，建议等主动查询状态正常后再启用。
2. 添加查询端点。`Frontend IPv4/端口` 填写客户端实际访问且 XDP ingress 能看到的地址；`Probe IPv4/端口` 填写守护进程能够查询的 Source 服务地址。直接查询真实游戏服时选择 `backend`，查询本机或其他转发入口时选择 `forwarder`。
3. 至少勾选 `INFO`，再勾选“调整 INFO 玩家人数”。`PLAYER` 和 `RULES` 是否缓存可按需选择，它们不影响 INFO 中显示人数的修改。
4. 按需要启用“最低人数”“限制显示玩家人数”或“修改服务器 MaxPlayers”。偏移档使用 `阈值:带符号百分比`，例如 `10:+50, 30:+20`；后端人数严格大于多个阈值时，只应用最高命中阈值的一档。
5. 保存配置，然后点击“清空缓存”和“立即查询”。在“主动查询状态”中确认该端点的 `INFO` 显示 `HEALTHY`；如果失败，优先检查 Probe 地址、UDP 端口、防火墙和后端是否响应 A2S。
6. 从防护节点外部重新发起 `A2S_INFO` 查询验证结果。Steam 服务器浏览器可能保留旧结果，可等待其刷新或使用独立 A2S 查询工具复核。

下面的 G3 虚拟示例启用了最低人数、显示人数上限和服务器 MaxPlayers 修改，并分别设置为 `232`、`233`、`233`，最终服务器浏览器显示 `232/233`。这些数值只用于演示和验证配置，不是推荐的生产参数。

![G3 A2S 缓存玩家人数虚拟示例](docs/images/G3.png)

实际处理顺序固定为：先根据后端真实人数应用偏移档，再应用最低人数和显示人数上限，最后限制为不超过回应中的 `MaxPlayers`；启用“修改服务器 MaxPlayers”后则使用配置的新上限。该功能只改写缓存的 `A2S_INFO` 显示字段，不会增加真实在线玩家，也不会伪造 `A2S_PLAYER` 返回的玩家条目，因此 INFO 显示人数可能与 PLAYER 列表中的实际人数不同。

### Schema v3 模块导入

Web 中端口速率和 DPI 页面均支持 JSON 导出、导入预览和整体替换。导入只替换对应模块，其他配置段不变；预览确认后还需点击保存。文件可以是模块本身，也可以带模块键：

```json
{
  "schema_version": 3,
  "module": "port_rate_protection",
  "port_rate_protection": {
    "enabled": true,
    "rules": [{
      "enabled": true,
      "name": "游戏端口",
      "ports": [{"from": 27015, "to": 27020}],
      "window_seconds": 2,
      "max_packets": 1200,
      "action": "ban",
      "ban_seconds": 600
    }]
  }
}
```

启用的端口规则不能重叠，所有端口和 DPI 的非零 `port` 都必须位于全局 `port_min..port_max`。

### CS2 信任与自动托底

信任表是内核 LRU map：识别到 A2S 升为等级 1，通过 QConnect 重试门控升为等级 2；只有已达到等级 2 的来源，其报文前 1500 字节出现大小写兼容的 `STEAMID` 或 `steamid:` 才能升为等级 3。等级只升不降，各等级独立过期，静态白名单仍具有最高优先级。

`cs2_failsafe` 按 `{公开目标 IPv4, 端口}` 分别统计常规过滤后的 UDP/A2S/QConnect PPS。非零进入阈值连续超过 `enter_seconds` 后进入托底；全部非零退出阈值连续低于 `exit_seconds` 后恢复。托底中，启用信任模式时只额外允许等级 3，否则只允许静态白名单。正常状态的 `normal_required_level` 可设为 1 或 2，退出托底不会批量降低现有信任等级。

Web 的“CS2 防护”页显示每个端点的 PPS、触发原因、持续时间和恢复倒计时。进入/退出阈值为 0 时关闭该类触发器。

### 自定义 DPI 规则

DPI 对保护端口或已配置转发入口的 L4 报文进行匹配，偏移 0 是源端口，因此抓包页复制出的十六进制可直接用于规则。`match_mode=exact` 要求模式覆盖整个 L4 报文；`contains` 在前 128 字节查找模式。模式最多 32 字节，每个 `??` 代表任意一个字节，例如：

```json
{
  "dpi_protection": {
    "enabled": true,
    "rules": [{
      "enabled": true,
      "name": "UDP A2S_INFO 限速",
      "protocol": "udp",
      "match_mode": "contains",
      "length_op": "gt",
      "length_value": 20,
      "port": 27015,
      "pattern": "ff ff ff ff 54 53 6f 75 72 63 65 20 45 6e 67 69 6e 65 20 51 75 65 72 79 00",
      "per_ip_pps": 20,
      "global_pps": 1000,
      "action": "ban",
      "ban_seconds": 600,
      "gate_attempts": 3,
      "gate_min_ms": 1,
      "gate_max_ms": 5000,
      "gate_allow_seconds": 21600
    }]
  }
}
```

`length_op` 可为 `any/eq/lt/gt`。单 IP 和全局阈值均为 0 时首次匹配即执行处置；否则任一已配置阈值超限时处置。`action` 可为 `drop`、`ban` 或 `gate`。门控要求重发间隔位于最小/最大毫秒区间，通过后按来源 IP 和规则写入限时临时白名单。规则使用确定字节锚点预筛，包含扫描和规则数都有固定上限；生产 PPS 仍应在目标物理网卡上实测。

### GeoIP2 数据库

使用 [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip/releases) Release 中的 `Country.mmdb`。安装脚本会创建目录：

```text
/var/lib/linux-filter/geoip2/Country.mmdb
```

可在 Web UI 点击“在线下载/更新最新 Country.mmdb”。后端只允许固定 HTTPS 地址 `https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb`，并只允许写入 `/var/lib/linux-filter/geoip2/`；文件限制 128 MiB，下载后先通过 libmaxminddb 校验，再在同目录原子替换。也可手动复制文件或配置其他本地绝对路径，但自定义目录不开放在线写入。

守护进程只在下载和应用配置时读取 MMDB，并把所选国家的 IPv4 网段按相邻前缀合并后写入 BPF LPM Trie。数据面不调用 libmaxminddb、不访问磁盘，每个启用 GeoIP 的 IPv4 UDP 包只增加一次内核 LPM map 查询。数据库不存在或元数据无效时禁止启用，Web UI 会显示路径和错误。

GeoIP2 是较低优先级策略，顺序固定为：

1. 静态 IP/CIDR 白名单命中后直接放行，绕过 GeoIP2。
2. 已存在的临时封禁或静态黑名单命中后直接丢弃，不再执行 GeoIP2。
3. 前两项均未命中时才执行国家黑名单/白名单判断。
4. GeoIP2 放行后再进入 DPI、A2S、QConnect、通用限速、缓存和转发。

因此国家白名单不会解除某个 IP 的临时封禁或静态黑名单，国家黑名单也不会阻断显式静态白名单。该顺序在 XDP 内核测试中有独立用例。LPM 查询开销很低，但“几乎无影响”仍需在目标物理网卡、驱动 Native XDP 和真实 PPS 下测量，不能以 WSL2 结果代替生产性能数据。

GeoIP2 配置示例：

```json
{
  "geoip": {
    "enabled": true,
    "mode": "blacklist",
    "database_file": "/var/lib/linux-filter/geoip2/Country.mmdb",
    "countries": ["CN", "RU"]
  }
}
```

### XDP/TC 端口转发

`port_forwarding.enabled` 是独立模块开关；全局 `enabled` 仍决定是否加载数据面。每条规则必须选择 `dataplane`：

- `xdp_route`：双网卡远端后端的最高性能路径，XDP FIB 查找后直接重定向。需要 `ip_forward=1`、完整路由/邻居和回程网卡。
- `tc_nat`：XDP 完成防护和缓存后放行到 TC ingress/egress 做有状态 DNAT/SNAT，支持本机监听服务或远端后端。TC 只使用固定 handle/priority，不删除现有 qdisc/filter。

旧配置缺少 `dataplane` 时迁移为 `xdp_route` 保持原行为；Web 新规则默认 `tc_nat`。UDP bind 端口位于保护范围时，缓存命中直接回复，缓存 miss 才进入选定转发路径。

```json
{
  "port_forwarding": {
    "enabled": true,
    "interfaces": ["eth1"],
    "source_port_min": 40000,
    "source_port_max": 60999,
    "allocation_attempts": 8,
    "udp_timeout_seconds": 120,
    "rules": [
      {
        "enabled": true,
        "protocol": "udp",
        "dataplane": "xdp_route",
        "bind_ip": "74.91.124.21",
        "bind_port": 27015,
        "backend_ip": "192.168.50.121",
        "backend_port": 27015
      }
    ]
  }
}
```

转发只处理 IPv4 UDP、无 IPv4 options 的非分片报文。只有存在启用的 `xdp_route` 规则时才强制要求 `net.ipv4.ip_forward=1`。Native XDP 是高性能部署首选。源端口池应明显大于并发连接数，端口耗尽或 FIB 查找失败时会 fail closed 并增加对应统计。

`bind_ip` 可以填写入口实际目标 IPv4，也可以填写 `0.0.0.0` 作为通配规则；精确地址优先。XDP/TC 自身不创建 socket，所以 `ss`、`netstat` 只会显示真实本机后端服务。`tc_nat` 指向 `127.0.0.1` 时需启用入口网卡的 `route_localnet`，统计 API 和 Web 会给出诊断：

```bash
sudo sysctl -w net.ipv4.conf.eth0.route_localnet=1
```

本机服务可监听 `127.0.0.1:<backend_port>` 或合适的本机/通配地址。Web“端口转发”页显示规则写入数、活动连接、FIB/TC 附加状态和 `route_localnet` 告警。

```bash
sudo sysctl -w net.ipv4.ip_forward=1
# 持久化时写入 /etc/sysctl.d/90-linux-filter.conf
```

例如公网网关持有 `74.91.124.21:27015`，实际 Source 位于 `192.168.50.121:27015`：

```json
{
  "frontend_ip": "74.91.124.21",
  "frontend_port": 27015,
  "probe_mode": "backend",
  "probe_ip": "192.168.50.121",
  "probe_port": 27015,
  "cache_info": true,
  "cache_player": true,
  "cache_rules": true
}
```

若 NAT 在 Linux Filter 所在主机之前已经把目标地址改为 `192.168.50.121`，则 frontend 应填写 XDP ingress 实际看到的 `192.168.50.121`。可用 `tcpdump -ni <网卡> udp port 27015` 确认。

白名单和黑名单保存在同一 JSON 中，API 会将地址规范化为标准 IPv4 CIDR，例如 `192.168.1.7` 保存为 `192.168.1.7/32`。

## 远程 Web 管理

默认只监听 `127.0.0.1:8787`。推荐让 Nginx、Caddy 等反向代理在公网提供 HTTPS，再转发到本机地址；不需要把 Linux Filter 改为 `0.0.0.0`。Nginx 示例：

```nginx
server {
    listen 443 ssl;
    server_name filter.example.com;

    ssl_certificate     /etc/letsencrypt/live/filter.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/filter.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

反向代理不会替代 API Token；浏览器仍会在首次 API 请求时提示输入一键安装脚本输出的随机密钥。还应使用主机防火墙限制管理入口来源。

若必须直接监听远程地址，编辑 `/etc/linux-filter/linux-filter.env`：

```ini
LINUX_FILTER_LISTEN=0.0.0.0
LINUX_FILTER_PORT=8787
LINUX_FILTER_API_TOKEN=替换成足够长的随机字符串
```

然后执行：

```bash
sudo systemctl restart linux-filter
```

非回环地址没有 Token 时，服务会拒绝启动。直接监听 `0.0.0.0` 时服务只提供 HTTP，Bearer Token 会以明文传输；应仅用于受信任的隔离网络，并通过主机防火墙限制来源。

## API

```text
GET    /api/health
GET    /api/config
PUT    /api/config
GET    /api/stats
GET    /api/cache/status
POST   /api/cache/refresh
DELETE /api/cache
GET    /api/geoip/status
POST   /api/geoip/download
GET    /api/capture/events?after=0&limit=200
DELETE /api/capture/events
GET    /api/qconnect/allowlist
DELETE /api/qconnect/allowlist?ip=198.51.100.10
DELETE /api/qconnect/allowlist
GET    /api/bans
DELETE /api/bans?ip=198.51.100.10
DELETE /api/bans
GET    /api/lists?kind=whitelist|blacklist
POST   /api/lists             {"kind":"blacklist","cidr":"203.0.113.0/24"}
DELETE /api/lists?kind=blacklist&cidr=203.0.113.0%2F24
```

WebUI“访问名单”中的“门控临时白名单”会显示通过连接门控的来源 IP、剩余有效时间，并支持单条撤销或全部清空；“临时黑名单”显示自动封禁的来源、目标端点、剩余时间和触发原因，并支持按 IP 解封或全部清空。运行概览显示最近 60 秒活跃 QConnect/A2S IP、查询来源 Top 15，以及旧版控制台同类的实时查询/连接输入、过滤后速率、PPS、保护开关、名单数和数据容器数量。关闭 `overview_stats_enabled` 后隐藏这些组件并停止维护查询明细。

## 实时抓包

左侧“实时抓包”页面可选择一个端口并开始/停止采样。XDP 仅在 UDP 源端口或目标端口命中时向 1 MiB ring buffer 提交固定 168 字节事件，不会把完整包或全量流量复制到用户态。事件包含时间、ingress ifindex、源/目标 IPv4 与端口、帧/L4/负载长度，并附带从 L4 头开始的前 128 字节十六进制快照。WebUI 可按报文内容、IP、端口和帧长度搜索，并可一键复制带空格的十六进制。守护进程队列上限为 100-5000 条，WebUI 每 500ms 增量拉取。生产排障结束后应关闭抓包，以保持最小热路径开销。

## 设计来源与许可

端口转发的 rule/connection/reverse-port map 分层参考了 [gamemann/XDP-Proxy](https://github.com/gamemann/XDP-Proxy) 的高性能 XDP NAT 架构。本项目实现为原有过滤器内的单程序数据路径，使 UDP 必须先通过防火墙与缓存策略，并增加多网卡共享状态、Web 配置、代际失效和统计；上游项目采用 [MIT License](https://github.com/gamemann/XDP-Proxy/blob/master/LICENSE.md)。

远程模式请求示例：

```bash
curl -H "Authorization: Bearer $LINUX_FILTER_API_TOKEN" \
  http://127.0.0.1:8787/api/stats
```

## 运行检查

```bash
systemctl status linux-filter
journalctl -u linux-filter -f
sudo bash -c '. /etc/linux-filter/linux-filter.env; curl -H "Authorization: Bearer ${LINUX_FILTER_API_TOKEN:-}" http://127.0.0.1:8787/api/stats'
sudo bpftool net show dev eth0
ip -details link show dev eth0
```

Native 模式通常显示 `xdp`，Generic 模式显示 `xdpgeneric`。

## 停止和回滚

正常停止服务会安全卸载它自己附加的 XDP 程序：

```bash
sudo systemctl stop linux-filter
```

进程被 `SIGKILL` 后，systemd 的 `ExecStopPost` 会按程序名和网卡清理遗留挂载。也可以手动执行：

```bash
sudo /usr/sbin/linux-filterd \
  --config /etc/linux-filter/config.json \
  --detach
```

该命令只卸载名称为 `filter_xdp` 的程序，不会移除网卡上的其他 XDP 程序。

卸载并保留配置：

```bash
sudo /usr/libexec/linux-filter/uninstall.sh
```

连配置一起删除：

```bash
sudo /usr/libexec/linux-filter/uninstall.sh --purge
```

## 性能建议

- 生产环境使用支持 Native XDP 的网卡和驱动，明确选择 `native`。
- 在真实流量回放下测量 Mpps、丢包率、CPU、p99/p999 时延，不用 WSL 数据代表生产结果。
- 白名单/黑名单使用 CIDR 聚合，减少 Trie 项数。
- 默认限速键是 `{来源 IPv4, 目标 IPv4, 目标端口}`；选择 `per_port` 或 `global` 时按文档折叠目标字段。
- Web、日志和统计不参与逐包判定，轮询频率不会改变 XDP 热路径。
- 遇到需要复杂 GeoIP 或应用层处理的流量，再增加 AF_XDP 慢路径；不要让所有包默认进入用户态。
