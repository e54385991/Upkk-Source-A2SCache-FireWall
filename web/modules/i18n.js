const STORAGE_KEY = "upkk_firewall_language";

const EN = Object.freeze({
  "Upkk Source Engine Firewall 首页": "Upkk Source Engine Firewall home",
  "基于深度包检测的防护": "Deep packet inspection protection",
  "主导航": "Main navigation",
  "实时统计": "Live statistics",
  "L4 内容显示模式": "L4 content display mode",
  "名单类型": "List type",
  "IP 名单": "IP access list",
  "网络防护控制台": "Network protection console",
  "运行概览": "Overview",
  "基础/端口防护": "Base / Port Protection",
  "CS2 防护": "CS2 Protection",
  "DPI/地域防护": "DPI / GeoIP Protection",
  "A2S 缓存": "A2S Cache",
  "端口转发": "Port Forwarding",
  "实时抓包": "Live Capture",
  "访问名单": "Access Lists",
  "正在连接": "Connecting",
  "等待服务响应": "Waiting for service",
  "尚未同步": "Not synchronized",
  "立即刷新": "Refresh now",
  "状态检测中": "Checking status",
  "正在读取过滤引擎状态": "Reading firewall status",
  "控制台会自动同步实时吞吐、拦截数据与当前防护策略。": "The console automatically synchronizes throughput, blocked traffic, and active policies.",
  "当前包速率": "Current packet rate",
  "packets / 秒": "packets / second",
  "当前带宽": "Current bandwidth",
  "实时入站流量": "Live inbound traffic",
  "累计放行": "Total passed",
  "已通过数据包": "Packets passed",
  "累计拦截": "Total blocked",
  "已丢弃数据包": "Packets dropped",
  "活跃封禁": "Active bans",
  "当前来源地址": "Current source addresses",
  "运行时间": "Uptime",
  "服务持续运行": "Service uptime",
  "转发到后端": "Forwarded to backend",
  "回程到客户端": "Returned to clients",
  "累计数据包": "Cumulative packets",
  "活跃 QConnect IP": "Active QConnect IPs",
  "活跃 A2S IP": "Active A2S IPs",
  "最近 60 秒": "Last 60 seconds",
  "实时负载": "Live load",
  "数据包速率": "Packet rate",
  "字节速率": "Byte rate",
  "大包速率": "Large-packet rate",
  "策略摘要": "Policy summary",
  "管理配置": "Manage configuration",
  "监听网卡": "Interface",
  "保护端口": "Protected ports",
  "A2S 防护": "A2S protection",
  "QConnect 防护": "QConnect protection",
  "自适应模式": "Adaptive mode",
  "查询缓存": "Query cache",
  "XDP 端口转发": "XDP forwarding",
  "查询来源排行（前 15）": "Top query sources (15)",
  "来源 IP": "Source IP",
  "QConnect 查询": "QConnect queries",
  "总次数": "Total",
  "最后出现": "Last seen",
  "等待统计数据": "Waiting for statistics",
  "实时防护数据": "Live protection data",
  "A2S 查询": "A2S queries",
  "QConnect 连接": "QConnect connections",
  "查询保护": "Query protection",
  "A2S 策略状态": "A2S policy status",
  "连接保护": "Connection protection",
  "PPS 输入 / 丢弃 / 放行": "PPS input / dropped / passed",
  "名单状态": "List status",
  "数据容器": "State containers",
  "调整后点击保存，过滤引擎将应用新策略。": "Save after editing to apply the new policy.",
  "配置已同步": "Configuration synchronized",
  "保存并应用": "Save and apply",
  "基础设置": "Base settings",
  "定义监听网卡、UDP 端口范围与全局工作模式。": "Configure the interface, UDP port range, and global operating mode.",
  "XDP 工作模式": "XDP mode",
  "自动（优先 Native）": "Auto (prefer native)",
  "仅 Native": "Native only",
  "Generic 兼容模式": "Generic compatibility",
  "生产环境推荐 Native": "Native is recommended for production",
  "填写 Linux 网络接口名称": "Enter a Linux network interface name",
  "例如 eth0": "e.g. eth0",
  "字节": "bytes",
  "秒": "seconds",
  "毫秒": "milliseconds",
  "小时": "hours",
  "次": "attempts",
  "次/窗口": "attempts / window",
  "个": "entries",
  "PPS / 速率计算作用域": "PPS / rate calculation scope",
  "按公开端点（目标 IP + 端口）": "Per public endpoint (destination IP + port)",
  "按目标端口": "Per destination port",
  "全部保护端口汇总": "All protected ports combined",
  "统一应用于通用、A2S、QConnect 与自适应攻击统计": "Applies to generic, A2S, QConnect, and adaptive statistics",
  "起始端口": "Start port",
  "结束端口": "End port",
  "启用过滤引擎": "Enable firewall",
  "关闭后不再执行数据包防护": "Disables packet protection",
  "丢弃全部 UDP": "Drop all UDP",
  "保护端口内的 UDP 将全部拒绝": "Reject all UDP on protected ports",
  "仅允许白名单": "Whitelist only",
  "名单外的来源地址全部拒绝": "Reject every source outside the whitelist",
  "丢弃后续 IPv4 分片": "Drop subsequent IPv4 fragments",
  "防止分片绕过；可能影响合法分片流量": "Prevents fragment bypass; may affect legitimate fragmented traffic",
  "查询运行概览": "Collect overview statistics",
  "统计活跃 A2S/QConnect IP 与来源排行；关闭可减少 XDP map 更新和 API 枚举": "Track active A2S/QConnect IPs and rankings; disable to reduce map updates.",
  "端口速率防护": "Port rate protection",
  "按来源 IP、目标 IP、目标端口独立计数；最多 64 条规则。": "Count independently by source IP, destination IP, and destination port; up to 64 rules.",
  "等待运行状态": "Waiting for runtime status",
  "内核 LRU 来源窗口": "Kernel LRU source windows",
  "规则": "Rules",
  "活动窗口": "Active windows",
  "丢弃 / 封禁": "Dropped / banned",
  "端口规则": "Port rules",
  "端口可填写单个值或范围，例如 27015, 27020-27025；启用规则之间不能重叠。": "Ports may be individual values or ranges, e.g. 27015, 27020-27025; enabled rules cannot overlap.",
  "导入": "Import",
  "导出": "Export",
  "添加规则": "Add rule",
  "XDP/TC 内核端口转发": "XDP/TC kernel forwarding",
  "XDP 先完成防火墙与缓存；可选择双网卡 xdp_route，或兼容本机/远端后端的 tc_nat。": "XDP applies firewall and cache first; choose dual-NIC xdp_route or local/remote-compatible tc_nat.",
  "额外 XDP 网卡": "Additional XDP interfaces",
  "例如 eth1, eth2": "e.g. eth1, eth2",
  "逗号分隔；用于后端回程，主网卡无需重复填写": "Comma-separated interfaces for backend return traffic; do not repeat the primary interface.",
  "源端口池起点": "Source-port pool start",
  "源端口池终点": "Source-port pool end",
  "分配尝试次数": "Allocation attempts",
  "越小越快；端口池足够大时推荐 8": "Lower values are faster; 8 is recommended when the port pool is large enough.",
  "UDP 状态超时": "UDP state timeout",
  "TCP 状态超时": "TCP state timeout",
  "转发规则": "Forwarding rules",
  "XDP/TC 转发均在内核处理，不创建 socket，因此 ss/netstat 不会显示监听端口": "XDP/TC forwarding runs in the kernel and creates no sockets, so ss/netstat will not show listening ports.",
  "已写入规则": "Installed rules",
  "活动连接": "Active connections",
  "最多 256 条；Bind IP + 端口 + 协议必须唯一。TCP 只走 NAT 快路径，不适用 UDP/A2S 策略。": "Up to 256 rules; each Bind IP, port, and protocol tuple must be unique. TCP uses only the NAT fast path and does not use UDP/A2S policies.",
  "添加端点": "Add endpoint",
  "A2S 查询防护": "A2S query protection",
  "限制服务器查询请求，抑制查询放大与高频扫描。": "Limit server queries to suppress amplification and high-rate scanning.",
  "全局速率上限": "Scope-wide rate limit",
  "单 IP 速率上限": "Per-IP rate limit",
  "封禁时长": "Ban duration",
  "按时间窗口控制连接握手尝试，降低连接洪泛影响。": "Control handshake attempts by time window to reduce connection floods.",
  "游戏协议": "Game protocol",
  "门控丢弃次数": "Gate drop attempts",
  "最小连接间隔": "Minimum retry interval",
  "最大连接间隔": "Maximum retry interval",
  "洪泛阈值": "Flood threshold",
  "洪泛检测窗口": "Flood window",
  "洪泛封禁时长": "Flood ban duration",
  "门控白名单时长": "Gate allow duration",
  "门控前默认拒绝 UDP": "Deny UDP before gate admission",
  "小于或等于此值会重置门控计数，防止快速重放": "Values at or below this threshold reset the gate counter to prevent rapid replay.",
  "大于或等于此值会重置门控计数": "Values at or above this threshold reset the gate counter.",
  "通过门控后按来源 IP 准入，默认 6 小时": "Admit the source IP after it passes the gate; the default duration is 6 hours.",
  "非静态白名单来源只有 QConnect 可尝试门控；通过后才允许其他 UDP": "Sources outside the static allowlist may only attempt QConnect gating; other UDP is allowed after admission.",
  "自适应攻击模式": "Adaptive attack mode",
  "按公开 frontend 独立检测攻击，并临时收紧 A2S 与 QConnect。": "Detect attacks per configured scope and temporarily tighten A2S and QConnect.",
  "A2S 触发阈值": "A2S trigger threshold",
  "QConnect 触发阈值": "QConnect trigger threshold",
  "基线违规阈值": "Baseline violation threshold",
  "攻击模式保持": "Attack-mode hold time",
  "攻击期单来源 A2S": "Attack-mode per-source A2S",
  "攻击期 QConnect 门控": "Attack-mode QConnect gate",
  "CS2 托底与信任等级": "CS2 failsafe and trust levels",
  "A2S → L1，QConnect 门控 → L2，L2 报文识别 STEAMID → L3": "A2S → L1, QConnect gate → L2, STEAMID in an L2 packet → L3",
  "PPS，0 表示关闭触发器": "PPS; 0 disables the trigger",
  "过滤后流量仍超阈值时自动进入白名单托底，并在恢复窗口后自动退出。": "Enter whitelist failsafe when post-filter traffic remains excessive and exit after recovery.",
  "启用信任等级": "Enable trust levels",
  "正常最低等级": "Normal minimum level",
  "等级 1": "Level 1",
  "等级 2": "Level 2",
  "有效期": "TTL",
  "进入 / 退出": "Enter / exit",
  "进入 / 恢复持续": "Enter / recovery duration",
  "尚无端点托底状态": "No endpoint failsafe status",
  "A2S 查询缓存": "A2S query cache",
  "frontend 是公网入口；probe 是守护进程后续探测的转发器或后端地址。": "Frontend is the public endpoint; probe is the forwarder or backend queried by the daemon.",
  "仅回应缓存": "Cache-only responses",
  "缓存 miss、过期或不兼容时直接丢弃，不访问后端": "Drop cache misses, expired entries, and incompatible requests without contacting the backend.",
  "客户端 Challenge": "Client challenge",
  "公网强烈建议保持开启；攻击模式会强制启用": "Strongly recommended for public endpoints; attack mode forces this on.",
  "允许 XDP_TX 回复": "Allow XDP_TX replies",
  "关闭时只保留过滤与缓存旁路统计": "When disabled, only filtering and cache-bypass statistics remain.",
  "主动查询后端": "Actively probe backend",
  "按配置周期查询 Probe 地址并更新 XDP 缓存": "Query the probe address on the configured schedule and update the XDP cache.",
  "INFO 周期": "INFO interval",
  "PLAYER 周期": "PLAYER interval",
  "RULES 周期": "RULES interval",
  "最大并发探测": "Maximum concurrent probes",
  "探测超时": "Probe timeout",
  "全局回复预算": "Global reply budget",
  "单来源回复预算": "Per-source reply budget",
  "Frontend / Probe 端点": "Frontend / probe endpoints",
  "Frontend 端口": "Frontend port",
  "最多 256 个；frontend IP + 端口必须唯一。": "Up to 256 endpoints; each frontend IP and port pair must be unique.",
  "主动查询状态": "Active probe status",
  "显示每个 frontend 的 INFO/PLAYER/RULES 最近探测结果。": "Show the latest INFO, PLAYER, and RULES probe result for each frontend.",
  "立即查询": "Probe now",
  "清空缓存": "Clear cache",
  "尚未读取主动查询状态": "Probe status not loaded",
  "通用流量限制": "Generic traffic limits",
  "设置单来源流量阈值与大包识别标准。": "Set per-source traffic limits and the large-packet threshold.",
  "最大包速率": "Maximum packet rate",
  "最大字节速率": "Maximum byte rate",
  "大包最大速率": "Maximum large-packet rate",
  "大包判定阈值": "Large-packet threshold",
  "异常流量封禁时长": "Abnormal-traffic ban duration",
  "自定义深度包防护": "Custom deep packet protection",
  "匹配 L4 报文（从源端口开始）；最多 8 条规则、32 字节模式、包含模式扫描前 128 字节。?? 表示任意一个字节。": "Match the L4 packet starting at the source port. Supports up to 8 rules, 32-byte patterns, and bounded contains scans over the first 128 bytes. ?? matches any byte.",
  "DPI 规则": "DPI rules",
  "限速均为 1 秒窗口；端口 0 表示整个全局保护范围。": "Rate limits use one-second windows; port 0 means the entire protected range.",
  "GeoIP2 国家策略": "GeoIP2 country policy",
  "读取 Loyalsoldier Country.mmdb，启用时只在 XDP LPM Trie 查询。优先级低于静态白名单、静态黑名单和临时封禁。": "Load Loyalsoldier Country.mmdb and query only the XDP LPM trie while enabled. Static allowlists, static blocklists, and temporary bans take priority.",
  "模式": "Mode",
  "黑名单国家": "Blocked countries",
  "只允许所选国家": "Allow selected countries only",
  "国家代码": "Country codes",
  "Country.mmdb 路径": "Country.mmdb path",
  "例如 CN, US": "e.g. CN, US",
  "ISO 3166-1 两字母代码，逗号分隔": "Comma-separated ISO 3166-1 alpha-2 codes",
  "默认 /var/lib/linux-filter/geoip2/Country.mmdb；文件无效时禁止启用": "Default: /var/lib/linux-filter/geoip2/Country.mmdb. An invalid file cannot be enabled.",
  "Country.mmdb 可用": "Country.mmdb is available",
  "在线下载/更新最新 Country.mmdb": "Download/update Country.mmdb",
  "尚未检查数据库": "Database not checked",
  "实际优先级：": "Effective priority:",
  "静态白名单直接放行 → 临时黑名单/静态黑名单直接丢弃 → GeoIP2 国家策略 → DPI、A2S、QConnect 与通用限速。Country.mmdb 只在下载和应用配置时解析，逐包不访问文件；启用后每包只增加一次内核 LPM 查询，生产最高性能请选择 Native XDP。": "Static allowlist pass → temporary/static blocklist drop → GeoIP2 policy → DPI, A2S, QConnect, and generic rate limits. Country.mmdb is parsed only when downloaded or applied; packets never access the file. Enabling it adds one kernel LPM lookup per packet. Use Native XDP for maximum production performance.",
  "指定端口实时抓包": "Live capture for a selected port",
  "在 XDP 入口按源端口或目标端口采样 TCP/UDP 元数据，并复制 L4 报文前 128 字节。": "Sample TCP/UDP metadata at XDP by source or destination port and copy the first 128 bytes of the L4 packet.",
  "抓取端口": "Capture port",
  "浏览器保留事件": "Events retained in browser",
  "开始抓包": "Start capture",
  "停止抓包": "Stop capture",
  "清空列表": "Clear list",
  "搜索报文/IP/端口": "Search packet / IP / port",
  "十六进制、IP、端口或网卡": "Hex, IP, port, or interface",
  "协议": "Protocol",
  "最小帧长度": "Minimum frame length",
  "最大帧长度": "Maximum frame length",
  "尚未启动": "Not started",
  "启用后仅将指定端口的包头元数据送入用户态": "When enabled, only packet-header metadata for the selected port is sent to user space.",
  "时间": "Time",
  "源": "Source",
  "目标": "Destination",
  "源端口": "Source port",
  "目标端口": "Destination port",
  "内容": "Content",
  "操作": "Actions",
  "尚无抓包事件": "No capture events",
  "白名单": "Whitelist",
  "黑名单": "Blacklist",
  "门控临时白名单": "Gate allowlist",
  "临时黑名单": "Temporary blacklist",
  "地址或 CIDR 网段": "Address or CIDR range",
  "添加": "Add",
  "刷新": "Refresh",
  "地址 / 网段": "Address / range",
  "类型": "Type",
  "名单使用说明": "Access-list guidance",
  "白名单来源将优先放行，不受常规过滤规则影响。": "Allowlisted sources are passed first and bypass normal filtering rules.",
  "例如 192.168.1.10 或 10.0.0.0/8": "e.g. 192.168.1.10 or 10.0.0.0/8",
  "在上方输入 IP 地址或 CIDR 网段即可添加": "Enter an IP address or CIDR range above to add it.",
  "当前版本支持单个 IPv4 地址及 IPv4 CIDR 网段；IPv6 数据面将在下一阶段加入。": "This version supports individual IPv4 addresses and IPv4 CIDR ranges. IPv6 data-plane support is planned for a later release.",
  "用于可信来源，拥有最高放行优先级。": " is for trusted sources and has the highest pass priority.",
  "用于恶意来源，将在入口直接丢弃。": " is for malicious sources and is dropped immediately at ingress.",
  "由通过 QConnect 门控的来源自动生成，到期自动失效，也可手动撤销。": " is created automatically for sources that pass the QConnect gate; it expires automatically and can be revoked manually.",
  "显示 XDP 自动封禁的来源、目标端口、剩余时间和触发原因。": " shows sources automatically banned by XDP, including destination port, remaining time, and trigger reason.",
  "变更提交后由服务端立即应用，无需重启过滤引擎。": "The service applies submitted changes immediately without restarting the firewall.",
  "启用": "Enable",
  "未启用": "Disabled",
  "已启用": "Enabled",
  "正常": "Normal",
  "实时": "Live",
  "每 5 秒汇总": "Updated every 5 seconds",
  "每 2 秒": "Every 2 seconds",
  "失败": "Failed",
  "全部": "All",
  "不限": "Any",
  "删除": "Delete",
  "撤销": "Revoke",
  "解除封禁": "Unban",
  "复制": "Copy",
  "关闭": "Close",
  "名称": "Name",
  "端口 / 范围": "Ports / ranges",
  "统计窗口": "Counting window",
  "单 IP 最大包数": "Maximum packets per IP",
  "超限处置": "Limit action",
  "仅丢弃超限包": "Drop excess packets only",
  "丢弃并临时封禁": "Drop and temporarily ban",
  "报文匹配": "Packet match",
  "包含（前 128 字节）": "Contains (first 128 bytes)",
  "完全匹配整个 L4 报文": "Exact entire L4 packet",
  "长度比较": "Length comparison",
  "不限制": "No restriction",
  "L4 长度": "L4 length",
  "十六进制模式": "Hex pattern",
  "单 IP 上限": "Per-IP limit",
  "全局上限": "Scope-wide limit",
  "丢弃": "Drop",
  "丢弃并封禁 IP": "Drop and ban IP",
  "重发门控并临时白名单": "Retry gate and temporary allowlist",
  "门控最小间隔": "Gate minimum interval",
  "门控最大间隔": "Gate maximum interval",
  "临时白名单时长": "Temporary allow duration",
  "数据面": "Data plane",
  "TC NAT（本机/远端兼容）": "TC NAT (local/remote compatible)",
  "XDP Route（双网卡最高性能）": "XDP Route (highest dual-NIC performance)",
  "Bind 端口": "Bind port",
  "Backend 端口": "Backend port",
  "查询端点": "Query endpoint",
  "Probe 模式": "Probe mode",
  "Probe 端口": "Probe port",
  "调整 INFO 玩家人数": "Adjust INFO player count",
  "启用最低人数": "Enable minimum players",
  "启用人数上限": "Enable player cap",
  "最低玩家人数": "Minimum players",
  "最高玩家人数": "Maximum players",
  "限制显示玩家人数": "Limit displayed player count",
  "修改服务器 MaxPlayers": "Override server MaxPlayers",
  "显示人数上限": "Displayed player cap",
  "服务器 MaxPlayers": "Server MaxPlayers",
  "修改 A2S_INFO 返回的服务器最大人数": "Override the server capacity reported in A2S_INFO",
  "偏移档": "Adjustment tiers",
  "阈值:带符号百分比，最多 16 档；最高命中阈值生效": "Threshold:signed percentage, up to 16 tiers; the highest matching threshold applies",
  "端口速率规则": "Port rate rule",
  "端口转发规则": "Port forwarding rule",
  "正在抓包": "Capturing",
  "抓包已停止": "Capture stopped",
  "管理服务在线": "Management service online",
  "管理服务离线": "Management service offline",
  "XDP 过滤引擎在线": "XDP firewall online",
  "XDP 未附加": "XDP not attached",
  "XDP 当前未附加": "XDP is not attached",
  "XDP 防护运行中": "XDP protection active",
  "XDP 附加失败": "XDP attach failed",
  "无法读取实时状态": "Unable to read live status",
  "无法连接过滤引擎": "Unable to connect to the firewall",
  "请确认服务正在运行，并检查控制台与 API 的网络连接。": "Verify that the service is running and check the console and API connection.",
  "配置已保存并应用": "Configuration saved and applied",
  "有尚未保存的修改": "Unsaved changes",
  "同步失败": "Synchronization failed",
  "服务连接异常": "Service connection error",
  "防护策略正在生效": "Protection policy is active",
  "过滤引擎当前已停用": "Firewall is disabled",
  "端口速率防护已启用": "Port rate protection enabled",
  "端口速率防护未启用": "Port rate protection disabled",
  "尚无端点流量样本": "No endpoint traffic samples",
  "CS2 托底未启用": "CS2 failsafe disabled",
  "尚无可探测的缓存端点": "No cache endpoints to probe",
  "主动查询后端当前未启用": "Active backend probing is disabled",
  "当前没有有效的门控临时白名单": "No active gate allowlist entries",
  "当前没有自动封禁的临时黑名单": "No automatic temporary bans",
  "白名单中暂无地址": "Whitelist is empty",
  "黑名单中暂无地址": "Blacklist is empty",
  "正在读取名单…": "Loading list...",
  "暂未记录 A2S 或 QConnect 查询来源": "No A2S or QConnect sources recorded",
  "没有符合搜索条件的抓包事件": "No capture events match the filters",
  "请输入 Linux Filter API Token": "Enter the Linux Filter API token",
  "请检查必填项和数值范围": "Check required fields and numeric ranges",
  "后端配置尚未加载": "Backend configuration is not loaded",
  "后端配置尚未加载，当前不能保存": "Backend configuration is not loaded; saving is unavailable",
  "配置已重新载入": "Configuration reloaded",
  "抓包事件已清空": "Capture events cleared",
  "实时抓包已停止": "Live capture stopped",
  "XDP 查询缓存已清空": "XDP query cache cleared",
  "QConnect 临时白名单已清空": "QConnect allowlist cleared",
  "临时黑名单已清空": "Temporary blacklist cleared"
});

const ORIGINAL_TEXT = new WeakMap();
const ORIGINAL_ATTRIBUTES = new WeakMap();
const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "CODE", "PRE"]);
let currentLanguage = "zh";
let observer;

const dynamicPatterns = [
  [/^更新于 (.+)$/, (_, value) => `Updated ${value}`],
  [/^最后同步 (.+)$/, (_, value) => `Last synchronized ${value}`],
  [/^剩余 (.+)$/, (_, value) => `${value} remaining`],
  [/^临时封禁 (.+)$/, (_, value) => `Temporary bans: ${value}`],
  [/^已开始抓取端口 (\d+)$/, (_, value) => `Started capture on port ${value}`],
  [/^已添加 (.+)$/, (_, value) => `Added ${value}`],
  [/^已删除 (.+)$/, (_, value) => `Deleted ${value}`],
  [/^已撤销 (.+) 的临时准入$/, (_, value) => `Revoked temporary admission for ${value}`],
  [/^已解除 (.+) 的临时封禁$/, (_, value) => `Removed temporary bans for ${value}`],
  [/^(.+)失败：(.+)$/, (_, action, detail) => `${translateToEnglish(action)} failed: ${detail}`],
  [/^请求失败（HTTP (\d+)）$/, (_, status) => `Request failed (HTTP ${status})`],
  [/^源或目标端口 (\d+) · 已显示 (\d+) 条$/, (_, port, count) => `Source or destination port ${port} · ${count} shown`],
  [/^过滤后 (.+) · 丢弃 (.+)$/, (_, passed, dropped) => `After filtering ${passed} · dropped ${dropped}`],
  [/^托底中 (.+)$/, (_, detail) => `Failsafe active: ${detail}`],
  [/^已处理 (.+) 个数据包，累计拦截率 (.+)%。$/, (_, packets, percent) => `Processed ${packets} packets with a cumulative block rate of ${percent}%.`],
  [/^过滤 (.+)%$/, (_, percent) => `Filtered ${percent}%`],
  [/^过滤 —$/, () => "Filtered —"],
  [/^静态白 (.+) · 门控白 (.+)$/, (_, permanent, temporary) => `Static allowlist ${permanent} · gate allowlist ${temporary}`],
  [/^GeoLite2-Country · (.+) · 构建于 (.+) · 来源 Loyalsoldier\/geoip 最新 Release$/, (_, size, built) => `GeoLite2-Country · ${size} · built ${built} · source: latest Loyalsoldier/geoip release`],
  [/^端点 (.+) 的最低玩家人数不能超过显示人数上限$/, (_, endpoint) => `Minimum players for ${endpoint} cannot exceed the displayed player cap`],
  [/^端点 (.+) 的服务器 MaxPlayers 必须为 1-255$/, (_, endpoint) => `Server MaxPlayers for ${endpoint} must be between 1 and 255`],
  [/^端点 (.+) 的最低玩家人数不能超过服务器 MaxPlayers$/, (_, endpoint) => `Minimum players for ${endpoint} cannot exceed server MaxPlayers`],
  [/^(\d+)天 (\d+)时$/, (_, days, hours) => `${days}d ${hours}h`],
  [/^(\d+)时 (\d+)分$/, (_, hours, minutes) => `${hours}h ${minutes}m`],
  [/^(\d+)分 (\d+)秒$/, (_, minutes, seconds) => `${minutes}m ${seconds}s`],
  [/^(.+)前$/, (_, value) => `${value} ago`]
];

function translateToEnglish(value) {
  const text = String(value ?? "");
  if (!/[\u3400-\u9fff]/u.test(text)) return text;
  const exact = EN[text.trim()];
  if (exact) return text.replace(text.trim(), exact);
  for (const [pattern, replacement] of dynamicPatterns) {
    if (pattern.test(text)) return text.replace(pattern, replacement);
  }
  let translated = text;
  const entries = Object.entries(EN).sort((left, right) => right[0].length - left[0].length);
  for (const [source, target] of entries) translated = translated.split(source).join(target);
  return translated;
}

export function translate(value) {
  return currentLanguage === "en" ? translateToEnglish(value) : String(value ?? "");
}

function translateTextNode(node) {
  if (!node.parentElement || SKIP_TAGS.has(node.parentElement.tagName)) return;
  const current = node.nodeValue;
  let original = ORIGINAL_TEXT.get(node);
  if (original === undefined || (current !== original && current !== translateToEnglish(original))) {
    original = current;
    ORIGINAL_TEXT.set(node, original);
  }
  const next = currentLanguage === "en" ? translateToEnglish(original) : original;
  if (node.nodeValue !== next) node.nodeValue = next;
}

function translateAttributes(element) {
  const names = ["placeholder", "title", "aria-label"];
  let originals = ORIGINAL_ATTRIBUTES.get(element);
  if (!originals) {
    originals = {};
    ORIGINAL_ATTRIBUTES.set(element, originals);
  }
  names.forEach((name) => {
    if (!element.hasAttribute(name)) return;
    const current = element.getAttribute(name);
    if (!(name in originals) ||
        (current !== originals[name] && current !== translateToEnglish(originals[name])))
      originals[name] = current;
    const next = currentLanguage === "en" ? translateToEnglish(originals[name]) : originals[name];
    if (current !== next) element.setAttribute(name, next);
  });
}

function translateSubtree(root) {
  if (root.nodeType === Node.TEXT_NODE) {
    translateTextNode(root);
    return;
  }
  if (!(root instanceof Element) && root !== document) return;
  if (root instanceof Element) translateAttributes(root);
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walker.nextNode())) {
    if (node.nodeType === Node.TEXT_NODE) translateTextNode(node);
    else translateAttributes(node);
  }
}

function updateLanguageButtons() {
  document.querySelectorAll("[data-language]").forEach((button) => {
    const active = button.dataset.language === currentLanguage;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-pressed", String(active));
  });
}

function setLanguage(language, persist) {
  currentLanguage = language === "zh" ? "zh" : "en";
  document.documentElement.lang = currentLanguage === "zh" ? "zh-CN" : "en";
  if (persist) window.localStorage.setItem(STORAGE_KEY, currentLanguage);
  translateSubtree(document);
  updateLanguageButtons();
  document.dispatchEvent(new CustomEvent("languagechange", {detail: {language: currentLanguage}}));
}

export function initI18n() {
  const saved = window.localStorage.getItem(STORAGE_KEY);
  const browserLanguage = String(navigator.language || "").toLowerCase();
  currentLanguage = saved === "zh" || saved === "en"
    ? saved
    : browserLanguage.startsWith("zh") ? "zh" : "en";

  document.querySelectorAll("[data-language]").forEach((button) =>
    button.addEventListener("click", () => setLanguage(button.dataset.language, true)));

  const nativeConfirm = window.confirm.bind(window);
  const nativePrompt = window.prompt.bind(window);
  window.confirm = (message) => nativeConfirm(translate(message));
  window.prompt = (message, initial) => nativePrompt(translate(message), initial);

  setLanguage(currentLanguage, false);
  observer = new MutationObserver((mutations) => {
    mutations.forEach((mutation) => {
      if (mutation.type === "characterData") translateTextNode(mutation.target);
      mutation.addedNodes.forEach(translateSubtree);
      if (mutation.type === "attributes") translateAttributes(mutation.target);
    });
  });
  observer.observe(document.body, {
    subtree: true,
    childList: true,
    characterData: true,
    attributes: true,
    attributeFilter: ["placeholder", "title", "aria-label"]
  });
}
