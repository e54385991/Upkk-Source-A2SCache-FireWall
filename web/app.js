import {API} from "./modules/api.js";
import {configPatchForPage} from "./modules/config-state.js";
import {downloadJson, importedModule, readJsonFile} from "./modules/rule-io.js";
import {formatL4, lengthLabel} from "./modules/capture-format.js";
import {initI18n} from "./modules/i18n.js";

(function () {
  "use strict";

  // Defaults live only in the daemon. The UI stays disabled until GET /api/config succeeds.
  const CONFIG_FIELDS = [
    "interface", "xdp_mode", "rate_calculation_mode", "port_min", "port_max", "enabled",
    "drop_all_udp", "whitelist_only", "a2s_enabled", "qconnect_enabled", "qconnect_game_mode",
    "qconnect_default_deny", "overview_stats_enabled",
    "drop_ipv4_fragments", "a2s_global_pps", "a2s_per_ip_pps",
    "a2s_ban_seconds", "qconnect_attempts", "qconnect_delay_min_ms", "qconnect_delay_max_ms",
    "qconnect_flood_pps", "qconnect_flood_window_ms", "qconnect_ban_seconds",
    "qconnect_allow_hours",
    "max_packets_per_sec", "max_bytes_per_sec", "max_large_packets_per_sec",
    "large_packet_bytes", "rate_ban_seconds"
  ];

  const ADAPTIVE_FIELDS = {
    adaptive_enabled: "enabled",
    adaptive_a2s_pps: "a2s_pps",
    adaptive_qconnect_pps: "qconnect_pps",
    adaptive_baseline_violation_pps: "baseline_violation_pps",
    adaptive_hold_seconds: "hold_seconds",
    adaptive_a2s_per_ip_pps: "a2s_per_ip_pps",
    adaptive_qconnect_attempts: "qconnect_attempts"
  };

  const CACHE_FIELDS = {
    cache_enabled: "enabled",
    cache_cache_only: "cache_only",
    cache_active_probe_enabled: "active_probe_enabled",
    cache_challenge_required: "challenge_required",
    cache_tx_enabled: "tx_enabled",
    cache_max_concurrent_probes: "max_concurrent_probes",
    cache_info_interval_ms: "info_interval_ms",
    cache_info_hard_ttl_ms: "info_hard_ttl_ms",
    cache_player_interval_ms: "player_interval_ms",
    cache_player_hard_ttl_ms: "player_hard_ttl_ms",
    cache_rules_interval_ms: "rules_interval_ms",
    cache_rules_hard_ttl_ms: "rules_hard_ttl_ms",
    cache_probe_timeout_ms: "probe_timeout_ms",
    cache_global_reply_bytes_per_sec: "global_reply_bytes_per_sec",
    cache_source_reply_bytes_per_sec: "source_reply_bytes_per_sec"
  };

  const FORWARD_FIELDS = {
    forwarding_enabled: "enabled",
    forwarding_source_port_min: "source_port_min",
    forwarding_source_port_max: "source_port_max",
    forwarding_allocation_attempts: "allocation_attempts",
    forwarding_udp_timeout_seconds: "udp_timeout_seconds",
    forwarding_tcp_timeout_seconds: "tcp_timeout_seconds"
  };

  const FAILSAFE_FIELDS = {
    failsafe_enabled: "enabled",
    failsafe_trust_mode_enabled: "trust_mode_enabled",
    failsafe_normal_required_level: "normal_required_level",
    failsafe_trust_level1_ttl_seconds: "trust_level1_ttl_seconds",
    failsafe_trust_level2_ttl_seconds: "trust_level2_ttl_seconds",
    failsafe_trust_level3_ttl_seconds: "trust_level3_ttl_seconds",
    failsafe_udp_enter_pps: "udp_enter_pps",
    failsafe_udp_exit_pps: "udp_exit_pps",
    failsafe_a2s_enter_pps: "a2s_enter_pps",
    failsafe_a2s_exit_pps: "a2s_exit_pps",
    failsafe_qconnect_enter_pps: "qconnect_enter_pps",
    failsafe_qconnect_exit_pps: "qconnect_exit_pps",
    failsafe_enter_seconds: "enter_seconds",
    failsafe_exit_seconds: "exit_seconds"
  };

  const BOOLEAN_FIELDS = new Set([
    "enabled",
    "drop_all_udp",
    "whitelist_only",
    "a2s_enabled",
    "qconnect_enabled",
    "qconnect_default_deny",
    "overview_stats_enabled",
    "drop_ipv4_fragments",
    "adaptive_enabled",
    "cache_enabled",
    "cache_cache_only",
    "cache_active_probe_enabled",
    "cache_challenge_required",
    "cache_tx_enabled",
    "forwarding_enabled",
    "port_rate_enabled",
    "failsafe_enabled",
    "failsafe_trust_mode_enabled",
    "dpi_enabled",
    "geoip_enabled"
  ]);

  const NUMBER_FIELDS = new Set([
    "port_min",
    "port_max",
    "a2s_global_pps",
    "a2s_per_ip_pps",
    "a2s_ban_seconds",
    "qconnect_attempts",
    "qconnect_delay_min_ms",
    "qconnect_delay_max_ms",
    "qconnect_flood_pps",
    "qconnect_flood_window_ms",
    "qconnect_ban_seconds",
    "qconnect_allow_hours",
    "max_packets_per_sec",
    "max_bytes_per_sec",
    "max_large_packets_per_sec",
    "large_packet_bytes",
    "rate_ban_seconds",
    "adaptive_a2s_pps",
    "adaptive_qconnect_pps",
    "adaptive_baseline_violation_pps",
    "adaptive_hold_seconds",
    "adaptive_a2s_per_ip_pps",
    "adaptive_qconnect_attempts",
    "cache_info_interval_ms",
    "cache_info_hard_ttl_ms",
    "cache_player_interval_ms",
    "cache_player_hard_ttl_ms",
    "cache_rules_interval_ms",
    "cache_rules_hard_ttl_ms",
    "cache_probe_timeout_ms",
    "cache_max_concurrent_probes",
    "cache_global_reply_bytes_per_sec",
    "cache_source_reply_bytes_per_sec",
    "forwarding_source_port_min",
    "forwarding_source_port_max",
    "forwarding_allocation_attempts",
    "forwarding_udp_timeout_seconds",
    "forwarding_tcp_timeout_seconds",
    "failsafe_normal_required_level", "failsafe_trust_level1_ttl_seconds",
    "failsafe_trust_level2_ttl_seconds", "failsafe_trust_level3_ttl_seconds",
    "failsafe_udp_enter_pps", "failsafe_udp_exit_pps", "failsafe_a2s_enter_pps",
    "failsafe_a2s_exit_pps", "failsafe_qconnect_enter_pps", "failsafe_qconnect_exit_pps",
    "failsafe_enter_seconds", "failsafe_exit_seconds"
  ]);

  const VIEW_TITLES = {
    dashboard: "运行概览",
    protection: "基础/端口防护",
    cs2: "CS2 防护",
    dpi: "DPI/地域防护",
    cache: "A2S 缓存",
    forwarding: "端口转发",
    capture: "实时抓包",
    lists: "访问名单"
  };

  const state = {
    config: {},
    stats: {},
    cacheStatus: {},
    listKind: "whitelist",
    lists: { whitelist: [], blacklist: [], qconnect: [], bans: [] },
    configLoaded: false,
    statsTimer: null,
    statsBusy: false,
    captureTimer: null,
    captureBusy: false,
    captureLatestId: 0,
    captureEvents: [],
    captureMode: "hex",
    currentView: "dashboard"
  };

  const dom = {};

  document.addEventListener("DOMContentLoaded", init);

  function init() {
    initI18n();
    cacheDom();
    associatePageForms();
    bindNavigation();
    bindConfig();
    bindLists();
    bindCapture();
    bindRefresh();
    applyHashView();
    window.addEventListener("hashchange", applyHashView);
    document.addEventListener("visibilitychange", handleVisibilityChange);

    loadInitialData();
    startStatsPolling();
    startCapturePolling();
  }

  function cacheDom() {
    dom.pageTitle = document.getElementById("pageTitle");
    dom.refreshButton = document.getElementById("refreshButton");
    dom.lastUpdated = document.getElementById("lastUpdated");
    dom.sidebarStatusDot = document.getElementById("sidebarStatusDot");
    dom.sidebarStatusText = document.getElementById("sidebarStatusText");
    dom.sidebarStatusDetail = document.getElementById("sidebarStatusDetail");
    dom.healthBadge = document.getElementById("healthBadge");
    dom.heroTitle = document.getElementById("heroTitle");
    dom.heroDescription = document.getElementById("heroDescription");
    dom.configForm = document.getElementById("configForm");
    dom.saveConfigButton = document.getElementById("saveConfigButton");
    dom.dirtyState = document.getElementById("dirtyState");
    dom.addCacheEndpointButton = document.getElementById("addCacheEndpointButton");
    dom.cacheEndpointList = document.getElementById("cacheEndpointList");
    dom.forwardRuleList = document.getElementById("forwardRuleList");
    dom.addForwardRuleButton = document.getElementById("addForwardRuleButton");
    dom.dpiRuleList = document.getElementById("dpiRuleList");
    dom.addDpiRuleButton = document.getElementById("addDpiRuleButton");
    dom.importDpiButton = document.getElementById("importDpiButton");
    dom.exportDpiButton = document.getElementById("exportDpiButton");
    dom.importDpiFile = document.getElementById("importDpiFile");
    dom.portRateRuleList = document.getElementById("portRateRuleList");
    dom.addPortRateRuleButton = document.getElementById("addPortRateRuleButton");
    dom.importPortRateButton = document.getElementById("importPortRateButton");
    dom.exportPortRateButton = document.getElementById("exportPortRateButton");
    dom.importPortRateFile = document.getElementById("importPortRateFile");
    dom.failsafeStatusList = document.getElementById("failsafeStatusList");
    dom.downloadGeoipButton = document.getElementById("downloadGeoipButton");
    dom.geoipDatabaseStatus = document.getElementById("geoipDatabaseStatus");
    dom.geoipDatabaseDetail = document.getElementById("geoipDatabaseDetail");
    dom.cacheStatusList = document.getElementById("cacheStatusList");
    dom.queryOverviewPanel = document.getElementById("queryOverviewPanel");
    dom.runtimeOverviewPanel = document.getElementById("runtimeOverviewPanel");
    dom.overviewTopRows = document.getElementById("overviewTopRows");
    dom.refreshCacheButton = document.getElementById("refreshCacheButton");
    dom.clearCacheButton = document.getElementById("clearCacheButton");
    dom.capturePort = document.getElementById("capturePort");
    dom.captureMaxEvents = document.getElementById("captureMaxEvents");
    dom.startCaptureButton = document.getElementById("startCaptureButton");
    dom.stopCaptureButton = document.getElementById("stopCaptureButton");
    dom.clearCaptureButton = document.getElementById("clearCaptureButton");
    dom.captureStatusDot = document.getElementById("captureStatusDot");
    dom.captureStatusText = document.getElementById("captureStatusText");
    dom.captureStatusDetail = document.getElementById("captureStatusDetail");
    dom.captureRows = document.getElementById("captureRows");
    dom.captureSearch = document.getElementById("captureSearch");
    dom.captureProtocol = document.getElementById("captureProtocol");
    dom.captureMinLength = document.getElementById("captureMinLength");
    dom.captureMaxLength = document.getElementById("captureMaxLength");
    dom.cidrForm = document.getElementById("cidrForm");
    dom.cidrInput = document.getElementById("cidrInput");
    dom.addCidrButton = document.getElementById("addCidrButton");
    dom.reloadListButton = document.getElementById("reloadListButton");
    dom.listRows = document.getElementById("listRows");
    dom.listTitle = document.getElementById("listTitle");
    dom.listDescription = document.getElementById("listDescription");
    dom.whitelistCount = document.getElementById("whitelistCount");
    dom.blacklistCount = document.getElementById("blacklistCount");
    dom.tempWhitelistCount = document.getElementById("tempWhitelistCount");
    dom.tempBanCount = document.getElementById("tempBanCount");
    dom.clearTempWhitelistButton = document.getElementById("clearTempWhitelistButton");
    dom.clearTempBansButton = document.getElementById("clearTempBansButton");
    dom.toastRegion = document.getElementById("toastRegion");
  }

  function bindNavigation() {
    document.querySelectorAll("[data-view-target]").forEach((button) => {
      button.addEventListener("click", () => {
        const view = button.dataset.viewTarget;
        if (view && VIEW_TITLES[view]) {
          window.location.hash = view;
          showView(view);
        }
      });
    });
  }

  function applyHashView() {
    const requested = window.location.hash.replace(/^#/, "");
    showView(VIEW_TITLES[requested] ? requested : "dashboard");
  }

  function showView(view) {
    const configViews = new Set(["protection", "cs2", "dpi", "cache", "forwarding"]);
    const contentView = configViews.has(view) ? "config" : view;
    state.currentView = view;
    document.querySelectorAll(".view").forEach((section) => {
      section.classList.toggle("is-active", section.dataset.view === contentView);
    });
    document.querySelectorAll(".nav-item[data-view-target]").forEach((button) => {
      button.classList.toggle("is-active", button.dataset.viewTarget === view);
    });
    dom.pageTitle.textContent = VIEW_TITLES[view];
    document.querySelectorAll("[data-config-page]").forEach((panel) => {
      panel.classList.toggle("is-page-hidden", configViews.has(view) && panel.dataset.configPage !== view);
    });

    if (view === "lists") {
      loadList(state.listKind, false);
    } else if (configViews.has(view) && state.configLoaded) {
      if (view === "cache") loadCacheStatus(false);
      if (view === "dpi") loadGeoipStatus(false);
    } else if (view === "capture") {
      loadCaptureEvents(false);
    }
  }

  function bindConfig() {
    dom.saveConfigButton.addEventListener("click", saveConfig);
    dom.configForm.addEventListener("input", () => setConfigDirty(true));
    dom.configForm.addEventListener("change", () => setConfigDirty(true));
    dom.addCacheEndpointButton.addEventListener("click", () => {
      appendEndpointRow({
        frontend_ip: "", frontend_port: 27015, probe_mode: "forwarder",
        probe_ip: "127.0.0.1", probe_port: 27015,
        cache_info: true, cache_player: true, cache_rules: true
      });
      setConfigDirty(true);
    });
    dom.cacheEndpointList.addEventListener("click", (event) => {
      const button = event.target.closest("[data-remove-endpoint]");
      if (button) {
        button.closest("[data-endpoint-row]")?.remove();
        setConfigDirty(true);
      }
    });
    dom.addForwardRuleButton.addEventListener("click", () => {
      appendForwardRule({enabled: true, protocol: "udp", bind_ip: "", bind_port: 27015,
        backend_ip: "", backend_port: 27015, dataplane: "tc_nat"});
      setConfigDirty(true);
    });
    dom.addDpiRuleButton.addEventListener("click", () => {
      if (dom.dpiRuleList.children.length >= 8) {
        toast("DPI 规则最多 8 条", "warning");
        return;
      }
      appendDpiRule({enabled: true, name: "", protocol: "udp", match_mode: "contains",
        length_op: "any", length_value: 0, pattern: "", per_ip_pps: 0, global_pps: 0,
        action: "drop", ban_seconds: 600, gate_attempts: 3, gate_min_ms: 1,
        gate_max_ms: 5000, gate_allow_seconds: 21600});
      setConfigDirty(true);
    });
    dom.dpiRuleList.addEventListener("click", (event) => {
      const button = event.target.closest("[data-remove-dpi-rule]");
      if (button) {
        button.closest("[data-dpi-rule]")?.remove();
        setConfigDirty(true);
      }
    });
    dom.addPortRateRuleButton.addEventListener("click", () => {
      if (dom.portRateRuleList.children.length >= 64) return toast("端口速率规则最多 64 条", "warning");
      appendPortRateRule({enabled: true, name: "", ports: [{from: 27015, to: 27015}],
        window_seconds: 1, max_packets: 1000, action: "drop", ban_seconds: 600});
      setConfigDirty(true);
    });
    dom.portRateRuleList.addEventListener("click", (event) => {
      const button = event.target.closest("[data-remove-port-rate-rule]");
      if (button) {
        button.closest("[data-port-rate-rule]")?.remove();
        setConfigDirty(true);
      }
    });
    dom.exportPortRateButton.addEventListener("click", () => downloadJson("port-rate-protection.json", {
      schema_version: 3, module: "port_rate_protection", port_rate_protection: collectPortRateProtection()
    }));
    dom.exportDpiButton.addEventListener("click", () => downloadJson("dpi-protection.json", {
      schema_version: 3, module: "dpi_protection", dpi_protection: collectDpiProtection()
    }));
    dom.importPortRateButton.addEventListener("click", () => dom.importPortRateFile.click());
    dom.importDpiButton.addEventListener("click", () => dom.importDpiFile.click());
    dom.importPortRateFile.addEventListener("change", () => previewModuleImport(
      dom.importPortRateFile, "port_rate_protection", 64, appendPortRateRule, dom.portRateRuleList,
      (enabled) => setFormValue("port_rate_enabled", enabled)));
    dom.importDpiFile.addEventListener("change", () => previewModuleImport(
      dom.importDpiFile, "dpi_protection", 8, appendDpiRule, dom.dpiRuleList,
      (enabled) => setFormValue("dpi_enabled", enabled)));
    dom.forwardRuleList.addEventListener("click", (event) => {
      const button = event.target.closest("[data-remove-forward-rule]");
      if (button) {
        button.closest("[data-forward-rule]")?.remove();
        setConfigDirty(true);
      }
    });
    dom.refreshCacheButton.addEventListener("click", refreshCacheNow);
    dom.clearCacheButton.addEventListener("click", clearCacheNow);
    dom.downloadGeoipButton.addEventListener("click", downloadGeoipDatabase);
  }

  function associatePageForms() {
    document.querySelectorAll("[data-config-page]").forEach((panel) => {
      const formId = `${panel.dataset.configPage}Form`;
      panel.querySelectorAll("input[name], select[name], textarea[name]").forEach((field) =>
        field.setAttribute("form", formId));
    });
  }

  async function previewModuleImport(input, moduleName, maximum, appendRule, list, setEnabled) {
    try {
      const imported = importedModule(await readJsonFile(input.files?.[0]), moduleName);
      if (imported.rules.length > maximum) throw new Error(`规则数量超过上限 ${maximum}`);
      validateImportedModule(moduleName, imported);
      const enabledRules = imported.rules.filter((rule) => rule?.enabled !== false).length;
      if (!window.confirm(`导入预览：共 ${imported.rules.length} 条规则，启用 ${enabledRules} 条。确认后将替换当前页面中的对应模块，保存前不会修改服务配置。`)) return;
      list.replaceChildren();
      imported.rules.forEach(appendRule);
      setEnabled(imported.enabled);
      setConfigDirty(true);
      toast("导入预览已载入，请检查后保存应用");
    } catch (error) {
      toast(`导入失败：${error.message}`, "error");
    } finally {
      input.value = "";
    }
  }

  function validateImportedModule(moduleName, imported) {
    const minimum = Number(state.config.port_min);
    const maximum = Number(state.config.port_max);
    if (moduleName === "port_rate_protection") {
      const occupied = new Set();
      imported.rules.forEach((rule, index) => {
        if (!rule || typeof rule !== "object" || !Array.isArray(rule.ports) || !rule.ports.length)
          throw new Error(`端口速率规则 #${index + 1} 缺少 ports 数组`);
        if (!Number.isInteger(rule.window_seconds) || rule.window_seconds < 1 ||
            !Number.isInteger(rule.max_packets) || rule.max_packets < 1)
          throw new Error(`端口速率规则 #${index + 1} 的窗口和最大包数无效`);
        if (!["drop", "ban"].includes(rule.action))
          throw new Error(`端口速率规则 #${index + 1} 的 action 必须为 drop 或 ban`);
        rule.ports.forEach((range) => {
          if (!Number.isInteger(range?.from) || !Number.isInteger(range?.to) ||
              range.from < minimum || range.to > maximum || range.from > range.to)
            throw new Error(`端口速率规则 #${index + 1} 超出全局保护范围`);
          if (rule.enabled === false) return;
          for (let port = range.from; port <= range.to; port += 1) {
            if (occupied.has(port)) throw new Error(`启用的端口速率规则在端口 ${port} 重叠`);
            occupied.add(port);
          }
        });
      });
      return;
    }
    const bytePattern = /^(?:[0-9a-fA-F]{2}|\?\?)(?:[ ,]+(?:[0-9a-fA-F]{2}|\?\?))*$/;
    imported.rules.forEach((rule, index) => {
      if (!rule || typeof rule !== "object") throw new Error(`DPI 规则 #${index + 1} 必须是对象`);
      const port = Number(rule.port || 0);
      if (port && (!Number.isInteger(port) || port < minimum || port > maximum))
        throw new Error(`DPI 规则 #${index + 1} 的端口超出全局保护范围`);
      if (!rule.pattern && rule.length_op === "any")
        throw new Error(`DPI 规则 #${index + 1} 必须设置模式或长度条件`);
      if (rule.pattern && (!bytePattern.test(rule.pattern) ||
          rule.pattern.split(/[ ,]+/).filter(Boolean).length > 32))
        throw new Error(`DPI 规则 #${index + 1} 的十六进制模式无效或超过 32 字节`);
    });
  }

  function bindCapture() {
    dom.startCaptureButton.addEventListener("click", () => setCaptureEnabled(true));
    dom.stopCaptureButton.addEventListener("click", () => setCaptureEnabled(false));
    dom.clearCaptureButton.addEventListener("click", clearCaptureEvents);
    [dom.captureSearch, dom.captureProtocol, dom.captureMinLength, dom.captureMaxLength]
      .forEach((field) => field.addEventListener("input", renderCaptureRows));
    document.querySelectorAll("[data-capture-mode]").forEach((button) => {
      button.addEventListener("click", () => {
        state.captureMode = button.dataset.captureMode;
        document.querySelectorAll("[data-capture-mode]").forEach((item) =>
          item.classList.toggle("is-active", item === button));
        renderCaptureRows();
      });
    });
    dom.captureRows.addEventListener("click", async (event) => {
      const button = event.target.closest("[data-copy-packet]");
      if (!button) return;
      try {
        await navigator.clipboard.writeText(button.dataset.copyPacket || "");
        toast(`L4 ${state.captureMode === "hex" ? "Hex" : "String"} 内容已复制`);
      } catch (_) {
        toast("浏览器拒绝剪贴板访问，请手动选择复制", "warning");
      }
    });
  }

  async function setCaptureEnabled(enabled) {
    if (!state.configLoaded) {
      toast("后端配置尚未加载", "warning");
      return;
    }
    const port = Number(dom.capturePort.value);
    const maxEvents = Number(dom.captureMaxEvents.value);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      toast("抓包端口必须在 1-65535 之间", "warning");
      return;
    }
    if (!Number.isInteger(maxEvents) || maxEvents < 100 || maxEvents > 5000) {
      toast("抓包事件上限必须在 100-5000 之间", "warning");
      return;
    }
    if (enabled && !state.config.enabled) {
      toast("请先在防护配置中启用过滤引擎", "warning");
      return;
    }
    const captureConfig = {enabled, port, max_events: maxEvents};
    setButtonLoading(enabled ? dom.startCaptureButton : dom.stopCaptureButton, true);
    try {
      const result = await apiFetch(API.config, {
        method: "PUT", body: JSON.stringify({packet_capture: captureConfig})
      });
      state.config = normalizeConfig(result?.config || {...state.config, packet_capture: captureConfig});
      populateConfigForm(state.config);
      if (result?.applied === false) {
        toast(`抓包配置已保存但未应用：${result.warning || "XDP 未运行"}`, "warning");
      } else {
        toast(enabled ? `已开始抓取端口 ${port}` : "实时抓包已停止");
      }
      renderCaptureStatus();
    } catch (error) {
      toast(`更新抓包配置失败：${error.message}`, "error");
    } finally {
      setButtonLoading(enabled ? dom.startCaptureButton : dom.stopCaptureButton, false);
    }
  }

  function startCapturePolling() {
    if (state.captureTimer) window.clearInterval(state.captureTimer);
    state.captureTimer = window.setInterval(() => {
      if (!document.hidden && window.location.hash === "#capture") loadCaptureEvents(false);
    }, 500);
  }

  async function loadCaptureEvents(showError) {
    if (state.captureBusy) return;
    state.captureBusy = true;
    try {
      const data = await apiFetch(`${API.captureEvents}?after=${state.captureLatestId}&limit=200`);
      const capture = data?.capture || {};
      const events = Array.isArray(capture.events) ? capture.events : [];
      if (events.length) {
        state.captureLatestId = Math.max(state.captureLatestId,
          ...events.map((entry) => Number(entry.id) || 0));
        state.captureEvents.push(...events);
        const maximum = Number(state.config.packet_capture?.max_events) || 1000;
        if (state.captureEvents.length > maximum)
          state.captureEvents.splice(0, state.captureEvents.length - maximum);
        renderCaptureRows();
      }
      renderCaptureStatus();
    } catch (error) {
      if (showError) toast(`读取抓包事件失败：${error.message}`, "error");
    } finally {
      state.captureBusy = false;
    }
  }

  async function clearCaptureEvents() {
    try {
      await apiFetch(API.captureEvents, {method: "DELETE"});
      state.captureEvents = [];
      state.captureLatestId = 0;
      renderCaptureRows();
      toast("抓包事件已清空");
    } catch (error) {
      toast(`清空抓包事件失败：${error.message}`, "error");
    }
  }

  function renderCaptureStatus() {
    const enabled = Boolean(state.config.packet_capture?.enabled);
    dom.captureStatusDot.classList.toggle("online", enabled);
    dom.captureStatusDot.classList.toggle("warning", !enabled);
    dom.captureStatusText.textContent = enabled ? "正在抓包" : "抓包已停止";
    dom.captureStatusDetail.textContent = enabled
      ? `源或目标端口 ${state.config.packet_capture.port} · 已显示 ${state.captureEvents.length} 条`
      : "启用后仅将指定端口的包头元数据送入用户态";
  }

  function renderCaptureRows() {
    dom.captureRows.replaceChildren();
    const query = (dom.captureSearch.value || "").trim().toLowerCase().replace(/\s+/g, " ");
    const compactQuery = query.replace(/[\s,:-]/g, "");
    const protocol = dom.captureProtocol.value;
    const minimum = dom.captureMinLength.value === "" ? null : Number(dom.captureMinLength.value);
    const maximum = dom.captureMaxLength.value === "" ? null : Number(dom.captureMaxLength.value);
    const filtered = state.captureEvents.filter((entry) => {
      if (protocol && entry.protocol !== protocol) return false;
      if (minimum !== null && Number(entry.packet_len) < minimum) return false;
      if (maximum !== null && Number(entry.packet_len) > maximum) return false;
      if (!query) return true;
      const searchable = [entry.interface, entry.protocol, entry.src_ip, entry.src_port,
        entry.dst_ip, entry.dst_port, entry.packet_len, entry.l4_len, entry.payload_len,
        formatL4(entry, state.captureMode)].join(" ").toLowerCase();
      return searchable.includes(query) || String(entry.packet_hex_compact || "").includes(compactQuery);
    });
    if (!filtered.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 9;
      cell.className = "empty-state";
      cell.textContent = state.captureEvents.length ? "没有符合搜索条件的抓包事件" : "尚无抓包事件";
      row.appendChild(cell);
      dom.captureRows.appendChild(row);
      return;
    }
    [...filtered].reverse().slice(0, 500).forEach((entry) => {
      const row = document.createElement("tr");
      const values = [
        new Date(entry.received_unix_ms).toLocaleTimeString(),
        entry.src_ip, entry.dst_ip, String(entry.protocol || "").toUpperCase(),
        entry.src_port, entry.dst_port, lengthLabel(entry)
      ];
      values.forEach((value) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.appendChild(cell);
      });
      const dataCell = document.createElement("td");
      const code = document.createElement("code");
      code.className = "packet-hex";
      const displayed = formatL4(entry, state.captureMode);
      code.textContent = displayed || "—";
      code.title = `帧 ${entry.packet_len} B，L4 ${entry.l4_len ?? "—"} B，负载 ${entry.payload_len ?? "—"} B${entry.truncated ? `；仅抓取前 ${entry.captured_len} B` : ""}`;
      dataCell.appendChild(code);
      const actionCell = document.createElement("td");
      const copy = document.createElement("button");
      copy.type = "button";
      copy.className = "text-button";
      copy.dataset.copyPacket = displayed;
      copy.textContent = "复制";
      actionCell.appendChild(copy);
      row.append(dataCell, actionCell);
      dom.captureRows.appendChild(row);
    });
  }

  function bindLists() {
    document.querySelectorAll("[data-list-kind]").forEach((tab) => {
      tab.addEventListener("click", () => selectListKind(tab.dataset.listKind));
    });
    dom.cidrForm.addEventListener("submit", addListEntry);
    dom.reloadListButton.addEventListener("click", () => loadList(state.listKind, true));
    dom.listRows.addEventListener("click", (event) => {
      const temporary = event.target.closest("[data-revoke-temp]");
      if (temporary) {
        revokeTemporaryWhitelist(temporary.dataset.revokeTemp, temporary);
        return;
      }
      const ban = event.target.closest("[data-revoke-ban]");
      if (ban) {
        revokeTemporaryBan(ban.dataset.revokeBan, ban);
        return;
      }
      const button = event.target.closest("[data-delete-cidr]");
      if (button) {
        deleteListEntry(button.dataset.deleteCidr, button);
      }
    });
    dom.clearTempWhitelistButton.addEventListener("click", clearTemporaryWhitelist);
    dom.clearTempBansButton.addEventListener("click", clearTemporaryBans);
  }

  function bindRefresh() {
    dom.refreshButton.addEventListener("click", async () => {
      setButtonLoading(dom.refreshButton, true);
      const currentView = document.querySelector(".view.is-active")?.dataset.view;
      try {
        const tasks = [loadStats(true)];
        if (currentView === "config") {
          tasks.push(loadConfig(true));
          tasks.push(loadCacheStatus(false));
        }
        if (currentView === "lists") tasks.push(loadList(state.listKind, false));
        await Promise.allSettled(tasks);
      } finally {
        setButtonLoading(dom.refreshButton, false);
      }
    });
  }

  async function loadInitialData() {
    const results = await Promise.allSettled([
      loadConfig(false),
      loadStats(false),
      loadCacheStatus(false),
      loadList("whitelist", false),
      loadList("blacklist", false),
      loadList("qconnect", false),
      loadList("bans", false),
      loadGeoipStatus(false)
    ]);

    if (results.every((result) => result.status === "rejected")) {
      toast("无法连接后端服务，请确认过滤引擎已启动", "error");
    }
  }

  async function apiFetch(url, options = {}, authRetried = false) {
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    if (options.body) headers["Content-Type"] = "application/json";
    const tokenUsed = window.localStorage.getItem("linux_filter_api_token") || "";
    if (tokenUsed) headers.Authorization = `Bearer ${tokenUsed}`;

    const response = await fetch(url, {
      cache: "no-store",
      ...options,
      headers
    });

    if (response.status === 401 && !authRetried) {
      let token = window.localStorage.getItem("linux_filter_api_token") || "";
      if (!token || token === tokenUsed) {
        token = window.prompt("请输入 Linux Filter API Token", "") || "";
      }
      if (token) {
        window.localStorage.setItem("linux_filter_api_token", token);
        return apiFetch(url, options, true);
      }
    }

    const rawBody = response.status === 204 ? "" : await response.text();

    if (!response.ok) {
      let detail = "";
      try {
        const body = rawBody ? JSON.parse(rawBody) : {};
        detail = body.error || body.message || "";
      } catch (_) {
        detail = rawBody.trim();
      }
      throw new Error(detail || `请求失败（HTTP ${response.status}）`);
    }

    if (!rawBody) return null;
    const contentType = response.headers.get("content-type") || "";
    return contentType.includes("application/json") ? JSON.parse(rawBody) : null;
  }

  async function loadConfig(showSuccess) {
    try {
      const data = await apiFetch(API.config);
      const payload = data && typeof data.config === "object" ? data.config : data;
      state.config = normalizeConfig(payload || {});
      state.configLoaded = true;
      dom.saveConfigButton.disabled = false;
      populateConfigForm(state.config);
      renderPolicySummary();
      renderStats(state.stats);
      setConfigDirty(false);
      if (showSuccess) toast("配置已重新载入");
      return state.config;
    } catch (error) {
      if (!state.configLoaded) dom.saveConfigButton.disabled = true;
      if (showSuccess) toast(`读取配置失败：${error.message}`, "error");
      throw error;
    }
  }

  function normalizeConfig(data) {
    return data && typeof data === "object"
      ? JSON.parse(JSON.stringify(data))
      : {};
  }

  function populateConfigForm(config) {
    CONFIG_FIELDS.forEach((key) => setFormValue(key, config[key]));
    Object.entries(ADAPTIVE_FIELDS).forEach(([formName, jsonName]) => {
      setFormValue(formName, config.adaptive_protection?.[jsonName]);
    });
    Object.entries(CACHE_FIELDS).forEach(([formName, jsonName]) => {
      setFormValue(formName, config.query_cache?.[jsonName]);
    });
    Object.entries(FORWARD_FIELDS).forEach(([formName, jsonName]) => {
      setFormValue(formName, config.port_forwarding?.[jsonName]);
    });
    Object.entries(FAILSAFE_FIELDS).forEach(([formName, jsonName]) => {
      setFormValue(formName, config.cs2_failsafe?.[jsonName]);
    });
    setFormValue("port_rate_enabled", config.port_rate_protection?.enabled);
    dom.portRateRuleList.replaceChildren();
    (config.port_rate_protection?.rules || []).forEach(appendPortRateRule);
    setFormValue("forwarding_interfaces", (config.port_forwarding?.interfaces || []).join(", "));
    dom.forwardRuleList.replaceChildren();
    (config.port_forwarding?.rules || []).forEach(appendForwardRule);
    dom.dpiRuleList.replaceChildren();
    (config.dpi_protection?.rules || []).forEach(appendDpiRule);
    setFormValue("dpi_enabled", config.dpi_protection?.enabled);
    setFormValue("geoip_enabled", config.geoip?.enabled);
    setFormValue("geoip_mode", config.geoip?.mode || "blacklist");
    setFormValue("geoip_countries", (config.geoip?.countries || []).join(", "));
    setFormValue("geoip_database_file", config.geoip?.database_file || "");
    dom.cacheEndpointList.replaceChildren();
    (config.query_cache?.endpoints || []).forEach(appendEndpointRow);
    dom.capturePort.value = config.packet_capture?.port ?? 27015;
    dom.captureMaxEvents.value = config.packet_capture?.max_events ?? 1000;
    renderCaptureStatus();
  }

  function setFormValue(name, value) {
    const field = dom.configForm.querySelector(`[name="${name}"]`);
    if (!field || value === undefined || value === null) return;
    if (BOOLEAN_FIELDS.has(name)) field.checked = Boolean(value);
    else field.value = value;
  }

  function readFormValue(name) {
    const field = dom.configForm.querySelector(`[name="${name}"]`);
    if (!field) return undefined;
    if (BOOLEAN_FIELDS.has(name)) return field.checked;
    if (NUMBER_FIELDS.has(name)) return Number(field.value);
    return field.value.trim();
  }

  function collectConfig() {
    const config = {};
    CONFIG_FIELDS.forEach((key) => {
      config[key] = readFormValue(key);
    });
    config.adaptive_protection = {};
    Object.entries(ADAPTIVE_FIELDS).forEach(([formName, jsonName]) => {
      config.adaptive_protection[jsonName] = readFormValue(formName);
    });
    config.query_cache = {};
    Object.entries(CACHE_FIELDS).forEach(([formName, jsonName]) => {
      config.query_cache[jsonName] = readFormValue(formName);
    });
    config.query_cache.endpoints = Array.from(
      dom.cacheEndpointList.querySelectorAll("[data-endpoint-row]")
    ).map(collectEndpointRow);
    config.port_forwarding = {};
    Object.entries(FORWARD_FIELDS).forEach(([formName, jsonName]) => {
      config.port_forwarding[jsonName] = readFormValue(formName);
    });
    config.port_forwarding.interfaces = readFormValue("forwarding_interfaces")
      .split(",").map((name) => name.trim()).filter(Boolean);
    config.port_forwarding.rules = Array.from(
      dom.forwardRuleList.querySelectorAll("[data-forward-rule]")
    ).map(collectForwardRule);
    config.port_rate_protection = collectPortRateProtection();
    config.cs2_failsafe = {};
    Object.entries(FAILSAFE_FIELDS).forEach(([formName, jsonName]) => {
      config.cs2_failsafe[jsonName] = readFormValue(formName);
    });
    config.dpi_protection = collectDpiProtection();
    config.geoip = {
      enabled: readFormValue("geoip_enabled"),
      mode: readFormValue("geoip_mode"),
      countries: readFormValue("geoip_countries").split(",").map((value) => value.trim().toUpperCase()).filter(Boolean),
      database_file: readFormValue("geoip_database_file")
    };
    return config;
  }

  function collectDpiProtection() {
    return {enabled: readFormValue("dpi_enabled"),
      rules: Array.from(dom.dpiRuleList.querySelectorAll("[data-dpi-rule]")).map(collectDpiRule)};
  }

  function appendPortRateRule(rule) {
    const row = document.createElement("article");
    row.className = "endpoint-card";
    row.dataset.portRateRule = "";
    const ports = (rule.ports || []).map((range) => range.from === range.to
      ? String(range.from) : `${range.from}-${range.to}`).join(", ");
    row.innerHTML = `<div class="endpoint-card-heading"><strong>端口速率规则</strong><button type="button" class="text-button danger-text" data-remove-port-rate-rule>删除</button></div>
      <div class="form-grid four-columns">
        <label class="field"><span>名称</span><input data-port-rate-field="name" type="text" maxlength="64"></label>
        <label class="field full-on-mobile"><span>端口 / 范围</span><input data-port-rate-field="ports" type="text" placeholder="27015, 27020-27025" required></label>
        <label class="field"><span>统计窗口</span><div class="input-suffix"><input data-port-rate-field="window_seconds" type="number" min="1" max="3600" step="1"><b>秒</b></div></label>
        <label class="field"><span>单 IP 最大包数</span><input data-port-rate-field="max_packets" type="number" min="1" step="1"></label>
        <label class="field"><span>超限处置</span><select data-port-rate-field="action"><option value="drop">仅丢弃超限包</option><option value="ban">丢弃并临时封禁</option></select></label>
        <label class="field"><span>封禁时长</span><div class="input-suffix"><input data-port-rate-field="ban_seconds" type="number" min="1" max="604800" step="1"><b>秒</b></div></label>
      </div><div class="endpoint-types"><label><input data-port-rate-field="enabled" type="checkbox"> 启用此规则</label></div>`;
    row.querySelector('[data-port-rate-field="name"]').value = rule.name || "";
    row.querySelector('[data-port-rate-field="ports"]').value = ports;
    ["window_seconds", "max_packets", "action", "ban_seconds"].forEach((name) => {
      row.querySelector(`[data-port-rate-field="${name}"]`).value = rule[name] ?? "";
    });
    row.querySelector('[data-port-rate-field="enabled"]').checked = rule.enabled !== false;
    dom.portRateRuleList.appendChild(row);
  }

  function parsePortRanges(text) {
    return text.split(",").map((part) => part.trim()).filter(Boolean).map((part) => {
      const match = part.match(/^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/);
      if (!match) throw new Error(`端口格式无效：${part}`);
      return {from: Number(match[1]), to: Number(match[2] || match[1])};
    });
  }

  function collectPortRateRule(row) {
    const value = (name) => row.querySelector(`[data-port-rate-field="${name}"]`);
    return {enabled: value("enabled").checked, name: value("name").value.trim(),
      ports: parsePortRanges(value("ports").value),
      window_seconds: Number(value("window_seconds").value),
      max_packets: Number(value("max_packets").value), action: value("action").value,
      ban_seconds: Number(value("ban_seconds").value)};
  }

  function collectPortRateProtection() {
    return {enabled: readFormValue("port_rate_enabled"),
      rules: Array.from(dom.portRateRuleList.querySelectorAll("[data-port-rate-rule]"))
        .map(collectPortRateRule)};
  }

  function appendDpiRule(rule) {
    const row = document.createElement("article");
    row.className = "endpoint-card dpi-rule-card";
    row.dataset.dpiRule = "";
    row.innerHTML = `
      <div class="endpoint-card-heading"><strong>DPI 规则</strong><button type="button" class="text-button danger-text" data-remove-dpi-rule>删除</button></div>
      <div class="form-grid four-columns">
        <label class="field"><span>名称</span><input data-dpi-field="name" type="text" maxlength="64" placeholder="例如 TCP 特征限速"></label>
        <label class="field"><span>协议</span><select data-dpi-field="protocol"><option value="udp">UDP</option><option value="tcp">TCP</option></select></label>
        <label class="field"><span>报文匹配</span><select data-dpi-field="match_mode"><option value="contains">包含（前 128 字节）</option><option value="exact">完全匹配整个 L4 报文</option></select></label>
        <label class="field"><span>长度比较</span><select data-dpi-field="length_op"><option value="any">不限制</option><option value="eq">=</option><option value="lt">&lt;</option><option value="gt">&gt;</option></select></label>
        <label class="field"><span>L4 长度</span><input data-dpi-field="length_value" type="number" min="0" max="65535" step="1"></label>
        <label class="field"><span>目标端口</span><input data-dpi-field="port" type="number" min="0" max="65535" step="1"><small>0 表示全局保护范围</small></label>
        <label class="field full-on-mobile"><span>十六进制模式</span><input data-dpi-field="pattern" type="text" placeholder="01 bb d8 44 c6 79 ?? ?? b7 ce" autocomplete="off"><small>最多 32 字节，?? 匹配任意一个字节；留空时仅按长度匹配</small></label>
        <label class="field"><span>单 IP 上限</span><div class="input-suffix"><input data-dpi-field="per_ip_pps" type="number" min="0" step="1"><b>PPS</b></div></label>
        <label class="field"><span>全局上限</span><div class="input-suffix"><input data-dpi-field="global_pps" type="number" min="0" step="1"><b>PPS</b></div></label>
        <label class="field"><span>超限处置</span><select data-dpi-field="action"><option value="drop">丢弃</option><option value="ban">丢弃并封禁 IP</option><option value="gate">重发门控并临时白名单</option></select></label>
        <label class="field"><span>封禁时长</span><div class="input-suffix"><input data-dpi-field="ban_seconds" type="number" min="0" max="604800" step="1"><b>秒</b></div></label>
        <label class="field"><span>门控丢弃次数</span><input data-dpi-field="gate_attempts" type="number" min="0" max="32" step="1"></label>
        <label class="field"><span>门控最小间隔</span><div class="input-suffix"><input data-dpi-field="gate_min_ms" type="number" min="0" max="600000" step="1"><b>ms</b></div></label>
        <label class="field"><span>门控最大间隔</span><div class="input-suffix"><input data-dpi-field="gate_max_ms" type="number" min="1" max="600000" step="1"><b>ms</b></div></label>
        <label class="field"><span>临时白名单时长</span><div class="input-suffix"><input data-dpi-field="gate_allow_seconds" type="number" min="0" max="604800" step="1"><b>秒</b></div></label>
      </div><div class="endpoint-types"><label><input data-dpi-field="enabled" type="checkbox"> 启用此规则</label></div>`;
    const fields = ["name", "protocol", "match_mode", "length_op", "length_value", "port", "pattern",
      "per_ip_pps", "global_pps", "action", "ban_seconds", "gate_attempts", "gate_min_ms",
      "gate_max_ms", "gate_allow_seconds", "enabled"];
    fields.forEach((name) => {
      const field = row.querySelector(`[data-dpi-field="${name}"]`);
      if (field.type === "checkbox") field.checked = Boolean(rule[name]);
      else field.value = rule[name] ?? "";
    });
    dom.dpiRuleList.appendChild(row);
  }

  function collectDpiRule(row) {
    const value = (name) => row.querySelector(`[data-dpi-field="${name}"]`);
    return {enabled: value("enabled").checked, name: value("name").value.trim(),
      protocol: value("protocol").value, match_mode: value("match_mode").value,
      length_op: value("length_op").value, length_value: Number(value("length_value").value),
      port: Number(value("port").value),
      pattern: value("pattern").value.trim(), per_ip_pps: Number(value("per_ip_pps").value),
      global_pps: Number(value("global_pps").value), action: value("action").value,
      ban_seconds: Number(value("ban_seconds").value), gate_attempts: Number(value("gate_attempts").value),
      gate_min_ms: Number(value("gate_min_ms").value), gate_max_ms: Number(value("gate_max_ms").value),
      gate_allow_seconds: Number(value("gate_allow_seconds").value)};
  }

  function appendForwardRule(rule) {
    const row = document.createElement("article");
    row.className = "endpoint-card";
    row.dataset.forwardRule = "";
    row.innerHTML = `
      <div class="endpoint-card-heading"><strong>端口转发规则</strong><button type="button" class="text-button danger-text" data-remove-forward-rule>删除</button></div>
      <div class="form-grid four-columns">
        <label class="field"><span>协议</span><select data-forward-field="protocol"><option value="udp">UDP（经过防火墙/A2S）</option><option value="tcp">TCP</option></select></label>
        <label class="field"><span>数据面</span><select data-forward-field="dataplane"><option value="tc_nat">TC NAT（本机/远端兼容）</option><option value="xdp_route">XDP Route（双网卡最高性能）</option></select></label>
        <label class="field"><span>Bind IPv4</span><input data-forward-field="bind_ip" type="text" placeholder="0.0.0.0 表示任意目标 IPv4" autocomplete="off" required><small>XDP 不创建 socket，0.0.0.0 是规则通配符</small></label>
        <label class="field"><span>Bind 端口</span><input data-forward-field="bind_port" type="number" min="1" max="65535" step="1" required></label>
        <label class="field"><span>Backend IPv4</span><input data-forward-field="backend_ip" type="text" autocomplete="off" required></label>
        <label class="field"><span>Backend 端口</span><input data-forward-field="backend_port" type="number" min="1" max="65535" step="1" required></label>
      </div><div class="endpoint-types"><label><input data-forward-field="enabled" type="checkbox"> 启用此规则</label></div>`;
    ["protocol", "dataplane", "bind_ip", "bind_port", "backend_ip", "backend_port", "enabled"].forEach((name) => {
      const field = row.querySelector(`[data-forward-field="${name}"]`);
      if (field.type === "checkbox") field.checked = Boolean(rule[name]);
      else field.value = rule[name] ?? "";
    });
    dom.forwardRuleList.appendChild(row);
  }

  function collectForwardRule(row) {
    const value = (name) => row.querySelector(`[data-forward-field="${name}"]`);
    return {enabled: value("enabled").checked, protocol: value("protocol").value,
      dataplane: value("dataplane").value,
      bind_ip: value("bind_ip").value.trim(), bind_port: Number(value("bind_port").value),
      backend_ip: value("backend_ip").value.trim(), backend_port: Number(value("backend_port").value)};
  }

  function appendEndpointRow(endpoint) {
    const row = document.createElement("article");
    row.className = "endpoint-card";
    row.dataset.endpointRow = "";
    row.innerHTML = `
      <div class="endpoint-card-heading"><strong>查询端点</strong><button type="button" class="text-button danger-text" data-remove-endpoint>删除</button></div>
      <div class="form-grid four-columns">
        <label class="field"><span>Frontend IPv4</span><input data-endpoint-field="frontend_ip" type="text" autocomplete="off" required></label>
        <label class="field"><span>Frontend 端口</span><input data-endpoint-field="frontend_port" type="number" min="1" max="65535" step="1" required></label>
        <label class="field"><span>Probe 模式</span><select data-endpoint-field="probe_mode"><option value="forwarder">forwarder</option><option value="backend">backend</option></select></label>
        <label class="field"><span>Probe IPv4</span><input data-endpoint-field="probe_ip" type="text" autocomplete="off" required></label>
        <label class="field"><span>Probe 端口</span><input data-endpoint-field="probe_port" type="number" min="1" max="65535" step="1" required></label>
      </div>
      <div class="endpoint-types">
        <label><input data-endpoint-field="cache_info" type="checkbox"> INFO</label>
        <label><input data-endpoint-field="cache_player" type="checkbox"> PLAYER</label>
        <label><input data-endpoint-field="cache_rules" type="checkbox"> RULES</label>
        <label><input data-endpoint-field="adjustment_enabled" type="checkbox"> 调整 INFO 玩家人数</label>
        <label><input data-endpoint-field="minimum_enabled" type="checkbox"> 启用最低人数</label>
        <label><input data-endpoint-field="maximum_enabled" type="checkbox"> 限制显示玩家人数</label>
        <label><input data-endpoint-field="server_max_players_enabled" type="checkbox"> 修改服务器 MaxPlayers</label>
      </div>
      <div class="form-grid four-columns player-adjustment-fields">
        <label class="field"><span>最低玩家人数</span><input data-endpoint-field="minimum_players" type="number" min="0" max="255" step="1"></label>
        <label class="field"><span>显示人数上限</span><input data-endpoint-field="maximum_players" type="number" min="1" max="255" step="1"></label>
        <label class="field"><span>服务器 MaxPlayers</span><input data-endpoint-field="server_max_players" type="number" min="1" max="255" step="1"><small>修改 A2S_INFO 返回的服务器最大人数</small></label>
        <label class="field full-on-mobile"><span>偏移档</span><input data-endpoint-field="tiers" type="text" placeholder="10:+50, 30:+20"><small>阈值:带符号百分比，最多 16 档；最高命中阈值生效</small></label>
      </div>`;
    ["frontend_ip", "frontend_port", "probe_mode", "probe_ip", "probe_port",
      "cache_info", "cache_player", "cache_rules"].forEach((name) => {
      const field = row.querySelector(`[data-endpoint-field="${name}"]`);
      if (field.type === "checkbox") field.checked = Boolean(endpoint[name]);
      else field.value = endpoint[name] ?? "";
    });
    const adjustment = endpoint.player_count_adjustment || {};
    row.querySelector('[data-endpoint-field="adjustment_enabled"]').checked = Boolean(adjustment.enabled);
    row.querySelector('[data-endpoint-field="minimum_enabled"]').checked = Boolean(adjustment.minimum_enabled);
    row.querySelector('[data-endpoint-field="minimum_players"]').value = adjustment.minimum_players ?? 0;
    row.querySelector('[data-endpoint-field="maximum_enabled"]').checked = Boolean(adjustment.maximum_enabled);
    row.querySelector('[data-endpoint-field="maximum_players"]').value = adjustment.maximum_players ?? 64;
    row.querySelector('[data-endpoint-field="server_max_players_enabled"]').checked = Boolean(adjustment.server_max_players_enabled);
    row.querySelector('[data-endpoint-field="server_max_players"]').value = adjustment.server_max_players ?? 64;
    row.querySelector('[data-endpoint-field="tiers"]').value = (adjustment.tiers || [])
      .map((tier) => `${tier.threshold}:${Number(tier.percent) >= 0 ? "+" : ""}${tier.percent}`).join(", ");
    dom.cacheEndpointList.appendChild(row);
  }

  function collectEndpointRow(row) {
    const value = (name) => row.querySelector(`[data-endpoint-field="${name}"]`);
    return {
      frontend_ip: value("frontend_ip").value.trim(),
      frontend_port: Number(value("frontend_port").value),
      probe_mode: value("probe_mode").value,
      probe_ip: value("probe_ip").value.trim(),
      probe_port: Number(value("probe_port").value),
      cache_info: value("cache_info").checked,
      cache_player: value("cache_player").checked,
      cache_rules: value("cache_rules").checked,
      player_count_adjustment: {
        enabled: value("adjustment_enabled").checked,
        minimum_enabled: value("minimum_enabled").checked,
        minimum_players: Number(value("minimum_players").value),
        maximum_enabled: value("maximum_enabled").checked,
        maximum_players: Number(value("maximum_players").value),
        server_max_players_enabled: value("server_max_players_enabled").checked,
        server_max_players: Number(value("server_max_players").value),
        tiers: value("tiers").value.split(",").map((item) => item.trim()).filter(Boolean).map((item) => {
          const match = item.match(/^(\d{1,3})\s*:\s*([+-]?\d{1,4})$/);
          if (!match) throw new Error(`玩家偏移档格式无效：${item}`);
          return {threshold: Number(match[1]), percent: Number(match[2])};
        })
      }
    };
  }

  function validateConfig(config) {
    const pageForm = document.getElementById(`${state.currentView}Form`);
    if (pageForm && !pageForm.checkValidity()) {
      pageForm.reportValidity();
      return "请检查必填项和数值范围";
    }
    if (!config.interface) return "监听网卡不能为空";
    if (!/^[a-zA-Z0-9_.:@-]+$/.test(config.interface)) return "监听网卡名称包含无效字符";
    if (config.port_min > config.port_max) return "起始端口不能大于结束端口";
    if (config.qconnect_default_deny && !config.qconnect_enabled) return "启用门控前默认拒绝 UDP 前必须启用 QConnect 防护";
    if (config.qconnect_default_deny && config.drop_all_udp) return "门控前默认拒绝 UDP 不能与无条件丢弃全部 UDP 同时启用";
    if (config.qconnect_allow_hours < 1 || config.qconnect_allow_hours > 8760) return "门控白名单时长必须为 1-8760 小时";
    if (!['cs2', 'csgo'].includes(config.qconnect_game_mode)) return "QConnect 游戏协议必须选择 CS2 或 CSGO";
    if (config.qconnect_delay_min_ms >= config.qconnect_delay_max_ms) return "QConnect 最小连接间隔必须小于最大连接间隔";
    if (CONFIG_FIELDS.some((key) => NUMBER_FIELDS.has(key) && !Number.isFinite(config[key]))) {
      return "配置中包含无效数值";
    }
    const cache = config.query_cache;
    if (cache.active_probe_enabled && !cache.enabled) {
      return "启用主动查询后端前必须启用查询缓存";
    }
    if (cache.cache_only && !cache.enabled) return "启用仅缓存回应前必须启用查询缓存";
    if (cache.cache_only && !cache.active_probe_enabled) return "仅缓存回应模式要求启用主动查询后端";
    if (cache.cache_only && !cache.endpoints.length) return "仅缓存回应模式至少需要一个缓存端点";
    if (cache.cache_only && !cache.tx_enabled) return "仅缓存回应模式要求启用 XDP_TX 回复";
    if (cache.info_hard_ttl_ms < cache.info_interval_ms ||
        cache.player_hard_ttl_ms < cache.player_interval_ms ||
        cache.rules_hard_ttl_ms < cache.rules_interval_ms) {
      return "缓存 hard TTL 不能小于对应探测周期";
    }
    if (cache.source_reply_bytes_per_sec > cache.global_reply_bytes_per_sec) {
      return "单来源回复预算不能超过全局预算";
    }
    const ipv4 = (text) => {
      const parts = text.split(".");
      return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
    };
    const keys = new Set();
    for (const endpoint of cache.endpoints) {
      if (!ipv4(endpoint.frontend_ip) || !ipv4(endpoint.probe_ip)) return "端点必须填写合法 IPv4 地址";
      if (endpoint.frontend_port < config.port_min || endpoint.frontend_port > config.port_max) {
        return "Frontend 端口必须位于保护端口范围内";
      }
      const key = `${endpoint.frontend_ip}:${endpoint.frontend_port}`;
      if (keys.has(key)) return `Frontend 端点重复：${key}`;
      keys.add(key);
      const adjustment = endpoint.player_count_adjustment || {};
      if (adjustment.maximum_enabled &&
          (!Number.isInteger(adjustment.maximum_players) || adjustment.maximum_players < 1 ||
           adjustment.maximum_players > 255))
        return `端点 ${key} 的最高玩家人数必须为 1-255`;
      if (adjustment.minimum_enabled && adjustment.maximum_enabled &&
          adjustment.minimum_players > adjustment.maximum_players)
        return `端点 ${key} 的最低玩家人数不能超过显示人数上限`;
      if (adjustment.server_max_players_enabled &&
          (!Number.isInteger(adjustment.server_max_players) || adjustment.server_max_players < 1 ||
           adjustment.server_max_players > 255))
        return `端点 ${key} 的服务器 MaxPlayers 必须为 1-255`;
      if (adjustment.minimum_enabled && adjustment.server_max_players_enabled &&
          adjustment.minimum_players > adjustment.server_max_players)
        return `端点 ${key} 的最低玩家人数不能超过服务器 MaxPlayers`;
      if (adjustment.tiers.length > 16)
        return `端点 ${key} 的玩家偏移档不能超过 16 个`;
    }
    const forwarding = config.port_forwarding;
    if (forwarding.source_port_min > forwarding.source_port_max) return "转发源端口范围无效";
    if (forwarding.allocation_attempts < 1 || forwarding.allocation_attempts > 8) return "端口分配尝试次数必须为 1-8";
    if (new Set([config.interface, ...forwarding.interfaces]).size !== forwarding.interfaces.length + 1) return "XDP 网卡名称不能重复";
    const forwardKeys = new Set();
    for (const rule of forwarding.rules) {
      if (!["xdp_route", "tc_nat"].includes(rule.dataplane)) return "转发数据面无效";
      if (!ipv4(rule.bind_ip) || !ipv4(rule.backend_ip) || rule.backend_ip === "0.0.0.0") return "转发规则必须填写合法 IPv4 地址；Backend 不能为 0.0.0.0";
      if (rule.enabled && rule.protocol === "udp" &&
          (rule.bind_port < config.port_min || rule.bind_port > config.port_max)) {
        return "启用的 UDP 转发 Bind 端口必须位于保护端口范围内";
      }
      const key = `${rule.bind_ip}:${rule.bind_port}/${rule.protocol}`;
      if (forwardKeys.has(key)) return `转发入口重复：${key}`;
      forwardKeys.add(key);
    }
    if (config.port_rate_protection.rules.length > 64) return "端口速率规则最多 64 条";
    const protectedPorts = new Set();
    for (const [index, rule] of config.port_rate_protection.rules.entries()) {
      if (!rule.ports.length) return `端口速率规则 #${index + 1} 至少需要一个端口`;
      if (!Number.isInteger(rule.window_seconds) || rule.window_seconds < 1 || !Number.isInteger(rule.max_packets) || rule.max_packets < 1)
        return `端口速率规则 #${index + 1} 的窗口和包数必须大于 0`;
      for (const range of rule.ports) {
        if (range.from < config.port_min || range.to > config.port_max || range.from > range.to)
          return `端口速率规则 #${index + 1} 超出全局保护范围`;
        if (!rule.enabled) continue;
        for (let port = range.from; port <= range.to; port += 1) {
          if (protectedPorts.has(port)) return `启用的端口速率规则在端口 ${port} 重叠`;
          protectedPorts.add(port);
        }
      }
    }
    const failsafe = config.cs2_failsafe;
    for (const prefix of ["udp", "a2s", "qconnect"]) {
      const enter = failsafe[`${prefix}_enter_pps`];
      const exit = failsafe[`${prefix}_exit_pps`];
      if (enter && exit && exit >= enter) return `${prefix.toUpperCase()} 托底退出阈值必须小于进入阈值`;
    }
    if (config.dpi_protection.enabled && !config.enabled) return "启用 DPI 前必须启用过滤引擎";
    if (config.dpi_protection.rules.length > 8) return "DPI 规则最多 8 条";
    const bytePattern = /^(?:[0-9a-fA-F]{2}|\?\?)(?:[ ,]+(?:[0-9a-fA-F]{2}|\?\?))*$/;
    for (const [index, rule] of config.dpi_protection.rules.entries()) {
      if (!rule.pattern && rule.length_op === "any") return `DPI 规则 #${index + 1} 必须设置报文模式或长度条件`;
      if (rule.pattern && !bytePattern.test(rule.pattern)) return `DPI 规则 #${index + 1} 的模式必须是两位十六进制或 ??`;
      if (rule.pattern && rule.pattern.split(/[ ,]+/).filter(Boolean).length > 32) return `DPI 规则 #${index + 1} 最多匹配 32 字节`;
      if (rule.pattern && rule.pattern.split(/[ ,]+/).filter(Boolean).every((token) => token === "??")) return `DPI 规则 #${index + 1} 不能全部使用 ??`;
      if (rule.length_op !== "any" && rule.length_value <= 0) return `DPI 规则 #${index + 1} 的长度必须大于 0`;
      if (rule.gate_min_ms >= rule.gate_max_ms) return `DPI 规则 #${index + 1} 的门控最小间隔必须小于最大间隔`;
      if (rule.port && (rule.port < config.port_min || rule.port > config.port_max))
        return `DPI 规则 #${index + 1} 的端口必须位于全局保护范围内`;
    }
    if (config.geoip.enabled) {
      if (!config.enabled) return "启用 GeoIP2 前必须启用过滤引擎";
      if (!config.geoip.countries.length) return "启用 GeoIP2 时至少填写一个国家代码";
      if (config.geoip.countries.some((country) => !/^[A-Z]{2}$/.test(country))) return "GeoIP2 国家代码必须是两个字母";
      if (!config.geoip.database_file) return "GeoIP2 必须填写 Country.mmdb 路径";
    }
    return "";
  }

  async function saveConfig(event) {
    event.preventDefault();
    if (!state.configLoaded) {
      toast("后端配置尚未加载，当前不能保存", "warning");
      return;
    }
    let config;
    try {
      config = collectConfig();
    } catch (error) {
      toast(error.message, "warning");
      return;
    }
    const validationError = validateConfig(config);
    if (validationError) {
      toast(validationError, "warning");
      return;
    }
    if (config.query_cache.enabled && !config.query_cache.challenge_required &&
        !window.confirm("关闭客户端 Challenge 会提高 UDP 反射风险。确认仍要保存吗？")) {
      return;
    }
    if (config.query_cache.cache_only &&
        !window.confirm("仅回应缓存会直接丢弃缓存 miss、过期和不兼容的 A2S 请求，确认启用吗？")) {
      return;
    }
    if (config.qconnect_default_deny &&
        !window.confirm("启用后，静态白名单之外的来源必须先通过 QConnect 门控，其他 UDP 才会放行。确认启用吗？")) {
      return;
    }

    setButtonLoading(dom.saveConfigButton, true);
    try {
      const patch = configPatchForPage(state.currentView, config);
      const result = await apiFetch(API.config, {
        method: "PUT",
        body: JSON.stringify(patch)
      });
      const returned = result && typeof result.config === "object" ? result.config : result;
      state.config = returned ? normalizeConfig({ ...config, ...returned }) : config;
      populateConfigForm(state.config);
      renderPolicySummary();
      renderStats(state.stats);
      setConfigDirty(false);
      if (result && result.applied === false) {
        toast(`配置已保存，但 XDP 未应用：${result.warning || "请检查运行状态"}`, "warning");
      } else {
        toast("配置已保存并应用");
      }
      loadCacheStatus(false);
      loadGeoipStatus(false);
    } catch (error) {
      toast(`保存配置失败：${error.message}`, "error");
    } finally {
      setButtonLoading(dom.saveConfigButton, false);
    }
  }

  async function loadCacheStatus(showError) {
    try {
      const data = await apiFetch(API.cacheStatus);
      state.cacheStatus = data && typeof data.cache === "object" ? data.cache : (data || {});
      renderCacheStatus();
      return state.cacheStatus;
    } catch (error) {
      if (showError) toast(`读取主动查询状态失败：${error.message}`, "error");
      throw error;
    }
  }

  function renderCacheStatus() {
    dom.cacheStatusList.replaceChildren();
    const entries = Array.isArray(state.cacheStatus.entries) ? state.cacheStatus.entries : [];
    if (!entries.length) {
      const empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = state.cacheStatus.enabled
        ? "尚无可探测的缓存端点"
        : "主动查询后端当前未启用";
      dom.cacheStatusList.appendChild(empty);
      return;
    }
    entries.forEach((entry) => {
      const row = document.createElement("article");
      row.className = `cache-status-row is-${entry.state || "pending"}`;
      const endpoint = document.createElement("strong");
      endpoint.textContent = `${entry.frontend_ip}:${entry.frontend_port} · ${String(entry.type || "").toUpperCase()}`;
      const probe = document.createElement("span");
      probe.textContent = `${entry.probe_mode} → ${entry.probe_ip}:${entry.probe_port}`;
      const health = document.createElement("b");
      health.textContent = entry.state || "pending";
      const detail = document.createElement("small");
      const lastSuccess = entry.last_success_unix_ms
        ? new Date(entry.last_success_unix_ms).toLocaleString()
        : "尚未成功";
      detail.textContent = entry.detail
        ? `${entry.detail} · ${lastSuccess}`
        : `${entry.successes || 0}/${entry.probes || 0} 成功 · ${lastSuccess}`;
      row.append(endpoint, probe, health, detail);
      dom.cacheStatusList.appendChild(row);
    });
  }

  async function refreshCacheNow() {
    setButtonLoading(dom.refreshCacheButton, true);
    try {
      await apiFetch(API.cacheRefresh, { method: "POST", body: "{}" });
      toast("已安排立即查询后端");
      window.setTimeout(() => loadCacheStatus(false), 600);
    } catch (error) {
      toast(`立即查询失败：${error.message}`, "error");
    } finally {
      setButtonLoading(dom.refreshCacheButton, false);
    }
  }

  async function clearCacheNow() {
    setButtonLoading(dom.clearCacheButton, true);
    try {
      await apiFetch(API.cache, { method: "DELETE" });
      toast("XDP 查询缓存已清空");
      await loadCacheStatus(false);
    } catch (error) {
      toast(`清空缓存失败：${error.message}`, "error");
    } finally {
      setButtonLoading(dom.clearCacheButton, false);
    }
  }

  async function loadGeoipStatus(showError) {
    try {
      const data = await apiFetch(API.geoipStatus);
      renderGeoipStatus(data?.geoip || {});
      return data?.geoip || {};
    } catch (error) {
      if (showError) toast(`读取 GeoIP2 数据库状态失败：${error.message}`, "error");
      renderGeoipStatus({valid: false, error: error.message});
      throw error;
    }
  }

  function renderGeoipStatus(status) {
    if (!dom.geoipDatabaseStatus) return;
    const valid = Boolean(status.valid);
    dom.geoipDatabaseStatus.textContent = valid ? "Country.mmdb 可用" :
      (status.exists ? "Country.mmdb 无效" : "Country.mmdb 尚未下载");
    const details = [];
    if (valid && status.database_type) details.push(status.database_type);
    if (valid && status.file_size) details.push(formatBytes(Number(status.file_size)));
    if (Number(status.runtime_prefixes || 0) > 0)
      details.push(`XDP LPM ${formatCount(Number(status.runtime_prefixes))} 条前缀`);
    if (valid && status.build_epoch)
      details.push(`构建于 ${new Date(Number(status.build_epoch) * 1000).toLocaleString()}`);
    if (!valid && status.error) details.push(status.error);
    details.push("来源 Loyalsoldier/geoip 最新 Release");
    dom.geoipDatabaseDetail.textContent = details.join(" · ");
    dom.geoipDatabaseStatus.classList.toggle("enabled", valid);
    dom.geoipDatabaseStatus.classList.toggle("danger-text", !valid && Boolean(status.exists));
  }

  async function downloadGeoipDatabase() {
    setButtonLoading(dom.downloadGeoipButton, true);
    try {
      const result = await apiFetch(API.geoipDownload, {method: "POST", body: "{}"});
      const geoip = result?.geoip || {};
      toast(`Country.mmdb 已更新（${formatBytes(Number(geoip.file_size || 0))}）`);
      await loadGeoipStatus(false);
      if (result?.applied === false)
        toast(`数据库已下载，但重新应用 XDP 失败：${result.warning || "请检查服务日志"}`, "warning");
    } catch (error) {
      toast(`下载 Country.mmdb 失败：${error.message}`, "error");
      await loadGeoipStatus(false).catch(() => {});
    } finally {
      setButtonLoading(dom.downloadGeoipButton, false);
    }
  }

  function setConfigDirty(dirty) {
    dom.dirtyState.classList.toggle("is-dirty", dirty);
    dom.dirtyState.textContent = dirty ? "有尚未保存的修改" : "配置已同步";
  }

  function startStatsPolling() {
    stopStatsPolling();
    state.statsTimer = window.setInterval(() => loadStats(false), 2000);
  }

  function stopStatsPolling() {
    if (state.statsTimer) {
      window.clearInterval(state.statsTimer);
      state.statsTimer = null;
    }
  }

  function handleVisibilityChange() {
    if (document.hidden) {
      stopStatsPolling();
    } else {
      loadStats(false);
      startStatsPolling();
    }
  }

  async function loadStats(showError) {
    if (state.statsBusy) return state.stats;
    state.statsBusy = true;
    try {
      const data = await apiFetch(API.stats);
      state.stats = data && typeof data.stats === "object" ? data.stats : (data || {});
      renderStats(state.stats);
      setConnectionState(true, state.stats.error || "", Boolean(state.stats.attached));
      return state.stats;
    } catch (error) {
      setConnectionState(false, error.message);
      if (showError) toast(`读取统计失败：${error.message}`, "error");
      throw error;
    } finally {
      state.statsBusy = false;
    }
  }

  function renderStats(stats) {
    const pps = pickNumber(stats, ["packets_per_sec", "pps", "current_pps", "packet_rate", "rx_pps"]);
    const bps = pickNumber(stats, ["bytes_per_sec", "bps", "current_bps", "byte_rate", "rx_bps"]);
    const passed = pickNumber(stats, ["passed_packets", "packets_passed", "allowed_packets", "pass_total", "passed"]);
    const dropped = pickNumber(stats, ["dropped_packets", "packets_dropped", "drop_total", "blocked_packets", "dropped"]);
    const total = pickNumber(stats, ["total_packets", "packets_total", "received_packets", "rx_packets", "total"]);
    const bans = pickNumber(stats, ["active_bans", "banned_ips", "blocked_ips", "ban_count"]);
    const uptime = pickNumber(stats, ["uptime_seconds", "uptime", "running_seconds"]);
    const largePps = pickNumber(stats, ["large_packets_per_sec", "large_pps", "current_large_pps"]);
    const forwardIn = pickNumber(stats, ["forward_in_packets"]);
    const forwardOut = pickNumber(stats, ["forward_out_packets"]);
    const overview = stats.overview && typeof stats.overview === "object" ? stats.overview : {};
    const overviewEnabled = Boolean(state.config.overview_stats_enabled && overview.enabled);

    setText("statPps", pps === null ? "—" : formatCount(pps));
    setText("statBps", bps === null ? "—" : formatBytes(bps, "/s"));
    setText("statPassed", passed === null ? "—" : formatCount(passed));
    setText("statDropped", dropped === null ? "—" : formatCount(dropped));
    setText("statBans", bans === null ? "—" : formatCount(bans));
    setText("statUptime", uptime === null ? "—" : formatDuration(uptime));
    setText("statForwardIn", forwardIn === null ? "—" : formatCount(forwardIn));
    setText("statForwardOut", forwardOut === null ? "—" : formatCount(forwardOut));
    setText("statQconnectActive", overviewEnabled ? formatCount(Number(overview.qconnect_active_ips || 0)) : "—");
    setText("statA2sActive", overviewEnabled ? formatCount(Number(overview.a2s_active_ips || 0)) : "—");
    document.querySelectorAll("[data-overview-stat]").forEach((node) => { node.hidden = !state.config.overview_stats_enabled; });
    dom.queryOverviewPanel.hidden = !state.config.overview_stats_enabled;
    dom.runtimeOverviewPanel.hidden = !state.config.overview_stats_enabled;
    renderOverviewRows(overview, overviewEnabled);
    renderRealtimeOverview(stats.realtime || {}, overviewEnabled);
    renderForwardingStatus(stats.forwarding || {});
    renderPortRateStatus(stats.port_rate || {});
    renderFailsafeStatus(stats.failsafe || {});

    renderMeter("meterPps", pps, state.config.max_packets_per_sec, (value) => `${formatCount(value)} / ${formatCount(state.config.max_packets_per_sec)} PPS`);
    renderMeter("meterBps", bps, state.config.max_bytes_per_sec, (value) => `${formatBytes(value, "/s")} / ${formatBytes(state.config.max_bytes_per_sec, "/s")}`);
    renderMeter("meterLarge", largePps, state.config.max_large_packets_per_sec, (value) => `${formatCount(value)} / ${formatCount(state.config.max_large_packets_per_sec)} PPS`);

    const effectiveTotal = total ?? ((passed !== null && dropped !== null) ? passed + dropped : null);
    const dropRate = effectiveTotal && dropped !== null ? (dropped / effectiveTotal) * 100 : null;
    if (dropRate !== null) {
      dom.heroDescription.textContent = `已处理 ${formatCount(effectiveTotal)} 个数据包，累计拦截率 ${dropRate.toFixed(dropRate < 1 ? 2 : 1)}%。`;
    }
  }

  function renderRealtimeOverview(realtime, enabled) {
    const a2s = realtime.a2s || {};
    const qconnect = realtime.qconnect || {};
    const pps = realtime.pps || {};
    const containers = realtime.containers || {};
    const rate = (value) => `${formatCount(Number(value || 0))}/s`;
    setText("liveA2sInput", enabled ? rate(a2s.input_per_sec) : "—");
    setText("liveA2sAfter", enabled ? `过滤后 ${rate(a2s.after_filter_per_sec)} · 丢弃 ${rate(a2s.dropped_per_sec)}` : "过滤后 —");
    setText("liveQconnectInput", enabled ? rate(qconnect.input_per_sec) : "—");
    setText("liveQconnectAfter", enabled ? `过滤后 ${rate(qconnect.after_filter_per_sec)} · 丢弃 ${rate(qconnect.dropped_per_sec)}` : "过滤后 —");
    setText("liveA2sProtection", a2s.protection_enabled ? "已启用" : "未启用");
    setText("liveQconnectProtection", qconnect.protection_enabled ? "已启用" : "未启用");
    setText("liveQconnectMode", String(qconnect.game_mode || state.config.qconnect_game_mode || "cs2").toUpperCase());
    setText("livePps", enabled ? `${rate(pps.input)} / ${rate(pps.dropped)} / ${rate(pps.passed)}` : "—");
    setText("liveDropPercent", enabled ? `过滤 ${Number(pps.drop_percent || 0).toFixed(2)}%` : "过滤 —");
    setText("liveLists", enabled ? `静态白 ${formatCount(realtime.static_whitelist_count || 0)} · 门控白 ${formatCount(realtime.temporary_whitelist_count || 0)}` : "—");
    setText("liveBanCount", enabled ? `临时封禁 ${formatCount(realtime.temporary_ban_count || 0)}` : "临时封禁 —");
    setText("liveContainers", enabled
      ? `A2S ${formatCount(containers.a2s || 0)} / AutoProtect ${formatCount(containers.auto_protect || 0)} / QConnect ${formatCount(containers.qconnect || 0)} / ClientIPPack ${formatCount(containers.client_ip_packets || 0)}`
      : "A2S — / AutoProtect — / QConnect — / ClientIPPack —");
  }

  function renderForwardingStatus(forwarding) {
    const labels = {
      disabled: "端口转发未启用",
      ready: "XDP 转发规则已就绪",
      fib_failures_seen: "发现 FIB/路由转发失败",
      no_enabled_rules: "已启用转发，但没有启用的规则",
      map_incomplete: "部分规则未写入 XDP map",
      xdp_not_attached: "XDP 程序尚未附加"
    };
    const stateName = forwarding.state || "disabled";
    setText("forwardRuntimeState", labels[stateName] || stateName);
    setText("forwardRuntimeHint", forwarding.route_localnet_warning || forwarding.note || "XDP/TC 转发不会创建 socket 监听项");
    setText("forwardInstalledRules", `${formatCount(forwarding.installed_rules || 0)} / ${formatCount(forwarding.configured_rules || 0)}`);
    setText("forwardActiveConnections", formatCount(forwarding.active_connections || 0));
    setText("forwardFibFailures", formatCount(forwarding.fib_failures || 0));
    const panel = document.getElementById("forwardRuntimeStatus");
    panel?.classList.toggle("is-error", ["fib_failures_seen", "map_incomplete", "xdp_not_attached", "no_enabled_rules"].includes(stateName));
  }

  function renderPortRateStatus(status) {
    setText("portRateRuntimeState", status.enabled ? "端口速率防护已启用" : "端口速率防护未启用");
    setText("portRateRuleCount", formatCount(status.configured_rules || 0));
    setText("portRateActiveWindows", `${formatCount(status.active_source_windows || 0)} / ${formatCount(status.source_capacity || 0)}`);
    setText("portRateDrops", `${formatCount(status.drops || 0)} / ${formatCount(status.bans || 0)}`);
  }

  function renderFailsafeStatus(status) {
    if (!dom.failsafeStatusList) return;
    dom.failsafeStatusList.replaceChildren();
    const endpoints = Array.isArray(status.endpoints) ? status.endpoints : [];
    if (!endpoints.length) {
      dom.failsafeStatusList.appendChild(createElement("p", "empty-state",
        status.enabled ? "尚无端点流量样本" : "CS2 托底未启用"));
      return;
    }
    endpoints.forEach((endpoint) => {
      const row = createElement("article", `cache-status-row ${endpoint.active ? "is-error" : "is-fresh"}`);
      const address = createElement("strong", "", `${endpoint.frontend_ip}:${endpoint.frontend_port}`);
      const pps = createElement("span", "", `UDP ${endpoint.udp_pps} / A2S ${endpoint.a2s_pps} / QConnect ${endpoint.qconnect_pps} PPS`);
      const stateText = endpoint.active
        ? `托底中 ${formatDuration(endpoint.active_for_seconds || 0)}，${endpoint.active_since_unix_ms ? `进入于 ${new Date(endpoint.active_since_unix_ms).toLocaleTimeString()}，` : ""}原因 ${(endpoint.reasons || []).join("/") || "阈值"}`
        : "正常";
      const detail = createElement("small", "", endpoint.active
        ? `${stateText}；恢复倒计时 ${endpoint.recovery_remaining_seconds || 0} 秒`
        : stateText);
      row.append(address, pps, detail);
      dom.failsafeStatusList.appendChild(row);
    });
  }

  function renderOverviewRows(overview, enabled) {
    dom.overviewTopRows.replaceChildren();
    const entries = enabled && Array.isArray(overview.top_query_ips) ? overview.top_query_ips : [];
    if (!entries.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 5;
      cell.className = "overview-empty";
      cell.textContent = enabled ? "暂未记录 A2S 或 QConnect 查询来源" : "查询运行概览已关闭";
      row.appendChild(cell);
      dom.overviewTopRows.appendChild(row);
      return;
    }
    entries.forEach((entry) => {
      const row = document.createElement("tr");
      const values = [entry.ip || "—", formatCount(Number(entry.a2s_queries || 0)),
        formatCount(Number(entry.qconnect_queries || 0)), formatCount(Number(entry.total_queries || 0)),
        `${formatDuration(Number(entry.last_seen_seconds_ago || 0))}前`];
      values.forEach((value) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.appendChild(cell);
      });
      dom.overviewTopRows.appendChild(row);
    });
  }

  function renderMeter(prefix, value, limit, formatter) {
    const textNode = document.getElementById(`${prefix}Text`);
    const barNode = document.getElementById(`${prefix}Bar`);
    if (value === null || value === undefined) {
      textNode.textContent = "—";
      barNode.style.width = "0%";
      return;
    }
    textNode.textContent = formatter(value);
    const percent = limit > 0 ? Math.min(100, Math.max(0, (value / limit) * 100)) : 0;
    barNode.style.width = `${percent.toFixed(1)}%`;
  }

  function setConnectionState(online, detail, attached = false) {
    const warning = online && !attached;
    dom.sidebarStatusDot.classList.toggle("online", online && attached);
    dom.sidebarStatusDot.classList.toggle("offline", !online);
    dom.sidebarStatusDot.classList.toggle("warning", warning);
    dom.sidebarStatusText.textContent = !online ? "服务连接异常" : (attached ? "XDP 防护运行中" : "管理服务在线");
    dom.sidebarStatusDetail.textContent = !online
      ? (detail || "无法读取实时状态")
      : (attached ? `最后同步 ${formatClock(new Date())}` : (detail || "XDP 当前未附加"));
    dom.lastUpdated.textContent = online ? `更新于 ${formatClock(new Date())}` : "同步失败";

    dom.healthBadge.classList.toggle("online", online && attached);
    dom.healthBadge.classList.toggle("offline", !online);
    dom.healthBadge.classList.toggle("warning", warning);
    dom.healthBadge.innerHTML = `<span></span>${!online ? "管理服务离线" : (attached ? "XDP 过滤引擎在线" : "XDP 未附加")}`;
    dom.heroTitle.textContent = online
      ? (attached ? "防护策略正在生效" : (state.config.enabled ? "XDP 附加失败" : "过滤引擎当前已停用"))
      : "无法连接过滤引擎";
    if (!online) dom.heroDescription.textContent = "请确认服务正在运行，并检查控制台与 API 的网络连接。";
  }

  function renderPolicySummary() {
    setText("summaryInterface", state.config.interface || "—");
    setText("summaryPorts", `${state.config.port_min} – ${state.config.port_max}`);
    setFeatureState("summaryA2s", state.config.a2s_enabled);
    setFeatureState("summaryQconnect", state.config.qconnect_enabled);
    setFeatureState("summaryAdaptive", state.config.adaptive_protection?.enabled);
    setFeatureState("summaryCache", state.config.query_cache?.enabled);
    setFeatureState("summaryForwarding", state.config.port_forwarding?.enabled);
  }

  function setFeatureState(id, enabled) {
    const node = document.getElementById(id);
    node.textContent = enabled ? "已启用" : "未启用";
    node.classList.toggle("enabled", enabled);
    node.classList.toggle("disabled", !enabled);
  }

  function selectListKind(kind) {
    if (!["whitelist", "blacklist", "qconnect", "bans"].includes(kind)) return;
    state.listKind = kind;
    document.querySelectorAll("[data-list-kind]").forEach((tab) => {
      const selected = tab.dataset.listKind === kind;
      tab.classList.toggle("is-active", selected);
      tab.setAttribute("aria-selected", String(selected));
    });
    dom.listTitle.textContent = kind === "whitelist" ? "白名单" : kind === "blacklist" ? "黑名单" :
      kind === "qconnect" ? "QConnect 门控临时白名单" : "自动封禁临时黑名单";
    dom.listDescription.textContent = kind === "whitelist"
      ? "白名单来源将优先放行，不受常规过滤规则影响。"
      : kind === "blacklist" ? "黑名单来源将在入口直接丢弃，优先阻断恶意流量。"
      : kind === "qconnect" ? "通过 QConnect 重试门控的来源会在配置时长内临时准入，到期自动失效。"
      : "A2S、QConnect 或基础速率策略自动产生的临时封禁，包含目标端口和触发原因。";
    dom.cidrForm.hidden = kind === "qconnect" || kind === "bans";
    dom.clearTempWhitelistButton.hidden = kind !== "qconnect";
    dom.clearTempBansButton.hidden = kind !== "bans";
    dom.cidrInput.placeholder = kind === "whitelist"
      ? "例如 192.168.1.10 或 10.0.0.0/8"
      : "例如 203.0.113.20 或 198.51.100.0/24";
    renderList();
    loadList(kind, false);
  }

  async function loadList(kind, showSuccess) {
    if (!["whitelist", "blacklist", "qconnect", "bans"].includes(kind)) return [];
    if (kind === state.listKind) renderListLoading();
    try {
      if (kind === "qconnect") {
        const data = await apiFetch(API.qconnectAllowlist);
        state.lists.qconnect = Array.isArray(data?.temporary_whitelist?.entries)
          ? data.temporary_whitelist.entries : [];
      } else if (kind === "bans") {
        const data = await apiFetch(API.bans);
        state.lists.bans = Array.isArray(data?.temporary_blacklist?.entries)
          ? data.temporary_blacklist.entries : [];
      } else {
        const params = new URLSearchParams({ kind });
        const data = await apiFetch(`${API.lists}?${params}`);
        state.lists[kind] = normalizeListResponse(data, kind);
      }
      updateListCounts();
      if (kind === state.listKind) renderList();
      if (showSuccess) toast(`${kind === "whitelist" ? "白名单" : kind === "blacklist" ? "黑名单" : kind === "qconnect" ? "门控临时白名单" : "临时黑名单"}已刷新`);
      return state.lists[kind];
    } catch (error) {
      if (kind === state.listKind) renderList();
      if (showSuccess) toast(`读取名单失败：${error.message}`, "error");
      throw error;
    }
  }

  function normalizeListResponse(data, kind) {
    let items = [];
    if (Array.isArray(data)) {
      items = data;
    } else if (data && Array.isArray(data.items)) {
      items = data.items;
    } else if (data && Array.isArray(data.cidrs)) {
      items = data.cidrs;
    } else if (data && Array.isArray(data.entries)) {
      items = data.entries;
    } else if (data && Array.isArray(data[kind])) {
      items = data[kind];
    }

    return [...new Set(items.map((item) => {
      if (typeof item === "string") return item;
      return item?.cidr || item?.address || item?.ip || "";
    }).filter(Boolean))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  }

  function renderListLoading() {
    dom.listRows.replaceChildren(createElement("div", "loading-list", "正在读取名单…"));
  }

  function renderList() {
    const items = state.lists[state.listKind];
    dom.listRows.replaceChildren();

    if (!items.length) {
      const empty = createElement("div", "empty-list");
      const wrapper = document.createElement("div");
      wrapper.textContent = state.listKind === "whitelist" ? "白名单中暂无地址"
        : state.listKind === "blacklist" ? "黑名单中暂无地址" : state.listKind === "qconnect"
          ? "当前没有有效的门控临时白名单" : "当前没有自动封禁的临时黑名单";
      const hint = document.createElement("span");
      hint.textContent = state.listKind === "qconnect"
        ? "来源通过 QConnect 门控后会自动出现在这里"
        : state.listKind === "bans" ? "触发 A2S、QConnect 或基础速率封禁后会自动出现在这里"
        : "在上方输入 IP 地址或 CIDR 网段即可添加";
      wrapper.appendChild(hint);
      empty.appendChild(wrapper);
      dom.listRows.appendChild(empty);
      return;
    }

    const fragment = document.createDocumentFragment();
    items.forEach((item) => {
      const temporary = state.listKind === "qconnect";
      const banned = state.listKind === "bans";
      const cidr = temporary || banned ? item.ip : item;
      const row = createElement("div", "list-row");
      row.setAttribute("role", "row");

      const address = document.createElement("code");
      address.setAttribute("role", "cell");
      address.textContent = banned ? `${cidr} → ${item.destination_ip}:${item.destination_port}` : cidr;

      const reason = banned && Array.isArray(item.reasons) ? item.reasons.join("、") : "";
      const badge = createElement("span", `kind-badge ${state.listKind === "blacklist" || banned ? "blacklist" : ""}`,
        temporary ? `剩余 ${formatDuration(item.remaining_seconds)}` : banned
          ? `${reason} · 剩余 ${formatDuration(item.remaining_seconds)}`
          : state.listKind === "whitelist" ? "可信来源" : "拒绝来源");
      if (banned) badge.title = reason;
      badge.setAttribute("role", "cell");

      const button = createElement("button", "delete-button");
      button.type = "button";
      button.title = `${temporary ? "撤销" : banned ? "解除封禁" : "删除"} ${cidr}`;
      button.setAttribute("aria-label", `${temporary ? "撤销" : banned ? "解除封禁" : "删除"} ${cidr}`);
      if (temporary) button.dataset.revokeTemp = cidr;
      else if (banned) button.dataset.revokeBan = cidr;
      else button.dataset.deleteCidr = cidr;
      button.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M7 7l1 13h8l1-13M10 11v5M14 11v5"></path></svg>';

      row.append(address, badge, button);
      fragment.appendChild(row);
    });
    dom.listRows.appendChild(fragment);
  }

  async function addListEntry(event) {
    event.preventDefault();
    if (state.listKind === "qconnect" || state.listKind === "bans") return;
    const cidr = dom.cidrInput.value.trim();
    if (!cidr) return;
    if (/\s/.test(cidr)) {
      toast("地址中不能包含空格", "warning");
      return;
    }

    setButtonLoading(dom.addCidrButton, true);
    try {
      await apiFetch(API.lists, {
        method: "POST",
        body: JSON.stringify({ kind: state.listKind, cidr })
      });
      dom.cidrInput.value = "";
      toast(`已添加 ${cidr}`);
      await loadList(state.listKind, false);
    } catch (error) {
      toast(`添加失败：${error.message}`, "error");
    } finally {
      setButtonLoading(dom.addCidrButton, false);
    }
  }

  async function revokeTemporaryWhitelist(ip, button) {
    if (!window.confirm(`确定撤销 ${ip} 的 QConnect 临时准入吗？`)) return;
    button.disabled = true;
    try {
      const params = new URLSearchParams({ip});
      await apiFetch(`${API.qconnectAllowlist}?${params}`, {method: "DELETE"});
      state.lists.qconnect = state.lists.qconnect.filter((entry) => entry.ip !== ip);
      updateListCounts();
      renderList();
      toast(`已撤销 ${ip} 的临时准入`);
    } catch (error) {
      button.disabled = false;
      toast(`撤销失败：${error.message}`, "error");
    }
  }

  async function clearTemporaryWhitelist() {
    if (!window.confirm("确定清空全部 QConnect 门控临时白名单吗？")) return;
    setButtonLoading(dom.clearTempWhitelistButton, true);
    try {
      await apiFetch(API.qconnectAllowlist, {method: "DELETE"});
      state.lists.qconnect = [];
      updateListCounts();
      renderList();
      toast("QConnect 临时白名单已清空");
    } catch (error) {
      toast(`清空失败：${error.message}`, "error");
    } finally {
      setButtonLoading(dom.clearTempWhitelistButton, false);
    }
  }

  async function revokeTemporaryBan(ip, button) {
    if (!window.confirm(`确定解除 ${ip} 的全部临时封禁吗？`)) return;
    button.disabled = true;
    try {
      const params = new URLSearchParams({ip});
      await apiFetch(`${API.bans}?${params}`, {method: "DELETE"});
      state.lists.bans = state.lists.bans.filter((entry) => entry.ip !== ip);
      updateListCounts();
      renderList();
      toast(`已解除 ${ip} 的临时封禁`);
    } catch (error) {
      button.disabled = false;
      toast(`解除封禁失败：${error.message}`, "error");
    }
  }

  async function clearTemporaryBans() {
    if (!window.confirm("确定清空全部自动封禁临时黑名单吗？")) return;
    setButtonLoading(dom.clearTempBansButton, true);
    try {
      await apiFetch(API.bans, {method: "DELETE"});
      state.lists.bans = [];
      updateListCounts();
      renderList();
      toast("临时黑名单已清空");
    } catch (error) {
      toast(`清空临时黑名单失败：${error.message}`, "error");
    } finally {
      setButtonLoading(dom.clearTempBansButton, false);
    }
  }

  async function deleteListEntry(cidr, button) {
    const kind = state.listKind;
    if (!window.confirm(`确定从${kind === "whitelist" ? "白名单" : "黑名单"}中删除 ${cidr}？`)) return;
    button.disabled = true;
    try {
      const params = new URLSearchParams({ kind, cidr });
      await apiFetch(`${API.lists}?${params}`, { method: "DELETE" });
      state.lists[kind] = state.lists[kind].filter((item) => item !== cidr);
      updateListCounts();
      renderList();
      toast(`已删除 ${cidr}`);
    } catch (error) {
      button.disabled = false;
      toast(`删除失败：${error.message}`, "error");
    }
  }

  function updateListCounts() {
    dom.whitelistCount.textContent = String(state.lists.whitelist.length);
    dom.blacklistCount.textContent = String(state.lists.blacklist.length);
    dom.tempWhitelistCount.textContent = String(state.lists.qconnect.length);
    dom.tempBanCount.textContent = String(state.lists.bans.length);
  }

  function pickNumber(source, keys) {
    for (const key of keys) {
      const value = key.split(".").reduce((current, part) => current?.[part], source);
      if (value !== undefined && value !== null && value !== "") {
        const number = Number(value);
        if (Number.isFinite(number)) return number;
      }
    }
    return null;
  }

  function formatCount(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return "—";
    if (Math.abs(number) < 1000) return Math.round(number).toLocaleString("zh-CN");
    const units = ["K", "M", "G", "T"];
    let scaled = number;
    let unit = "";
    for (let i = 0; i < units.length && Math.abs(scaled) >= 1000; i += 1) {
      scaled /= 1000;
      unit = units[i];
    }
    const digits = Math.abs(scaled) >= 100 ? 0 : Math.abs(scaled) >= 10 ? 1 : 2;
    return `${scaled.toFixed(digits).replace(/\.0+$|(?<=\.[0-9])0$/, "")}${unit}`;
  }

  function formatBytes(value, suffix = "") {
    const number = Number(value);
    if (!Number.isFinite(number)) return "—";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let scaled = Math.max(0, number);
    let index = 0;
    while (scaled >= 1024 && index < units.length - 1) {
      scaled /= 1024;
      index += 1;
    }
    const digits = scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2;
    return `${scaled.toFixed(digits).replace(/\.0+$|(?<=\.[0-9])0$/, "")} ${units[index]}${suffix}`;
  }

  function formatDuration(seconds) {
    let remaining = Math.max(0, Math.floor(Number(seconds) || 0));
    const days = Math.floor(remaining / 86400);
    remaining %= 86400;
    const hours = Math.floor(remaining / 3600);
    remaining %= 3600;
    const minutes = Math.floor(remaining / 60);
    if (days > 0) return `${days}天 ${hours}时`;
    if (hours > 0) return `${hours}时 ${minutes}分`;
    return `${minutes}分 ${remaining % 60}秒`;
  }

  function formatClock(date) {
    return new Intl.DateTimeFormat("zh-CN", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false
    }).format(date);
  }

  function setText(id, value) {
    const node = document.getElementById(id);
    if (node) node.textContent = value;
  }

  function setButtonLoading(button, loading) {
    button.disabled = loading;
    button.classList.toggle("is-loading", loading);
    button.setAttribute("aria-busy", String(loading));
  }

  function createElement(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function toast(message, type = "success") {
    const node = createElement("div", `toast ${type}`, message);
    dom.toastRegion.appendChild(node);
    const remove = () => {
      node.classList.add("is-leaving");
      window.setTimeout(() => node.remove(), 200);
    };
    window.setTimeout(remove, 3800);
  }
})();
