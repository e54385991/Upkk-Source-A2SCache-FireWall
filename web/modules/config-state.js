const ROOT_FIELDS = Object.freeze({
  protection: ["interface", "xdp_mode", "rate_calculation_mode", "port_min", "port_max", "enabled",
    "drop_all_udp", "whitelist_only", "overview_stats_enabled", "drop_ipv4_fragments",
    "max_packets_per_sec", "max_bytes_per_sec", "max_large_packets_per_sec",
    "large_packet_bytes", "rate_ban_seconds"],
  cs2: ["a2s_enabled", "a2s_global_pps", "a2s_per_ip_pps", "a2s_ban_seconds",
    "qconnect_enabled", "qconnect_game_mode", "qconnect_default_deny", "qconnect_attempts",
    "qconnect_delay_min_ms", "qconnect_delay_max_ms", "qconnect_flood_pps",
    "qconnect_flood_window_ms", "qconnect_ban_seconds", "qconnect_allow_hours"]
});

export function configPatchForPage(page, config) {
  if (page === "forwarding") return {port_forwarding: config.port_forwarding};
  if (page === "cache") return {query_cache: config.query_cache};
  if (page === "dpi") return {dpi_protection: config.dpi_protection, geoip: config.geoip};
  if (page === "cs2") {
    const patch = {adaptive_protection: config.adaptive_protection, cs2_failsafe: config.cs2_failsafe};
    ROOT_FIELDS.cs2.forEach((name) => { patch[name] = config[name]; });
    return patch;
  }
  const patch = {port_rate_protection: config.port_rate_protection};
  ROOT_FIELDS.protection.forEach((name) => { patch[name] = config[name]; });
  return patch;
}
