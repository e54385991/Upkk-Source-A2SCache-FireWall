#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "filter_shared.h"

namespace linux_filter {

struct AdaptiveProtectionConfig {
    bool enabled{true};
    std::uint32_t a2s_pps{3500};
    std::uint32_t qconnect_pps{1000};
    std::uint32_t baseline_violation_pps{10000};
    std::uint32_t hold_seconds{600};
    std::uint32_t a2s_per_ip_pps{20};
    std::uint32_t qconnect_attempts{3};
};

struct QueryCacheEndpoint {
    struct PlayerOffsetTier {
        std::uint8_t threshold{0};
        std::int16_t percent{0};
    };

    struct PlayerCountAdjustment {
        bool enabled{false};
        bool minimum_enabled{false};
        std::uint8_t minimum_players{0};
        bool maximum_enabled{false};
        std::uint8_t maximum_players{64};
        bool server_max_players_enabled{false};
        std::uint8_t server_max_players{64};
        std::vector<PlayerOffsetTier> tiers;
    };

    std::string frontend_ip;
    std::uint16_t frontend_port{27015};
    std::string probe_mode{"forwarder"};
    std::string probe_ip;
    std::uint16_t probe_port{27015};
    bool cache_info{true};
    bool cache_player{true};
    bool cache_rules{true};
    PlayerCountAdjustment player_count_adjustment;

    QueryCacheEndpoint() = default;
    QueryCacheEndpoint(std::string frontend, std::uint16_t frontend_port_value,
                       std::string mode, std::string probe, std::uint16_t probe_port_value,
                       bool info, bool player, bool rules)
        : frontend_ip(std::move(frontend)), frontend_port(frontend_port_value),
          probe_mode(std::move(mode)), probe_ip(std::move(probe)),
          probe_port(probe_port_value), cache_info(info), cache_player(player),
          cache_rules(rules) {}
};

struct QueryCacheConfig {
    bool enabled{false};
    bool cache_only{false};
    bool active_probe_enabled{false};
    bool challenge_required{true};
    bool tx_enabled{true};
    std::uint32_t max_concurrent_probes{64};
    std::uint32_t info_interval_ms{1000};
    std::uint32_t info_hard_ttl_ms{5000};
    std::uint32_t player_interval_ms{1000};
    std::uint32_t player_hard_ttl_ms{3000};
    std::uint32_t rules_interval_ms{10000};
    std::uint32_t rules_hard_ttl_ms{60000};
    std::uint32_t probe_timeout_ms{500};
    std::uint64_t global_reply_bytes_per_sec{32ULL * 1024ULL * 1024ULL};
    std::uint64_t source_reply_bytes_per_sec{1ULL * 1024ULL * 1024ULL};
    std::vector<QueryCacheEndpoint> endpoints;
};

struct PacketCaptureConfig {
    bool enabled{false};
    std::uint16_t port{27015};
    std::uint32_t max_events{1000};
};

struct DpiRuleConfig {
    bool enabled{true};
    std::string name;
    std::string protocol{"udp"};
    std::string match_mode{"contains"};
    std::string length_op{"any"};
    std::uint16_t length_value{0};
    std::string pattern;
    std::uint32_t per_ip_pps{0};
    std::uint32_t global_pps{0};
    std::string action{"drop"};
    std::uint32_t ban_seconds{600};
    std::uint32_t gate_attempts{3};
    std::uint32_t gate_min_ms{1};
    std::uint32_t gate_max_ms{5000};
    std::uint32_t gate_allow_seconds{21600};
    std::uint16_t port{0};
};

struct PortRangeConfig {
    std::uint16_t from{27015};
    std::uint16_t to{27015};
};

struct PortRateRuleConfig {
    bool enabled{true};
    std::string name;
    std::vector<PortRangeConfig> ports;
    std::uint32_t window_seconds{1};
    std::uint32_t max_packets{1000};
    std::string action{"drop"};
    std::uint32_t ban_seconds{600};
};

struct PortRateProtectionConfig {
    bool enabled{false};
    std::vector<PortRateRuleConfig> rules;
};

struct Cs2FailsafeConfig {
    bool enabled{false};
    bool trust_mode_enabled{false};
    std::uint8_t normal_required_level{1};
    std::uint32_t trust_level1_ttl_seconds{600};
    std::uint32_t trust_level2_ttl_seconds{21600};
    std::uint32_t trust_level3_ttl_seconds{86400};
    std::uint32_t udp_enter_pps{0};
    std::uint32_t udp_exit_pps{0};
    std::uint32_t a2s_enter_pps{0};
    std::uint32_t a2s_exit_pps{0};
    std::uint32_t qconnect_enter_pps{0};
    std::uint32_t qconnect_exit_pps{0};
    std::uint32_t enter_seconds{2};
    std::uint32_t exit_seconds{30};
};

struct DpiProtectionConfig {
    bool enabled{false};
    std::vector<DpiRuleConfig> rules;
};

struct GeoIpConfig {
    bool enabled{false};
    std::string mode{"blacklist"};
    std::filesystem::path database_file{
        "/var/lib/linux-filter/geoip2/Country.mmdb"};
    std::vector<std::string> countries;
};

struct PortForwardRule {
    bool enabled{true};
    std::string protocol{"udp"};
    std::string bind_ip;
    std::uint16_t bind_port{27015};
    std::string backend_ip;
    std::uint16_t backend_port{27015};
    std::string dataplane{"tc_nat"};

    PortForwardRule() = default;
    PortForwardRule(bool enabled_value, std::string protocol_value,
                    std::string bind_ip_value, std::uint16_t bind_port_value,
                    std::string backend_ip_value, std::uint16_t backend_port_value,
                    std::string dataplane_value = "tc_nat")
        : enabled(enabled_value), protocol(std::move(protocol_value)),
          bind_ip(std::move(bind_ip_value)), bind_port(bind_port_value),
          backend_ip(std::move(backend_ip_value)), backend_port(backend_port_value),
          dataplane(std::move(dataplane_value)) {}
};

struct PortForwardingConfig {
    bool enabled{false};
    std::vector<std::string> interfaces;
    std::uint16_t source_port_min{40000};
    std::uint16_t source_port_max{60999};
    std::uint32_t allocation_attempts{8};
    std::uint32_t udp_timeout_seconds{120};
    std::uint32_t tcp_timeout_seconds{3600};
    std::vector<PortForwardRule> rules;
};

struct AppConfig {
    std::uint32_t generation{1};
    std::string interface_name{"eth0"};
    std::string xdp_mode{"auto"};
    std::string rate_calculation_mode{"per_endpoint"};

    std::uint16_t port_min{20000};
    std::uint16_t port_max{30000};

    bool enabled{false};
    bool drop_all_udp{false};
    bool whitelist_only{false};
    bool a2s_enabled{true};
    bool qconnect_enabled{false};
    std::string qconnect_game_mode{"cs2"};
    bool qconnect_default_deny{false};
    bool overview_stats_enabled{true};
    bool drop_ipv4_fragments{false};

    std::uint32_t a2s_global_pps{15000};
    std::uint32_t a2s_per_ip_pps{600};
    std::uint32_t a2s_ban_seconds{600};

    std::uint32_t qconnect_attempts{3};
    std::uint32_t qconnect_delay_min_ms{1};
    std::uint32_t qconnect_delay_max_ms{5000};
    std::uint32_t qconnect_flood_pps{70};
    std::uint32_t qconnect_flood_window_ms{10000};
    std::uint32_t qconnect_ban_seconds{1800};
    std::uint32_t qconnect_allow_hours{6};

    std::uint32_t max_packets_per_sec{2000};
    std::uint32_t max_bytes_per_sec{10U * 1024U * 1024U};
    std::uint32_t max_large_packets_per_sec{120};
    std::uint32_t large_packet_bytes{1265};
    std::uint32_t rate_ban_seconds{3600};

    AdaptiveProtectionConfig adaptive_protection;
    PortRateProtectionConfig port_rate_protection;
    Cs2FailsafeConfig cs2_failsafe;
    QueryCacheConfig query_cache;
    PacketCaptureConfig packet_capture;
    DpiProtectionConfig dpi_protection;
    GeoIpConfig geoip;
    PortForwardingConfig port_forwarding;
    std::vector<std::string> whitelist;
    std::vector<std::string> blacklist;
};

AppConfig default_config();
AppConfig load_config(const std::filesystem::path &path);
void save_config(const std::filesystem::path &path, const AppConfig &config);

nlohmann::json config_to_json(const AppConfig &config, bool include_lists = false);
AppConfig config_from_json(const nlohmann::json &json, const AppConfig &base);
std::vector<std::string> validate_config(const AppConfig &config);
struct filter_config to_bpf_config(const AppConfig &config);
bool compile_dpi_pattern(const std::string &text,
                         std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> &bytes,
                         std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> &mask,
                         std::uint8_t &length, std::string &error);

} // namespace linux_filter
