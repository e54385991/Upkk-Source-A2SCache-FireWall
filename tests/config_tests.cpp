#include "cidr.hpp"
#include "config.hpp"

#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>

static_assert(sizeof(filter_config) == 208, "filter_config ABI changed unexpectedly");
static_assert(sizeof(filter_client_key) == 12, "client tuple ABI changed unexpectedly");
static_assert(sizeof(filter_cache_value) == 1416, "cache value ABI changed unexpectedly");
static_assert(sizeof(filter_forward_rule_key) == 8, "forward rule key ABI changed unexpectedly");
static_assert(sizeof(filter_forward_conn_key) == 16, "forward connection key ABI changed unexpectedly");
static_assert(sizeof(filter_capture_event) == 168, "capture event ABI changed unexpectedly");
static_assert(sizeof(filter_dpi_rule) == 108, "DPI rule ABI changed unexpectedly");
static_assert(sizeof(filter_qconnect_allow_value) == 8, "QConnect allow ABI changed unexpectedly");
static_assert(sizeof(filter_overview_value) == 40, "overview ABI changed unexpectedly");

namespace {

void expect(bool condition, const std::string &message)
{
    if (!condition)
        throw std::runtime_error(message);
}

void expect_invalid(const std::function<void()> &operation, const std::string &message)
{
    try {
        operation();
    } catch (const std::invalid_argument &) {
        return;
    }
    throw std::runtime_error(message);
}

nlohmann::json endpoint(const std::string &frontend = "203.0.113.10",
                        std::uint16_t port = 27015)
{
    return {
        {"frontend_ip", frontend}, {"frontend_port", port},
        {"probe_mode", "forwarder"}, {"probe_ip", "127.0.0.1"},
        {"probe_port", 27015}, {"cache_info", true},
        {"cache_player", true}, {"cache_rules", true},
    };
}

} // namespace

int main()
{
    using namespace linux_filter;

    std::string error;
    const auto cidr = parse_ipv4_cidr("192.168.7.99/24", error);
    expect(cidr.has_value(), "CIDR should parse");
    expect(cidr->canonical == "192.168.7.0/24", "CIDR should be normalized");
    expect(!parse_ipv4_cidr("2001:db8::1/128", error).has_value(), "IPv6 is out of scope");

    const auto defaults = default_config();
    expect(defaults.adaptive_protection.enabled, "adaptive protection defaults on");
    expect(defaults.qconnect_allow_hours == 6, "QConnect allow defaults to six hours");
    expect(defaults.qconnect_game_mode == "cs2", "QConnect defaults to CS2 packet matching");
    expect(defaults.qconnect_delay_min_ms == 1 && defaults.qconnect_delay_max_ms == 5000,
           "legacy QConnect delay bounds default");
    expect(!defaults.qconnect_default_deny, "QConnect default deny defaults off");
    expect(defaults.overview_stats_enabled, "overview statistics default on");
    expect(defaults.adaptive_protection.a2s_pps == 3500, "adaptive A2S default");
    expect(defaults.adaptive_protection.qconnect_pps == 1000, "adaptive QConnect default");
    expect(defaults.adaptive_protection.baseline_violation_pps == 10000, "adaptive violation default");
    expect(defaults.adaptive_protection.hold_seconds == 600, "adaptive hold default");
    expect(defaults.query_cache.info_interval_ms == 1000 &&
           defaults.query_cache.info_hard_ttl_ms == 5000, "INFO timing defaults");
    expect(defaults.query_cache.player_interval_ms == 1000 &&
           defaults.query_cache.player_hard_ttl_ms == 3000, "PLAYER timing defaults");
    expect(defaults.query_cache.rules_interval_ms == 10000 &&
           defaults.query_cache.rules_hard_ttl_ms == 60000, "RULES timing defaults");
    expect(defaults.query_cache.challenge_required, "cache challenge defaults on");
    expect(!defaults.query_cache.active_probe_enabled, "active probe defaults off");
    expect(!defaults.query_cache.cache_only, "cache-only defaults off");
    expect(!defaults.packet_capture.enabled && defaults.packet_capture.port == 27015,
           "packet capture defaults off on the game port");
    expect(defaults.query_cache.max_concurrent_probes == 64, "probe concurrency default");
    expect(defaults.query_cache.global_reply_bytes_per_sec == 32ULL * 1024ULL * 1024ULL,
           "global reply budget default");
    expect(defaults.query_cache.source_reply_bytes_per_sec == 1024ULL * 1024ULL,
           "source reply budget default");
    expect(!defaults.port_forwarding.enabled, "forwarding defaults off");
    expect(defaults.port_forwarding.allocation_attempts == 8, "forward allocation default");

    auto config = defaults;
    config.interface_name = "ens3";
    config.rate_calculation_mode = "per_port";
    config.enabled = true;
    config.port_min = 27015;
    config.port_max = 27020;
    config.whitelist = {"10.2.3.4/8", "10.0.0.0/8"};
    config.query_cache.enabled = true;
    config.query_cache.cache_only = true;
    config.query_cache.active_probe_enabled = true;
    config.query_cache.endpoints.push_back({
        "203.0.113.10", 27015, "forwarder", "127.0.0.1", 27015, true, true, true
    });
    config.query_cache.endpoints.front().player_count_adjustment.enabled = true;
    config.query_cache.endpoints.front().player_count_adjustment.minimum_enabled = true;
    config.query_cache.endpoints.front().player_count_adjustment.minimum_players = 8;
    config.query_cache.endpoints.front().player_count_adjustment.maximum_enabled = true;
    config.query_cache.endpoints.front().player_count_adjustment.maximum_players = 64;
    config.query_cache.endpoints.front().player_count_adjustment.server_max_players_enabled = true;
    config.query_cache.endpoints.front().player_count_adjustment.server_max_players = 48;
    config.query_cache.endpoints.front().player_count_adjustment.tiers.push_back({10, 50});
    config.port_forwarding.enabled = true;
    config.port_forwarding.interfaces = {"ens4"};
    config.port_forwarding.rules.push_back({true, "udp", "203.0.113.10", 27015,
                                            "192.168.50.121", 27015});
    config.packet_capture = {true, 27015, 1500};
    config.qconnect_enabled = true;
    config.qconnect_default_deny = true;
    config.qconnect_allow_hours = 12;
    config.qconnect_game_mode = "csgo";
    config.qconnect_delay_min_ms = 10;
    config.qconnect_delay_max_ms = 4500;
    config.overview_stats_enabled = false;
    config.dpi_protection.enabled = true;
    config.dpi_protection.rules.push_back({true, "wildcard", "tcp", "contains", "gt", 20,
        "01 bb ?? 44", 10, 100, "ban", 300, 3, 5, 1000, 3600});
    config.dpi_protection.rules.front().port = 27016;
    config.port_rate_protection.enabled = true;
    config.port_rate_protection.rules.push_back({true, "game", {{27015, 27016}},
        2, 1000, "ban", 60});
    config.cs2_failsafe.enabled = true;
    config.cs2_failsafe.trust_mode_enabled = true;
    config.cs2_failsafe.udp_enter_pps = 100000;
    config.cs2_failsafe.udp_exit_pps = 20000;

    const auto round_trip = config_from_json(config_to_json(config, true), default_config());
    expect(round_trip.interface_name == "ens3", "interface should round-trip");
    expect(round_trip.rate_calculation_mode == "per_port", "rate scope should round-trip");
    expect(round_trip.whitelist.size() == 1, "duplicate CIDRs should be removed");
    expect(round_trip.query_cache.endpoints.size() == 1, "endpoint should round-trip");
    expect(round_trip.query_cache.active_probe_enabled, "active probe should round-trip");
    expect(round_trip.query_cache.cache_only, "cache-only should round-trip");
    expect(round_trip.query_cache.endpoints.front().probe_mode == "forwarder", "probe mode round-trip");
    expect(round_trip.port_forwarding.enabled && round_trip.port_forwarding.rules.size() == 1,
           "forwarding config should round-trip");
    expect(round_trip.port_forwarding.interfaces == std::vector<std::string>{"ens4"},
           "forwarding interfaces should round-trip");
    expect(round_trip.packet_capture.enabled && round_trip.packet_capture.max_events == 1500,
           "packet capture should round-trip");
    expect(round_trip.qconnect_default_deny && round_trip.qconnect_allow_hours == 12,
           "QConnect gate access should round-trip");
    expect(round_trip.qconnect_game_mode == "csgo" &&
           round_trip.qconnect_delay_min_ms == 10 && round_trip.qconnect_delay_max_ms == 4500,
           "QConnect mode and replay interval should round-trip");
    expect(!round_trip.overview_stats_enabled, "overview setting should round-trip");
    expect(round_trip.dpi_protection.enabled && round_trip.dpi_protection.rules.size() == 1 &&
           round_trip.dpi_protection.rules.front().pattern == "01 bb ?? 44" &&
           round_trip.dpi_protection.rules.front().port == 27016,
           "DPI rules should round-trip");
    expect(round_trip.port_rate_protection.enabled &&
           round_trip.port_rate_protection.rules.front().ports.front().to == 27016,
           "port rate rules should round-trip");
    expect(round_trip.cs2_failsafe.enabled && round_trip.cs2_failsafe.trust_mode_enabled &&
           round_trip.cs2_failsafe.udp_exit_pps == 20000,
           "CS2 failsafe should round-trip");
    expect(round_trip.query_cache.endpoints.front().player_count_adjustment.tiers.front().percent == 50,
           "player adjustment should round-trip");
    expect(round_trip.query_cache.endpoints.front().player_count_adjustment.maximum_enabled &&
           round_trip.query_cache.endpoints.front().player_count_adjustment.maximum_players == 64,
           "player maximum should round-trip");
    expect(round_trip.query_cache.endpoints.front().player_count_adjustment.server_max_players_enabled &&
           round_trip.query_cache.endpoints.front().player_count_adjustment.server_max_players == 48,
           "server MaxPlayers should round-trip");

    const auto migrated = config_from_json({
        {"schema_version", 1}, {"interface", "eth0"},
        {"port_min", 27015}, {"port_max", 27015},
        {"qconnect_window_ms", 4321}
    }, default_config());
    expect(!migrated.query_cache.enabled, "v1 migration keeps cache off");
    expect(migrated.qconnect_delay_max_ms == 4321, "v1 QConnect window migrates");

    expect_invalid([&] {
        config_from_json({{"schema_version", 4}}, default_config());
    }, "future schema must be rejected");
    expect_invalid([&] {
        config_from_json({{"rate_calculation_mode", "server_group"}}, default_config());
    }, "unknown rate scope must be rejected");
    expect_invalid([&] {
        config_from_json({{"port_min", 70000}}, default_config());
    }, "port narrowing overflow must be rejected");
    expect_invalid([&] {
        config_from_json({{"query_cache", {{"endpoints", {endpoint("example.com")}}}}}, config);
    }, "hostnames must be rejected");
    expect_invalid([&] {
        config_from_json({{"query_cache", {{"endpoints", {endpoint(), endpoint()}}}}}, config);
    }, "duplicate frontend tuples must be rejected");
    expect_invalid([&] {
        auto bad = endpoint();
        bad.erase("probe_ip");
        config_from_json({{"query_cache", {{"endpoints", {bad}}}}}, config);
    }, "endpoint required fields must not default silently");
    expect_invalid([&] {
        config_from_json({{"port_forwarding", {{"rules", {
            {{"protocol", "icmp"}, {"bind_ip", "203.0.113.10"}, {"bind_port", 80},
             {"backend_ip", "192.168.1.2"}, {"backend_port", 80}}}}}}}, config);
    }, "unsupported forward protocol must be rejected");
    expect_invalid([&] {
        auto duplicate_json = config_to_json(config, true);
        duplicate_json["port_forwarding"]["rules"].push_back(
            duplicate_json["port_forwarding"]["rules"].front());
        config_from_json(duplicate_json, default_config());
    }, "duplicate forward tuples must be rejected");
    expect_invalid([&] {
        auto outside = config_to_json(config, true);
        outside["port_forwarding"]["rules"][0]["bind_port"] = 30000;
        config_from_json(outside, default_config());
    }, "enabled UDP forwarding must remain inside firewall port range");
    expect_invalid([&] {
        auto overlapping = config_to_json(config, true);
        overlapping["port_rate_protection"]["rules"].push_back({
            {"enabled", true}, {"name", "overlap"},
            {"ports", {{{"from", 27016}, {"to", 27017}}}},
            {"window_seconds", 1}, {"max_packets", 10},
            {"action", "drop"}, {"ban_seconds", 0}});
        config_from_json(overlapping, default_config());
    }, "overlapping enabled port rate rules must be rejected");
    expect_invalid([&] {
        auto invalid_adjustment = config_to_json(config, true);
        auto &adjustment = invalid_adjustment["query_cache"]["endpoints"][0]
            ["player_count_adjustment"];
        adjustment["minimum_players"] = 65;
        adjustment["maximum_players"] = 64;
        config_from_json(invalid_adjustment, default_config());
    }, "player minimum must not exceed configured maximum");
    expect_invalid([&] {
        auto invalid_adjustment = config_to_json(config, true);
        auto &adjustment = invalid_adjustment["query_cache"]["endpoints"][0]
            ["player_count_adjustment"];
        adjustment["minimum_players"] = 49;
        adjustment["server_max_players"] = 48;
        config_from_json(invalid_adjustment, default_config());
    }, "player minimum must not exceed server MaxPlayers");

    const auto partial = config_from_json({
        {"query_cache", {{"probe_timeout_ms", 750}}}
    }, config);
    expect(partial.query_cache.probe_timeout_ms == 750, "nested partial update applies");
    expect(partial.query_cache.endpoints.size() == 1, "omitted endpoints are retained");
    const auto replaced = config_from_json({
        {"query_cache", {{"cache_only", false}, {"endpoints", nlohmann::json::array()}}}
    }, config);
    expect(replaced.query_cache.endpoints.empty(), "endpoint array replaces as a unit");

    auto bad_budget = config;
    bad_budget.query_cache.source_reply_bytes_per_sec =
        bad_budget.query_cache.global_reply_bytes_per_sec + 1;
    expect(!validate_config(bad_budget).empty(), "invalid reply budget rejected");
    auto probe_without_cache = config;
    probe_without_cache.query_cache.enabled = false;
    expect(!validate_config(probe_without_cache).empty(), "active probe requires cache");
    auto cache_only_without_cache = config;
    cache_only_without_cache.query_cache.enabled = false;
    cache_only_without_cache.query_cache.cache_only = true;
    expect(!validate_config(cache_only_without_cache).empty(), "cache-only requires cache");
    auto capture_without_engine = config;
    capture_without_engine.enabled = false;
    expect(!validate_config(capture_without_engine).empty(), "capture requires engine");
    auto default_deny_without_gate = config;
    default_deny_without_gate.qconnect_enabled = false;
    expect(!validate_config(default_deny_without_gate).empty(), "default deny requires QConnect gate");
    auto conflicting_udp_modes = config;
    conflicting_udp_modes.drop_all_udp = true;
    expect(!validate_config(conflicting_udp_modes).empty(), "unconditional and gated UDP deny conflict");
    auto invalid_allow_hours = config;
    invalid_allow_hours.qconnect_allow_hours = 0;
    expect(!validate_config(invalid_allow_hours).empty(), "QConnect allow duration must be nonzero");
    auto invalid_delays = config;
    invalid_delays.qconnect_delay_min_ms = invalid_delays.qconnect_delay_max_ms;
    expect(!validate_config(invalid_delays).empty(), "QConnect replay interval bounds must be ordered");
    auto invalid_game_mode = config;
    invalid_game_mode.qconnect_game_mode = "source1";
    expect(!validate_config(invalid_game_mode).empty(), "QConnect game mode must be explicit");
    std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> pattern {};
    std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> mask {};
    std::uint8_t pattern_length = 0;
    expect(compile_dpi_pattern("01 bb ?? 44", pattern, mask, pattern_length, error) &&
           pattern_length == 4 && pattern[1] == 0xbb && mask[2] == 0,
           "DPI wildcard pattern should compile");
    expect(!compile_dpi_pattern("01 xyz", pattern, mask, pattern_length, error),
           "invalid DPI hex should be rejected");
    auto missing_geoip = config;
    missing_geoip.geoip.enabled = true;
    missing_geoip.geoip.countries = {"CN"};
    missing_geoip.geoip.database_file = "/definitely/missing/Country.mmdb";
    expect(!validate_config(missing_geoip).empty(), "missing GeoIP2 database must reject enable");

    const auto bpf_config = to_bpf_config(round_trip);
    expect(bpf_config.version == FILTER_CONFIG_VERSION, "BPF ABI version should match");
    expect(bpf_config.rate_scope == FILTER_RATE_SCOPE_PER_PORT,
           "rate calculation scope reaches BPF");
    expect(bpf_config.generation == round_trip.generation, "generation should match");
    expect(bpf_config.adaptive_enabled == 1, "adaptive config reaches BPF");
    expect(bpf_config.query_cache_enabled == 1, "cache config reaches BPF");
    expect(bpf_config.cache_challenge_required == 1, "challenge config reaches BPF");
    expect(bpf_config.cache_only == 1, "cache-only config reaches BPF");
    expect(bpf_config.forwarding_enabled == 1 && bpf_config.forward_allocation_attempts == 8,
           "forwarding config reaches BPF");
    expect(bpf_config.capture_enabled == 1 && bpf_config.capture_port == 27015,
           "capture config reaches BPF");
    expect(bpf_config.qconnect_flood_pps == 70, "QConnect flood config reaches BPF");
    expect(bpf_config.qconnect_default_deny == 1 &&
           bpf_config.qconnect_allow_seconds == 12U * 3600U,
           "QConnect access config reaches BPF");
    expect(bpf_config.qconnect_csgo_mode == 1 && bpf_config.qconnect_delay_min_ms == 10 &&
           bpf_config.qconnect_gate_window_ms == 4500,
           "QConnect parser mode and replay interval reach BPF");
    expect(bpf_config.overview_stats_enabled == 0, "overview config reaches BPF");
    expect(bpf_config.dpi_enabled == 1 && bpf_config.dpi_rule_count == 1,
           "DPI config reaches BPF");
    expect(bpf_config.port_rate_enabled == 1 && bpf_config.failsafe_enabled == 1 &&
           bpf_config.trust_mode_enabled == 1 && bpf_config.failsafe_udp_enter_pps == 100000,
           "port rate and failsafe config reach BPF");
    expect(bpf_config.has_whitelist == 1 && bpf_config.has_blacklist == 0,
           "ACL map flags should match");

    std::cout << "config tests passed\n";
    return 0;
}
