#include "config.hpp"

#include "cidr.hpp"
#include "geoip_database.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <limits>
#include <set>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <tuple>
#include <type_traits>

namespace linux_filter {
namespace {

template <typename T>
void read_integer(const nlohmann::json &json, const char *name, T &value)
{
    static_assert(std::is_integral_v<T> && std::is_unsigned_v<T>);
    if (!json.contains(name))
        return;
    const auto &entry = json.at(name);
    if (!entry.is_number_integer() && !entry.is_number_unsigned())
        throw std::invalid_argument(std::string(name) + " 必须是非负整数");
    std::uint64_t number;
    if (entry.is_number_unsigned()) {
        number = entry.get<std::uint64_t>();
    } else {
        const auto signed_number = entry.get<std::int64_t>();
        if (signed_number < 0)
            throw std::invalid_argument(std::string(name) + " 超出允许范围");
        number = static_cast<std::uint64_t>(signed_number);
    }
    if (number > std::numeric_limits<T>::max())
        throw std::invalid_argument(std::string(name) + " 超出允许范围");
    value = static_cast<T>(number);
}

template <typename T>
void read_signed_integer(const nlohmann::json &json, const char *name, T &value)
{
    static_assert(std::is_integral_v<T> && std::is_signed_v<T>);
    if (!json.contains(name))
        return;
    const auto &entry = json.at(name);
    if (!entry.is_number_integer())
        throw std::invalid_argument(std::string(name) + " 必须是整数");
    const auto number = entry.get<std::int64_t>();
    if (number < std::numeric_limits<T>::min() || number > std::numeric_limits<T>::max())
        throw std::invalid_argument(std::string(name) + " 超出允许范围");
    value = static_cast<T>(number);
}

void read_bool(const nlohmann::json &json, const char *name, bool &value)
{
    if (!json.contains(name))
        return;
    if (!json.at(name).is_boolean())
        throw std::invalid_argument(std::string(name) + " 必须是布尔值");
    value = json.at(name).get<bool>();
}

void read_string(const nlohmann::json &json, const char *name, std::string &value)
{
    if (!json.contains(name))
        return;
    if (!json.at(name).is_string())
        throw std::invalid_argument(std::string(name) + " 必须是字符串");
    value = json.at(name).get<std::string>();
}

void normalize_list(std::vector<std::string> &items)
{
    std::vector<std::string> normalized;
    normalized.reserve(items.size());
    for (const auto &item : items) {
        std::string error;
        auto parsed = parse_ipv4_cidr(item, error);
        if (!parsed)
            throw std::invalid_argument(error);
        normalized.push_back(parsed->canonical);
    }
    std::sort(normalized.begin(), normalized.end());
    normalized.erase(std::unique(normalized.begin(), normalized.end()), normalized.end());
    items = std::move(normalized);
}

bool valid_unicast_ipv4(const std::string &text)
{
    in_addr address {};
    if (inet_pton(AF_INET, text.c_str(), &address) != 1)
        return false;
    const std::uint32_t host = ntohl(address.s_addr);
    const std::uint8_t first = static_cast<std::uint8_t>(host >> 24);
    return host != 0 && host != 0xffffffffU && first != 0 && first < 224;
}

nlohmann::json endpoint_to_json(const QueryCacheEndpoint &endpoint)
{
    nlohmann::json tiers = nlohmann::json::array();
    for (const auto &tier : endpoint.player_count_adjustment.tiers)
        tiers.push_back({{"threshold", tier.threshold}, {"percent", tier.percent}});
    return {
        {"frontend_ip", endpoint.frontend_ip},
        {"frontend_port", endpoint.frontend_port},
        {"probe_mode", endpoint.probe_mode},
        {"probe_ip", endpoint.probe_ip},
        {"probe_port", endpoint.probe_port},
        {"cache_info", endpoint.cache_info},
        {"cache_player", endpoint.cache_player},
        {"cache_rules", endpoint.cache_rules},
        {"player_count_adjustment", {
            {"enabled", endpoint.player_count_adjustment.enabled},
            {"minimum_enabled", endpoint.player_count_adjustment.minimum_enabled},
            {"minimum_players", endpoint.player_count_adjustment.minimum_players},
            {"maximum_enabled", endpoint.player_count_adjustment.maximum_enabled},
            {"maximum_players", endpoint.player_count_adjustment.maximum_players},
            {"server_max_players_enabled", endpoint.player_count_adjustment.server_max_players_enabled},
            {"server_max_players", endpoint.player_count_adjustment.server_max_players},
            {"tiers", std::move(tiers)},
        }},
    };
}

QueryCacheEndpoint endpoint_from_json(const nlohmann::json &json)
{
    if (!json.is_object())
        throw std::invalid_argument("query_cache.endpoints 的每一项必须是对象");
    QueryCacheEndpoint endpoint;
    const char *required[] = {"frontend_ip", "frontend_port", "probe_mode", "probe_ip", "probe_port"};
    for (const char *name : required) {
        if (!json.contains(name))
            throw std::invalid_argument(std::string("query_cache endpoint 缺少字段: ") + name);
    }
    read_string(json, "frontend_ip", endpoint.frontend_ip);
    read_integer(json, "frontend_port", endpoint.frontend_port);
    read_string(json, "probe_mode", endpoint.probe_mode);
    read_string(json, "probe_ip", endpoint.probe_ip);
    read_integer(json, "probe_port", endpoint.probe_port);
    read_bool(json, "cache_info", endpoint.cache_info);
    read_bool(json, "cache_player", endpoint.cache_player);
    read_bool(json, "cache_rules", endpoint.cache_rules);
    if (json.contains("player_count_adjustment")) {
        const auto &adjustment = json.at("player_count_adjustment");
        if (!adjustment.is_object())
            throw std::invalid_argument("player_count_adjustment 必须是对象");
        read_bool(adjustment, "enabled", endpoint.player_count_adjustment.enabled);
        read_bool(adjustment, "minimum_enabled", endpoint.player_count_adjustment.minimum_enabled);
        read_integer(adjustment, "minimum_players", endpoint.player_count_adjustment.minimum_players);
        read_bool(adjustment, "maximum_enabled", endpoint.player_count_adjustment.maximum_enabled);
        read_integer(adjustment, "maximum_players", endpoint.player_count_adjustment.maximum_players);
        read_bool(adjustment, "server_max_players_enabled",
                  endpoint.player_count_adjustment.server_max_players_enabled);
        read_integer(adjustment, "server_max_players",
                     endpoint.player_count_adjustment.server_max_players);
        if (adjustment.contains("tiers")) {
            if (!adjustment.at("tiers").is_array())
                throw std::invalid_argument("player_count_adjustment.tiers 必须是数组");
            endpoint.player_count_adjustment.tiers.clear();
            for (const auto &entry : adjustment.at("tiers")) {
                if (!entry.is_object())
                    throw std::invalid_argument("玩家人数偏移档必须是对象");
                QueryCacheEndpoint::PlayerOffsetTier tier;
                read_integer(entry, "threshold", tier.threshold);
                read_signed_integer(entry, "percent", tier.percent);
                endpoint.player_count_adjustment.tiers.push_back(tier);
            }
        }
    }
    return endpoint;
}

void read_adaptive(const nlohmann::json &json, AdaptiveProtectionConfig &config)
{
    if (!json.is_object())
        throw std::invalid_argument("adaptive_protection 必须是对象");
    read_bool(json, "enabled", config.enabled);
    read_integer(json, "a2s_pps", config.a2s_pps);
    read_integer(json, "qconnect_pps", config.qconnect_pps);
    read_integer(json, "baseline_violation_pps", config.baseline_violation_pps);
    read_integer(json, "hold_seconds", config.hold_seconds);
    read_integer(json, "a2s_per_ip_pps", config.a2s_per_ip_pps);
    read_integer(json, "qconnect_attempts", config.qconnect_attempts);
}

void read_packet_capture(const nlohmann::json &json, PacketCaptureConfig &config)
{
    if (!json.is_object())
        throw std::invalid_argument("packet_capture 必须是对象");
    read_bool(json, "enabled", config.enabled);
    read_integer(json, "port", config.port);
    read_integer(json, "max_events", config.max_events);
}

void read_query_cache(const nlohmann::json &json, QueryCacheConfig &config)
{
    if (!json.is_object())
        throw std::invalid_argument("query_cache 必须是对象");
    read_bool(json, "enabled", config.enabled);
    read_bool(json, "cache_only", config.cache_only);
    read_bool(json, "active_probe_enabled", config.active_probe_enabled);
    read_bool(json, "challenge_required", config.challenge_required);
    read_bool(json, "tx_enabled", config.tx_enabled);
    read_integer(json, "max_concurrent_probes", config.max_concurrent_probes);
    read_integer(json, "info_interval_ms", config.info_interval_ms);
    read_integer(json, "info_hard_ttl_ms", config.info_hard_ttl_ms);
    read_integer(json, "player_interval_ms", config.player_interval_ms);
    read_integer(json, "player_hard_ttl_ms", config.player_hard_ttl_ms);
    read_integer(json, "rules_interval_ms", config.rules_interval_ms);
    read_integer(json, "rules_hard_ttl_ms", config.rules_hard_ttl_ms);
    read_integer(json, "probe_timeout_ms", config.probe_timeout_ms);
    read_integer(json, "global_reply_bytes_per_sec", config.global_reply_bytes_per_sec);
    read_integer(json, "source_reply_bytes_per_sec", config.source_reply_bytes_per_sec);
    if (json.contains("endpoints")) {
        if (!json.at("endpoints").is_array())
            throw std::invalid_argument("query_cache.endpoints 必须是数组");
        std::vector<QueryCacheEndpoint> endpoints;
        endpoints.reserve(json.at("endpoints").size());
        for (const auto &entry : json.at("endpoints"))
            endpoints.push_back(endpoint_from_json(entry));
        config.endpoints = std::move(endpoints);
    }
}

nlohmann::json forward_rule_to_json(const PortForwardRule &rule)
{
    return {{"enabled", rule.enabled}, {"protocol", rule.protocol},
            {"dataplane", rule.dataplane},
            {"bind_ip", rule.bind_ip}, {"bind_port", rule.bind_port},
            {"backend_ip", rule.backend_ip}, {"backend_port", rule.backend_port}};
}

PortForwardRule forward_rule_from_json(const nlohmann::json &json)
{
    if (!json.is_object())
        throw std::invalid_argument("port_forwarding.rules 的每一项必须是对象");
    PortForwardRule rule;
    if (!json.contains("dataplane"))
        rule.dataplane = "xdp_route";
    const char *required[] = {"protocol", "bind_ip", "bind_port", "backend_ip", "backend_port"};
    for (const char *name : required) {
        if (!json.contains(name))
            throw std::invalid_argument(std::string("端口转发规则缺少字段: ") + name);
    }
    read_bool(json, "enabled", rule.enabled);
    read_string(json, "protocol", rule.protocol);
    read_string(json, "dataplane", rule.dataplane);
    read_string(json, "bind_ip", rule.bind_ip);
    read_integer(json, "bind_port", rule.bind_port);
    read_string(json, "backend_ip", rule.backend_ip);
    read_integer(json, "backend_port", rule.backend_port);
    return rule;
}

void read_port_forwarding(const nlohmann::json &json, PortForwardingConfig &config)
{
    if (!json.is_object())
        throw std::invalid_argument("port_forwarding 必须是对象");
    read_bool(json, "enabled", config.enabled);
    read_integer(json, "source_port_min", config.source_port_min);
    read_integer(json, "source_port_max", config.source_port_max);
    read_integer(json, "allocation_attempts", config.allocation_attempts);
    read_integer(json, "udp_timeout_seconds", config.udp_timeout_seconds);
    read_integer(json, "tcp_timeout_seconds", config.tcp_timeout_seconds);
    if (json.contains("interfaces")) {
        if (!json.at("interfaces").is_array())
            throw std::invalid_argument("port_forwarding.interfaces 必须是数组");
        config.interfaces = json.at("interfaces").get<std::vector<std::string>>();
    }
    if (json.contains("rules")) {
        if (!json.at("rules").is_array())
            throw std::invalid_argument("port_forwarding.rules 必须是数组");
        config.rules.clear();
        for (const auto &entry : json.at("rules"))
            config.rules.push_back(forward_rule_from_json(entry));
    }
}

DpiRuleConfig dpi_rule_from_json(const nlohmann::json &json)
{
    if (!json.is_object())
        throw std::invalid_argument("dpi_protection.rules 的每一项必须是对象");
    DpiRuleConfig rule;
    read_bool(json, "enabled", rule.enabled);
    read_string(json, "name", rule.name);
    read_string(json, "protocol", rule.protocol);
    read_string(json, "match_mode", rule.match_mode);
    read_string(json, "length_op", rule.length_op);
    read_integer(json, "length_value", rule.length_value);
    read_integer(json, "port", rule.port);
    read_string(json, "pattern", rule.pattern);
    read_integer(json, "per_ip_pps", rule.per_ip_pps);
    read_integer(json, "global_pps", rule.global_pps);
    read_string(json, "action", rule.action);
    read_integer(json, "ban_seconds", rule.ban_seconds);
    read_integer(json, "gate_attempts", rule.gate_attempts);
    read_integer(json, "gate_min_ms", rule.gate_min_ms);
    read_integer(json, "gate_max_ms", rule.gate_max_ms);
    read_integer(json, "gate_allow_seconds", rule.gate_allow_seconds);
    return rule;
}

nlohmann::json dpi_rule_to_json(const DpiRuleConfig &rule)
{
    return {{"enabled", rule.enabled}, {"name", rule.name},
            {"protocol", rule.protocol}, {"match_mode", rule.match_mode},
            {"length_op", rule.length_op}, {"length_value", rule.length_value},
            {"port", rule.port},
            {"pattern", rule.pattern}, {"per_ip_pps", rule.per_ip_pps},
            {"global_pps", rule.global_pps}, {"action", rule.action},
            {"ban_seconds", rule.ban_seconds}, {"gate_attempts", rule.gate_attempts},
            {"gate_min_ms", rule.gate_min_ms}, {"gate_max_ms", rule.gate_max_ms},
            {"gate_allow_seconds", rule.gate_allow_seconds}};
}

void read_dpi_protection(const nlohmann::json &json, DpiProtectionConfig &config)
{
    if (!json.is_object())
        throw std::invalid_argument("dpi_protection 必须是对象");
    read_bool(json, "enabled", config.enabled);
    if (json.contains("rules")) {
        if (!json.at("rules").is_array())
            throw std::invalid_argument("dpi_protection.rules 必须是数组");
        config.rules.clear();
        for (const auto &entry : json.at("rules"))
            config.rules.push_back(dpi_rule_from_json(entry));
    }
}

nlohmann::json port_range_to_json(const PortRangeConfig &range)
{
    return {{"from", range.from}, {"to", range.to}};
}

PortRangeConfig port_range_from_json(const nlohmann::json &json)
{
    if (!json.is_object())
        throw std::invalid_argument("端口范围必须是对象");
    PortRangeConfig range;
    read_integer(json, "from", range.from);
    read_integer(json, "to", range.to);
    return range;
}

nlohmann::json port_rate_rule_to_json(const PortRateRuleConfig &rule)
{
    nlohmann::json ports = nlohmann::json::array();
    for (const auto &range : rule.ports)
        ports.push_back(port_range_to_json(range));
    return {{"enabled", rule.enabled}, {"name", rule.name}, {"ports", std::move(ports)},
            {"window_seconds", rule.window_seconds}, {"max_packets", rule.max_packets},
            {"action", rule.action}, {"ban_seconds", rule.ban_seconds}};
}

PortRateRuleConfig port_rate_rule_from_json(const nlohmann::json &json)
{
    if (!json.is_object())
        throw std::invalid_argument("port_rate_protection.rules 的每一项必须是对象");
    PortRateRuleConfig rule;
    read_bool(json, "enabled", rule.enabled);
    read_string(json, "name", rule.name);
    read_integer(json, "window_seconds", rule.window_seconds);
    read_integer(json, "max_packets", rule.max_packets);
    read_string(json, "action", rule.action);
    read_integer(json, "ban_seconds", rule.ban_seconds);
    if (!json.contains("ports") || !json.at("ports").is_array())
        throw std::invalid_argument("端口速率规则必须包含 ports 数组");
    for (const auto &entry : json.at("ports"))
        rule.ports.push_back(port_range_from_json(entry));
    return rule;
}

void read_port_rate_protection(const nlohmann::json &json, PortRateProtectionConfig &config)
{
    if (!json.is_object())
        throw std::invalid_argument("port_rate_protection 必须是对象");
    read_bool(json, "enabled", config.enabled);
    if (json.contains("rules")) {
        if (!json.at("rules").is_array())
            throw std::invalid_argument("port_rate_protection.rules 必须是数组");
        config.rules.clear();
        for (const auto &entry : json.at("rules"))
            config.rules.push_back(port_rate_rule_from_json(entry));
    }
}

void read_cs2_failsafe(const nlohmann::json &json, Cs2FailsafeConfig &config)
{
    if (!json.is_object())
        throw std::invalid_argument("cs2_failsafe 必须是对象");
    read_bool(json, "enabled", config.enabled);
    read_bool(json, "trust_mode_enabled", config.trust_mode_enabled);
    read_integer(json, "normal_required_level", config.normal_required_level);
    read_integer(json, "trust_level1_ttl_seconds", config.trust_level1_ttl_seconds);
    read_integer(json, "trust_level2_ttl_seconds", config.trust_level2_ttl_seconds);
    read_integer(json, "trust_level3_ttl_seconds", config.trust_level3_ttl_seconds);
    read_integer(json, "udp_enter_pps", config.udp_enter_pps);
    read_integer(json, "udp_exit_pps", config.udp_exit_pps);
    read_integer(json, "a2s_enter_pps", config.a2s_enter_pps);
    read_integer(json, "a2s_exit_pps", config.a2s_exit_pps);
    read_integer(json, "qconnect_enter_pps", config.qconnect_enter_pps);
    read_integer(json, "qconnect_exit_pps", config.qconnect_exit_pps);
    read_integer(json, "enter_seconds", config.enter_seconds);
    read_integer(json, "exit_seconds", config.exit_seconds);
}

void read_geoip(const nlohmann::json &json, GeoIpConfig &config)
{
    if (!json.is_object())
        throw std::invalid_argument("geoip 必须是对象");
    read_bool(json, "enabled", config.enabled);
    read_string(json, "mode", config.mode);
    std::string database = config.database_file.string();
    read_string(json, "database_file", database);
    config.database_file = database;
    if (json.contains("countries")) {
        if (!json.at("countries").is_array())
            throw std::invalid_argument("geoip.countries 必须是数组");
        config.countries = json.at("countries").get<std::vector<std::string>>();
        for (auto &country : config.countries)
            std::transform(country.begin(), country.end(), country.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
        std::sort(config.countries.begin(), config.countries.end());
        config.countries.erase(std::unique(config.countries.begin(), config.countries.end()),
                               config.countries.end());
    }
}

} // namespace

AppConfig default_config()
{
    return {};
}

bool compile_dpi_pattern(const std::string &text,
                         std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> &bytes,
                         std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> &mask,
                         std::uint8_t &length, std::string &error)
{
    bytes.fill(0);
    mask.fill(0);
    length = 0;
    error.clear();
    std::string normalized = text;
    std::replace(normalized.begin(), normalized.end(), ',', ' ');
    std::istringstream input(normalized);
    std::string token;
    while (input >> token) {
        if (length >= FILTER_DPI_PATTERN_MAX) {
            error = "DPI 报文模式最多 32 字节";
            return false;
        }
        if (token == "??") {
            ++length;
            continue;
        }
        if (token.size() != 2 || !std::isxdigit(static_cast<unsigned char>(token[0])) ||
            !std::isxdigit(static_cast<unsigned char>(token[1]))) {
            error = "DPI 报文模式必须使用空格分隔的两位十六进制字节或 ??";
            return false;
        }
        try {
            bytes[length] = static_cast<std::uint8_t>(std::stoul(token, nullptr, 16));
        } catch (...) {
            error = "DPI 报文模式包含无效十六进制字节";
            return false;
        }
        mask[length] = 0xff;
        ++length;
    }
    return true;
}

nlohmann::json config_to_json(const AppConfig &config, bool include_lists)
{
    nlohmann::json endpoints = nlohmann::json::array();
    for (const auto &endpoint : config.query_cache.endpoints)
        endpoints.push_back(endpoint_to_json(endpoint));
    nlohmann::json forward_rules = nlohmann::json::array();
    for (const auto &rule : config.port_forwarding.rules)
        forward_rules.push_back(forward_rule_to_json(rule));
    nlohmann::json dpi_rules = nlohmann::json::array();
    for (const auto &rule : config.dpi_protection.rules)
        dpi_rules.push_back(dpi_rule_to_json(rule));
    nlohmann::json port_rate_rules = nlohmann::json::array();
    for (const auto &rule : config.port_rate_protection.rules)
        port_rate_rules.push_back(port_rate_rule_to_json(rule));

    nlohmann::json json = {
        {"schema_version", 3},
        {"generation", config.generation},
        {"interface", config.interface_name},
        {"xdp_mode", config.xdp_mode},
        {"rate_calculation_mode", config.rate_calculation_mode},
        {"port_min", config.port_min},
        {"port_max", config.port_max},
        {"enabled", config.enabled},
        {"drop_all_udp", config.drop_all_udp},
        {"whitelist_only", config.whitelist_only},
        {"a2s_enabled", config.a2s_enabled},
        {"qconnect_enabled", config.qconnect_enabled},
        {"qconnect_game_mode", config.qconnect_game_mode},
        {"qconnect_default_deny", config.qconnect_default_deny},
        {"overview_stats_enabled", config.overview_stats_enabled},
        {"drop_ipv4_fragments", config.drop_ipv4_fragments},
        {"a2s_global_pps", config.a2s_global_pps},
        {"a2s_per_ip_pps", config.a2s_per_ip_pps},
        {"a2s_ban_seconds", config.a2s_ban_seconds},
        {"qconnect_attempts", config.qconnect_attempts},
        {"qconnect_delay_min_ms", config.qconnect_delay_min_ms},
        {"qconnect_delay_max_ms", config.qconnect_delay_max_ms},
        {"qconnect_flood_pps", config.qconnect_flood_pps},
        {"qconnect_flood_window_ms", config.qconnect_flood_window_ms},
        {"qconnect_ban_seconds", config.qconnect_ban_seconds},
        {"qconnect_allow_hours", config.qconnect_allow_hours},
        {"max_packets_per_sec", config.max_packets_per_sec},
        {"max_bytes_per_sec", config.max_bytes_per_sec},
        {"max_large_packets_per_sec", config.max_large_packets_per_sec},
        {"large_packet_bytes", config.large_packet_bytes},
        {"rate_ban_seconds", config.rate_ban_seconds},
        {"adaptive_protection", {
            {"enabled", config.adaptive_protection.enabled},
            {"a2s_pps", config.adaptive_protection.a2s_pps},
            {"qconnect_pps", config.adaptive_protection.qconnect_pps},
            {"baseline_violation_pps", config.adaptive_protection.baseline_violation_pps},
            {"hold_seconds", config.adaptive_protection.hold_seconds},
            {"a2s_per_ip_pps", config.adaptive_protection.a2s_per_ip_pps},
            {"qconnect_attempts", config.adaptive_protection.qconnect_attempts},
        }},
        {"port_rate_protection", {
            {"enabled", config.port_rate_protection.enabled},
            {"rules", std::move(port_rate_rules)},
        }},
        {"cs2_failsafe", {
            {"enabled", config.cs2_failsafe.enabled},
            {"trust_mode_enabled", config.cs2_failsafe.trust_mode_enabled},
            {"normal_required_level", config.cs2_failsafe.normal_required_level},
            {"trust_level1_ttl_seconds", config.cs2_failsafe.trust_level1_ttl_seconds},
            {"trust_level2_ttl_seconds", config.cs2_failsafe.trust_level2_ttl_seconds},
            {"trust_level3_ttl_seconds", config.cs2_failsafe.trust_level3_ttl_seconds},
            {"udp_enter_pps", config.cs2_failsafe.udp_enter_pps},
            {"udp_exit_pps", config.cs2_failsafe.udp_exit_pps},
            {"a2s_enter_pps", config.cs2_failsafe.a2s_enter_pps},
            {"a2s_exit_pps", config.cs2_failsafe.a2s_exit_pps},
            {"qconnect_enter_pps", config.cs2_failsafe.qconnect_enter_pps},
            {"qconnect_exit_pps", config.cs2_failsafe.qconnect_exit_pps},
            {"enter_seconds", config.cs2_failsafe.enter_seconds},
            {"exit_seconds", config.cs2_failsafe.exit_seconds},
        }},
        {"query_cache", {
            {"enabled", config.query_cache.enabled},
            {"cache_only", config.query_cache.cache_only},
            {"active_probe_enabled", config.query_cache.active_probe_enabled},
            {"challenge_required", config.query_cache.challenge_required},
            {"tx_enabled", config.query_cache.tx_enabled},
            {"max_concurrent_probes", config.query_cache.max_concurrent_probes},
            {"info_interval_ms", config.query_cache.info_interval_ms},
            {"info_hard_ttl_ms", config.query_cache.info_hard_ttl_ms},
            {"player_interval_ms", config.query_cache.player_interval_ms},
            {"player_hard_ttl_ms", config.query_cache.player_hard_ttl_ms},
            {"rules_interval_ms", config.query_cache.rules_interval_ms},
            {"rules_hard_ttl_ms", config.query_cache.rules_hard_ttl_ms},
            {"probe_timeout_ms", config.query_cache.probe_timeout_ms},
            {"global_reply_bytes_per_sec", config.query_cache.global_reply_bytes_per_sec},
            {"source_reply_bytes_per_sec", config.query_cache.source_reply_bytes_per_sec},
            {"endpoints", std::move(endpoints)},
        }},
        {"packet_capture", {
            {"enabled", config.packet_capture.enabled},
            {"port", config.packet_capture.port},
            {"max_events", config.packet_capture.max_events},
        }},
        {"dpi_protection", {
            {"enabled", config.dpi_protection.enabled},
            {"rules", std::move(dpi_rules)},
        }},
        {"geoip", {
            {"enabled", config.geoip.enabled},
            {"mode", config.geoip.mode},
            {"database_file", config.geoip.database_file.string()},
            {"countries", config.geoip.countries},
        }},
        {"port_forwarding", {
            {"enabled", config.port_forwarding.enabled},
            {"interfaces", config.port_forwarding.interfaces},
            {"source_port_min", config.port_forwarding.source_port_min},
            {"source_port_max", config.port_forwarding.source_port_max},
            {"allocation_attempts", config.port_forwarding.allocation_attempts},
            {"udp_timeout_seconds", config.port_forwarding.udp_timeout_seconds},
            {"tcp_timeout_seconds", config.port_forwarding.tcp_timeout_seconds},
            {"rules", std::move(forward_rules)},
        }},
    };
    if (include_lists) {
        json["whitelist"] = config.whitelist;
        json["blacklist"] = config.blacklist;
    }
    return json;
}

AppConfig config_from_json(const nlohmann::json &json, const AppConfig &base)
{
    if (!json.is_object())
        throw std::invalid_argument("配置根节点必须是对象");
    AppConfig config = base;
    int schema_version = 3;
    const bool explicit_schema = json.contains("schema_version");
    if (explicit_schema) {
        if (!json.at("schema_version").is_number_integer())
            throw std::invalid_argument("schema_version 必须是整数");
        schema_version = json.at("schema_version").get<int>();
        if (schema_version < 1 || schema_version > 3)
            throw std::invalid_argument("不支持的 schema_version: " + std::to_string(schema_version));
    }

    read_integer(json, "generation", config.generation);
    read_string(json, "interface", config.interface_name);
    read_string(json, "xdp_mode", config.xdp_mode);
    read_string(json, "rate_calculation_mode", config.rate_calculation_mode);
    read_integer(json, "port_min", config.port_min);
    read_integer(json, "port_max", config.port_max);
    read_bool(json, "enabled", config.enabled);
    read_bool(json, "drop_all_udp", config.drop_all_udp);
    read_bool(json, "whitelist_only", config.whitelist_only);
    read_bool(json, "a2s_enabled", config.a2s_enabled);
    read_bool(json, "qconnect_enabled", config.qconnect_enabled);
    read_string(json, "qconnect_game_mode", config.qconnect_game_mode);
    if (!json.contains("qconnect_game_mode") && json.contains("qconnect_csgo_mode")) {
        bool legacy_csgo = config.qconnect_game_mode == "csgo";
        read_bool(json, "qconnect_csgo_mode", legacy_csgo);
        config.qconnect_game_mode = legacy_csgo ? "csgo" : "cs2";
    }
    read_bool(json, "qconnect_default_deny", config.qconnect_default_deny);
    read_bool(json, "overview_stats_enabled", config.overview_stats_enabled);
    read_bool(json, "drop_ipv4_fragments", config.drop_ipv4_fragments);
    read_integer(json, "a2s_global_pps", config.a2s_global_pps);
    read_integer(json, "a2s_per_ip_pps", config.a2s_per_ip_pps);
    read_integer(json, "a2s_ban_seconds", config.a2s_ban_seconds);
    read_integer(json, "qconnect_attempts", config.qconnect_attempts);
    read_integer(json, "qconnect_delay_min_ms", config.qconnect_delay_min_ms);
    if (json.contains("qconnect_delay_max_ms"))
        read_integer(json, "qconnect_delay_max_ms", config.qconnect_delay_max_ms);
    else if (json.contains("qconnect_gate_window_ms"))
        read_integer(json, "qconnect_gate_window_ms", config.qconnect_delay_max_ms);
    else if (schema_version == 1)
        read_integer(json, "qconnect_window_ms", config.qconnect_delay_max_ms);
    read_integer(json, "qconnect_flood_pps", config.qconnect_flood_pps);
    read_integer(json, "qconnect_flood_window_ms", config.qconnect_flood_window_ms);
    read_integer(json, "qconnect_ban_seconds", config.qconnect_ban_seconds);
    read_integer(json, "qconnect_allow_hours", config.qconnect_allow_hours);
    read_integer(json, "max_packets_per_sec", config.max_packets_per_sec);
    read_integer(json, "max_bytes_per_sec", config.max_bytes_per_sec);
    read_integer(json, "max_large_packets_per_sec", config.max_large_packets_per_sec);
    read_integer(json, "large_packet_bytes", config.large_packet_bytes);
    read_integer(json, "rate_ban_seconds", config.rate_ban_seconds);

    if (json.contains("adaptive_protection"))
        read_adaptive(json.at("adaptive_protection"), config.adaptive_protection);
    if (json.contains("port_rate_protection"))
        read_port_rate_protection(json.at("port_rate_protection"), config.port_rate_protection);
    if (json.contains("cs2_failsafe"))
        read_cs2_failsafe(json.at("cs2_failsafe"), config.cs2_failsafe);
    if (json.contains("query_cache"))
        read_query_cache(json.at("query_cache"), config.query_cache);
    if (json.contains("packet_capture"))
        read_packet_capture(json.at("packet_capture"), config.packet_capture);
    if (json.contains("dpi_protection"))
        read_dpi_protection(json.at("dpi_protection"), config.dpi_protection);
    if (json.contains("geoip"))
        read_geoip(json.at("geoip"), config.geoip);
    if (json.contains("port_forwarding"))
        read_port_forwarding(json.at("port_forwarding"), config.port_forwarding);
    if (schema_version == 1 && explicit_schema)
        config.query_cache.enabled = false;

    if (json.contains("whitelist")) {
        if (!json.at("whitelist").is_array())
            throw std::invalid_argument("whitelist 必须是数组");
        config.whitelist = json.at("whitelist").get<std::vector<std::string>>();
    }
    if (json.contains("blacklist")) {
        if (!json.at("blacklist").is_array())
            throw std::invalid_argument("blacklist 必须是数组");
        config.blacklist = json.at("blacklist").get<std::vector<std::string>>();
    }
    normalize_list(config.whitelist);
    normalize_list(config.blacklist);

    const auto errors = validate_config(config);
    if (!errors.empty()) {
        std::string message = "配置无效";
        for (const auto &entry : errors)
            message += "; " + entry;
        throw std::invalid_argument(message);
    }
    return config;
}

std::vector<std::string> validate_config(const AppConfig &config)
{
    std::vector<std::string> errors;
    if (config.interface_name.empty() || config.interface_name.size() >= 16)
        errors.emplace_back("网卡名称不能为空且必须短于 16 字节");
    if (config.generation == 0)
        errors.emplace_back("generation 不能为 0");
    if (config.xdp_mode != "auto" && config.xdp_mode != "native" && config.xdp_mode != "generic")
        errors.emplace_back("xdp_mode 必须为 auto、native 或 generic");
    if (config.rate_calculation_mode != "per_endpoint" &&
        config.rate_calculation_mode != "per_port" &&
        config.rate_calculation_mode != "global")
        errors.emplace_back("rate_calculation_mode 必须为 per_endpoint、per_port 或 global");
    if (config.port_min == 0 || config.port_min > config.port_max)
        errors.emplace_back("端口范围无效");
    if (config.qconnect_delay_min_ms > 600000 || config.qconnect_delay_max_ms > 600000 ||
        config.qconnect_flood_window_ms > 600000)
        errors.emplace_back("QCONNECT 窗口不能超过 600000ms");
    if (config.qconnect_delay_min_ms >= config.qconnect_delay_max_ms)
        errors.emplace_back("QCONNECT 最小连接间隔必须小于最大连接间隔");
    if (config.qconnect_game_mode != "cs2" && config.qconnect_game_mode != "csgo")
        errors.emplace_back("QCONNECT 游戏模式必须为 cs2 或 csgo");
    if (config.qconnect_allow_hours == 0 || config.qconnect_allow_hours > 8760)
        errors.emplace_back("QCONNECT 门控白名单时长必须在 1-8760 小时之间");
    if (config.qconnect_default_deny && !config.qconnect_enabled)
        errors.emplace_back("启用 QCONNECT 默认拒绝前必须启用 QCONNECT 门控");
    if (config.qconnect_default_deny && config.drop_all_udp)
        errors.emplace_back("QCONNECT 默认拒绝不能与无条件丢弃全部 UDP 同时启用");
    if (config.a2s_ban_seconds > 604800 || config.qconnect_ban_seconds > 604800 ||
        config.rate_ban_seconds > 604800)
        errors.emplace_back("封禁时间不能超过 7 天");
    if (config.large_packet_bytes > 65507)
        errors.emplace_back("大包阈值不能超过 UDP 最大负载");
    if (config.adaptive_protection.hold_seconds == 0 ||
        config.adaptive_protection.hold_seconds > 604800)
        errors.emplace_back("自适应保护保持时间必须在 1 秒到 7 天之间");
    if (config.query_cache.probe_timeout_ms == 0 || config.query_cache.probe_timeout_ms > 5000)
        errors.emplace_back("缓存探测超时必须在 1-5000ms 之间");
    if (config.query_cache.max_concurrent_probes == 0 ||
        config.query_cache.max_concurrent_probes > 64)
        errors.emplace_back("主动探测并发数必须在 1-64 之间");
    if (config.query_cache.active_probe_enabled && !config.query_cache.enabled)
        errors.emplace_back("启用主动探测前必须启用查询缓存");
    if (config.query_cache.cache_only && !config.query_cache.enabled)
        errors.emplace_back("启用仅缓存回应前必须启用查询缓存");
    if (config.query_cache.cache_only && !config.query_cache.active_probe_enabled)
        errors.emplace_back("仅缓存回应模式要求启用主动查询后端");
    if (config.query_cache.cache_only && !config.query_cache.tx_enabled)
        errors.emplace_back("仅缓存回应模式要求启用 XDP_TX 回复");
    if (config.query_cache.info_interval_ms == 0 ||
        config.query_cache.player_interval_ms == 0 ||
        config.query_cache.rules_interval_ms == 0)
        errors.emplace_back("缓存探测周期必须大于 0");
    if (config.query_cache.info_hard_ttl_ms < config.query_cache.info_interval_ms ||
        config.query_cache.player_hard_ttl_ms < config.query_cache.player_interval_ms ||
        config.query_cache.rules_hard_ttl_ms < config.query_cache.rules_interval_ms)
        errors.emplace_back("缓存 hard TTL 不能小于对应探测周期");
    if (config.query_cache.global_reply_bytes_per_sec == 0 ||
        config.query_cache.source_reply_bytes_per_sec == 0 ||
        config.query_cache.source_reply_bytes_per_sec > config.query_cache.global_reply_bytes_per_sec)
        errors.emplace_back("缓存回复预算必须非零，且单来源预算不能超过全局预算");
    if (config.query_cache.endpoints.size() > FILTER_MAX_ENDPOINTS)
        errors.emplace_back("缓存 frontend 不能超过 256 个");
    if (config.query_cache.cache_only && config.query_cache.endpoints.empty())
        errors.emplace_back("仅缓存回应模式至少需要一个缓存 frontend");
    if (config.packet_capture.port == 0)
        errors.emplace_back("抓包端口不能为 0");
    if (config.packet_capture.enabled && !config.enabled)
        errors.emplace_back("启用实时抓包前必须启用过滤引擎");
    if (config.packet_capture.max_events < 100 || config.packet_capture.max_events > 5000)
        errors.emplace_back("抓包事件上限必须在 100-5000 之间");
    if (config.dpi_protection.rules.size() > FILTER_MAX_DPI_RULES)
        errors.emplace_back("DPI 规则不能超过 8 条");
    for (std::size_t index = 0; index < config.dpi_protection.rules.size(); ++index) {
        const auto &rule = config.dpi_protection.rules[index];
        const std::string prefix = "DPI 规则 #" + std::to_string(index + 1) + ": ";
        if (rule.name.size() > 64) errors.emplace_back(prefix + "名称不能超过 64 字节");
        if (rule.protocol != "udp" && rule.protocol != "tcp")
            errors.emplace_back(prefix + "协议必须为 udp 或 tcp");
        if (rule.match_mode != "contains" && rule.match_mode != "exact")
            errors.emplace_back(prefix + "匹配模式必须为 contains 或 exact");
        if (rule.length_op != "any" && rule.length_op != "eq" &&
            rule.length_op != "lt" && rule.length_op != "gt")
            errors.emplace_back(prefix + "长度条件必须为 any、eq、lt 或 gt");
        if (rule.length_op != "any" && rule.length_value == 0)
            errors.emplace_back(prefix + "启用长度条件时长度值必须大于 0");
        if (rule.port && (rule.port < config.port_min || rule.port > config.port_max))
            errors.emplace_back(prefix + "端口必须位于全局保护范围内");
        std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> bytes {};
        std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> mask {};
        std::uint8_t length = 0;
        std::string pattern_error;
        if (!compile_dpi_pattern(rule.pattern, bytes, mask, length, pattern_error))
            errors.emplace_back(prefix + pattern_error);
        if (length == 0 && rule.length_op == "any")
            errors.emplace_back(prefix + "报文模式和长度条件不能同时为空");
        if (length != 0 && std::none_of(mask.begin(), mask.begin() + length,
                                       [](std::uint8_t value) { return value != 0; }))
            errors.emplace_back(prefix + "报文模式不能全部由 ?? 组成");
        if (rule.action != "drop" && rule.action != "ban" && rule.action != "gate")
            errors.emplace_back(prefix + "处置必须为 drop、ban 或 gate");
        if (rule.ban_seconds > 604800 || rule.gate_allow_seconds > 604800)
            errors.emplace_back(prefix + "封禁或门控白名单不能超过 7 天");
        if (rule.gate_attempts > 32)
            errors.emplace_back(prefix + "门控重发次数不能超过 32");
        if (rule.gate_min_ms >= rule.gate_max_ms || rule.gate_max_ms > 600000)
            errors.emplace_back(prefix + "门控最小间隔必须小于最大间隔且不超过 600000ms");
    }
    if (config.dpi_protection.enabled && !config.enabled)
        errors.emplace_back("启用 DPI 前必须启用过滤引擎");

    if (config.port_rate_protection.rules.size() > FILTER_MAX_PORT_RATE_RULES)
        errors.emplace_back("端口速率规则不能超过 64 条");
    std::array<bool, 65536> claimed_ports {};
    for (std::size_t index = 0; index < config.port_rate_protection.rules.size(); ++index) {
        const auto &rule = config.port_rate_protection.rules[index];
        const std::string prefix = "端口速率规则 #" + std::to_string(index + 1) + ": ";
        if (rule.name.size() > 64) errors.emplace_back(prefix + "名称不能超过 64 字节");
        if (rule.ports.empty()) errors.emplace_back(prefix + "至少需要一个端口范围");
        if (rule.window_seconds == 0 || rule.window_seconds > 3600)
            errors.emplace_back(prefix + "统计窗口必须在 1-3600 秒之间");
        if (rule.max_packets == 0)
            errors.emplace_back(prefix + "最大包数必须大于 0");
        if (rule.action != "drop" && rule.action != "ban")
            errors.emplace_back(prefix + "处置必须为 drop 或 ban");
        if (rule.action == "ban" && (rule.ban_seconds == 0 || rule.ban_seconds > 604800))
            errors.emplace_back(prefix + "封禁时间必须在 1 秒到 7 天之间");
        for (const auto &range : rule.ports) {
            if (!range.from || range.from > range.to || range.from < config.port_min ||
                range.to > config.port_max) {
                errors.emplace_back(prefix + "端口范围必须位于全局保护范围内");
                continue;
            }
            if (!rule.enabled)
                continue;
            for (std::uint32_t port = range.from; port <= range.to; ++port) {
                if (claimed_ports[port]) {
                    errors.emplace_back(prefix + "启用规则的端口范围发生重叠: " +
                                        std::to_string(port));
                    break;
                }
                claimed_ports[port] = true;
            }
        }
    }
    if (config.port_rate_protection.enabled && !config.enabled)
        errors.emplace_back("启用端口速率防护前必须启用过滤引擎");

    const auto &failsafe = config.cs2_failsafe;
    if (failsafe.normal_required_level < 1 || failsafe.normal_required_level > 2)
        errors.emplace_back("正常信任准入等级必须为 1 或 2");
    if (!failsafe.trust_level1_ttl_seconds || !failsafe.trust_level2_ttl_seconds ||
        !failsafe.trust_level3_ttl_seconds || failsafe.trust_level1_ttl_seconds > 604800 ||
        failsafe.trust_level2_ttl_seconds > 604800 || failsafe.trust_level3_ttl_seconds > 604800)
        errors.emplace_back("信任等级有效期必须在 1 秒到 7 天之间");
    if (!failsafe.enter_seconds || !failsafe.exit_seconds ||
        failsafe.enter_seconds > 3600 || failsafe.exit_seconds > 3600)
        errors.emplace_back("托底进入/退出持续时间必须在 1-3600 秒之间");
    const auto check_hysteresis = [&](std::uint32_t enter, std::uint32_t exit,
                                      const char *name) {
        if ((enter == 0) != (exit == 0) || (enter && exit >= enter))
            errors.emplace_back(std::string(name) + "退出阈值必须非零且小于进入阈值，或两者同时为 0");
    };
    check_hysteresis(failsafe.udp_enter_pps, failsafe.udp_exit_pps, "UDP 托底");
    check_hysteresis(failsafe.a2s_enter_pps, failsafe.a2s_exit_pps, "A2S 托底");
    check_hysteresis(failsafe.qconnect_enter_pps, failsafe.qconnect_exit_pps, "QConnect 托底");
    if (failsafe.enabled && !failsafe.udp_enter_pps && !failsafe.a2s_enter_pps &&
        !failsafe.qconnect_enter_pps)
        errors.emplace_back("启用 CS2 托底时至少需要一个进入阈值");
    if ((failsafe.enabled || failsafe.trust_mode_enabled) && !config.enabled)
        errors.emplace_back("启用信任/托底模式前必须启用过滤引擎");
    if (config.geoip.mode != "blacklist" && config.geoip.mode != "whitelist")
        errors.emplace_back("GeoIP2 模式必须为 blacklist 或 whitelist");
    for (const auto &country : config.geoip.countries)
        if (country.size() != 2 || !std::isalpha(static_cast<unsigned char>(country[0])) ||
            !std::isalpha(static_cast<unsigned char>(country[1])))
            errors.emplace_back("GeoIP2 国家代码必须为两个字母: " + country);
    if (config.geoip.enabled) {
        if (!config.enabled)
            errors.emplace_back("启用 GeoIP2 前必须启用过滤引擎");
        if (config.geoip.countries.empty())
            errors.emplace_back("启用 GeoIP2 时至少选择一个国家代码");
        if (!std::filesystem::is_regular_file(config.geoip.database_file)) {
            errors.emplace_back("GeoIP2 Country.mmdb 不存在: " + config.geoip.database_file.string());
        } else {
            GeoIpDatabaseInfo info;
            std::string database_error;
            if (!inspect_geoip_database(config.geoip.database_file, info, database_error))
                errors.emplace_back(database_error);
        }
    }

    if (config.port_forwarding.source_port_min == 0 ||
        config.port_forwarding.source_port_min > config.port_forwarding.source_port_max)
        errors.emplace_back("转发源端口范围无效");
    if (config.port_forwarding.allocation_attempts == 0 ||
        config.port_forwarding.allocation_attempts > 8)
        errors.emplace_back("转发端口分配尝试次数必须在 1-8 之间");
    if (config.port_forwarding.udp_timeout_seconds == 0 ||
        config.port_forwarding.udp_timeout_seconds > 604800 ||
        config.port_forwarding.tcp_timeout_seconds == 0 ||
        config.port_forwarding.tcp_timeout_seconds > 604800)
        errors.emplace_back("转发连接超时必须在 1 秒到 7 天之间");
    if (config.port_forwarding.rules.size() > FILTER_MAX_FORWARD_RULES)
        errors.emplace_back("端口转发规则不能超过 256 条");
    std::set<std::string> interface_names{config.interface_name};
    for (const auto &name : config.port_forwarding.interfaces) {
        if (name.empty() || name.size() >= 16)
            errors.emplace_back("转发网卡名称不能为空且必须短于 16 字节");
        else if (!interface_names.insert(name).second)
            errors.emplace_back("转发网卡不能重复: " + name);
    }
    std::set<std::tuple<std::string, std::uint16_t, std::string>> forward_keys;
    for (const auto &rule : config.port_forwarding.rules) {
        if (rule.protocol != "udp" && rule.protocol != "tcp")
            errors.emplace_back("转发协议必须为 udp 或 tcp");
        if (rule.dataplane != "xdp_route" && rule.dataplane != "tc_nat")
            errors.emplace_back("转发 dataplane 必须为 xdp_route 或 tc_nat");
        if (rule.bind_ip != "0.0.0.0" && !valid_unicast_ipv4(rule.bind_ip))
            errors.emplace_back("转发 bind_ip 必须是 IPv4 单播地址或 0.0.0.0: " + rule.bind_ip);
        if (!valid_unicast_ipv4(rule.backend_ip))
            errors.emplace_back("转发 backend_ip 必须是 IPv4 单播地址: " + rule.backend_ip);
        if (rule.bind_port == 0 || rule.backend_port == 0)
            errors.emplace_back("转发端口不能为 0");
        if (rule.enabled && rule.protocol == "udp" &&
            (rule.bind_port < config.port_min || rule.bind_port > config.port_max))
            errors.emplace_back("启用的 UDP 转发 bind_port 必须位于保护端口范围内: " +
                                std::to_string(rule.bind_port));
        if (rule.bind_ip == rule.backend_ip && rule.bind_port == rule.backend_port)
            errors.emplace_back("转发前端与后端不能完全相同");
        if (!forward_keys.emplace(rule.bind_ip, rule.bind_port, rule.protocol).second)
            errors.emplace_back("转发 bind tuple 必须唯一: " + rule.bind_ip + ":" +
                                std::to_string(rule.bind_port) + "/" + rule.protocol);
    }

    std::set<std::pair<std::string, std::uint16_t>> frontend_keys;
    for (const auto &endpoint : config.query_cache.endpoints) {
        if (!valid_unicast_ipv4(endpoint.frontend_ip))
            errors.emplace_back("frontend_ip 必须是 IPv4 单播地址: " + endpoint.frontend_ip);
        if (!valid_unicast_ipv4(endpoint.probe_ip))
            errors.emplace_back("probe_ip 必须是 IPv4 单播地址: " + endpoint.probe_ip);
        if (endpoint.frontend_port == 0 || endpoint.probe_port == 0)
            errors.emplace_back("frontend/probe 端口不能为 0");
        if (endpoint.frontend_port < config.port_min || endpoint.frontend_port > config.port_max)
            errors.emplace_back("frontend_port 必须位于保护端口范围内: " +
                                std::to_string(endpoint.frontend_port));
        if (endpoint.probe_mode != "forwarder" && endpoint.probe_mode != "backend")
            errors.emplace_back("probe_mode 必须为 forwarder 或 backend");
        if (!frontend_keys.emplace(endpoint.frontend_ip, endpoint.frontend_port).second)
            errors.emplace_back("frontend tuple 必须唯一: " + endpoint.frontend_ip + ":" +
                                std::to_string(endpoint.frontend_port));
        const auto &adjustment = endpoint.player_count_adjustment;
        if (adjustment.maximum_enabled && adjustment.maximum_players == 0)
            errors.emplace_back("玩家人数上限启用时必须大于 0: " + endpoint.frontend_ip);
        if (adjustment.minimum_enabled && adjustment.maximum_enabled &&
            adjustment.minimum_players > adjustment.maximum_players)
            errors.emplace_back("最低玩家人数不能超过配置上限: " + endpoint.frontend_ip);
        if (adjustment.server_max_players_enabled && adjustment.server_max_players == 0)
            errors.emplace_back("服务器 MaxPlayers 启用时必须大于 0: " + endpoint.frontend_ip);
        if (adjustment.minimum_enabled && adjustment.server_max_players_enabled &&
            adjustment.minimum_players > adjustment.server_max_players)
            errors.emplace_back("最低玩家人数不能超过服务器 MaxPlayers: " + endpoint.frontend_ip);
        if (adjustment.tiers.size() > 16)
            errors.emplace_back("玩家人数偏移档不能超过 16 个: " + endpoint.frontend_ip);
        std::set<std::uint8_t> thresholds;
        for (const auto &tier : adjustment.tiers) {
            if (tier.percent < -100 || tier.percent > 1000)
                errors.emplace_back("玩家人数偏移百分比必须在 -100 到 1000 之间");
            if (!thresholds.insert(tier.threshold).second)
                errors.emplace_back("玩家人数偏移阈值不能重复: " +
                                    std::to_string(tier.threshold));
        }
    }
    if (config.whitelist.size() > 65536)
        errors.emplace_back("白名单不能超过 65536 项");
    if (config.blacklist.size() > 65536)
        errors.emplace_back("黑名单不能超过 65536 项");
    return errors;
}

AppConfig load_config(const std::filesystem::path &path)
{
    if (!std::filesystem::exists(path)) {
        AppConfig config = default_config();
        save_config(path, config);
        return config;
    }
    std::ifstream input(path);
    if (!input)
        throw std::runtime_error("无法打开配置文件: " + path.string());
    nlohmann::json json;
    input >> json;
    const int source_version = json.value("schema_version", 1);
    AppConfig config = config_from_json(json, default_config());
    if (source_version < 3)
        save_config(path, config);
    return config;
}

void save_config(const std::filesystem::path &path, const AppConfig &config)
{
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path());
    const auto temporary = path.string() + ".tmp";
    {
        std::ofstream output(temporary, std::ios::trunc);
        if (!output)
            throw std::runtime_error("无法写入临时配置文件: " + temporary);
        output << config_to_json(config, true).dump(2) << '\n';
        output.flush();
        if (!output)
            throw std::runtime_error("写入配置文件失败: " + temporary);
    }
    std::error_code error;
    std::filesystem::rename(temporary, path, error);
    if (error) {
        std::filesystem::remove(path, error);
        error.clear();
        std::filesystem::rename(temporary, path, error);
    }
    if (error)
        throw std::runtime_error("原子替换配置文件失败: " + error.message());
}

struct filter_config to_bpf_config(const AppConfig &config)
{
    struct filter_config result {};
    result.version = FILTER_CONFIG_VERSION;
    result.generation = config.generation;
    result.port_min = config.port_min;
    result.port_max = config.port_max;
    result.enabled = config.enabled;
    result.drop_all_udp = config.drop_all_udp;
    result.whitelist_only = config.whitelist_only;
    result.a2s_enabled = config.a2s_enabled;
    result.qconnect_enabled = config.qconnect_enabled;
    result.qconnect_csgo_mode = config.qconnect_game_mode == "csgo";
    result.rate_scope = config.rate_calculation_mode == "global" ? FILTER_RATE_SCOPE_GLOBAL :
                        config.rate_calculation_mode == "per_port" ? FILTER_RATE_SCOPE_PER_PORT :
                                                                      FILTER_RATE_SCOPE_PER_ENDPOINT;
    result.qconnect_default_deny = config.qconnect_default_deny;
    result.overview_stats_enabled = config.overview_stats_enabled;
    result.drop_ipv4_fragments = config.drop_ipv4_fragments;
    result.has_whitelist = !config.whitelist.empty();
    result.has_blacklist = !config.blacklist.empty();
    result.adaptive_enabled = config.adaptive_protection.enabled;
    result.query_cache_enabled = config.query_cache.enabled;
    result.cache_challenge_required = config.query_cache.challenge_required;
    result.cache_tx_enabled = config.query_cache.tx_enabled;
    result.cache_only = config.query_cache.cache_only;
    result.capture_enabled = config.packet_capture.enabled;
    result.capture_port = config.packet_capture.port;
    result.forwarding_enabled = config.port_forwarding.enabled;
    result.forward_allocation_attempts =
        static_cast<std::uint8_t>(config.port_forwarding.allocation_attempts);
    result.forward_source_port_min = config.port_forwarding.source_port_min;
    result.forward_source_port_max = config.port_forwarding.source_port_max;
    result.a2s_global_pps = config.a2s_global_pps;
    result.a2s_per_ip_pps = config.a2s_per_ip_pps;
    result.a2s_ban_seconds = config.a2s_ban_seconds;
    result.qconnect_attempts = config.qconnect_attempts;
    result.qconnect_gate_window_ms = config.qconnect_delay_max_ms;
    result.qconnect_delay_min_ms = config.qconnect_delay_min_ms;
    result.qconnect_flood_pps = config.qconnect_flood_pps;
    result.qconnect_flood_window_ms = config.qconnect_flood_window_ms;
    result.qconnect_ban_seconds = config.qconnect_ban_seconds;
    result.qconnect_allow_seconds = config.qconnect_allow_hours * 3600U;
    result.max_packets_per_sec = config.max_packets_per_sec;
    result.max_bytes_per_sec = config.max_bytes_per_sec;
    result.max_large_packets_per_sec = config.max_large_packets_per_sec;
    result.large_packet_bytes = config.large_packet_bytes;
    result.rate_ban_seconds = config.rate_ban_seconds;
    result.adaptive_a2s_pps = config.adaptive_protection.a2s_pps;
    result.adaptive_qconnect_pps = config.adaptive_protection.qconnect_pps;
    result.adaptive_violation_pps = config.adaptive_protection.baseline_violation_pps;
    result.adaptive_hold_seconds = config.adaptive_protection.hold_seconds;
    result.adaptive_a2s_per_ip_pps = config.adaptive_protection.a2s_per_ip_pps;
    result.adaptive_qconnect_attempts = config.adaptive_protection.qconnect_attempts;
    result.cache_global_bytes_per_sec = config.query_cache.global_reply_bytes_per_sec;
    result.cache_source_bytes_per_sec = config.query_cache.source_reply_bytes_per_sec;
    result.forward_udp_timeout_seconds = config.port_forwarding.udp_timeout_seconds;
    result.forward_tcp_timeout_seconds = config.port_forwarding.tcp_timeout_seconds;
    result.dpi_enabled = config.dpi_protection.enabled;
    result.dpi_rule_count = static_cast<std::uint8_t>(config.dpi_protection.rules.size());
    result.geoip_enabled = config.geoip.enabled;
    result.geoip_mode = config.geoip.mode == "whitelist" ? FILTER_GEOIP_WHITELIST :
                                                           FILTER_GEOIP_BLACKLIST;
    result.port_rate_enabled = config.port_rate_protection.enabled;
    result.failsafe_enabled = config.cs2_failsafe.enabled;
    result.trust_mode_enabled = config.cs2_failsafe.trust_mode_enabled;
    result.normal_required_trust = config.cs2_failsafe.normal_required_level;
    result.trust_level1_ttl_seconds = config.cs2_failsafe.trust_level1_ttl_seconds;
    result.trust_level2_ttl_seconds = config.cs2_failsafe.trust_level2_ttl_seconds;
    result.trust_level3_ttl_seconds = config.cs2_failsafe.trust_level3_ttl_seconds;
    result.failsafe_udp_enter_pps = config.cs2_failsafe.udp_enter_pps;
    result.failsafe_udp_exit_pps = config.cs2_failsafe.udp_exit_pps;
    result.failsafe_a2s_enter_pps = config.cs2_failsafe.a2s_enter_pps;
    result.failsafe_a2s_exit_pps = config.cs2_failsafe.a2s_exit_pps;
    result.failsafe_qconnect_enter_pps = config.cs2_failsafe.qconnect_enter_pps;
    result.failsafe_qconnect_exit_pps = config.cs2_failsafe.qconnect_exit_pps;
    result.failsafe_enter_seconds = config.cs2_failsafe.enter_seconds;
    result.failsafe_exit_seconds = config.cs2_failsafe.exit_seconds;
    return result;
}

} // namespace linux_filter
