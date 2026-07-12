#include "bpf_manager.hpp"

#include "cidr.hpp"
#include "geoip_database.hpp"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <net/if.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <set>
#include <iomanip>
#include <utility>

namespace linux_filter {
namespace {

std::string libbpf_error(const std::string &operation, int error)
{
    const int code = error < 0 ? -error : error;
    return operation + ": " + std::strerror(code) + " (" + std::to_string(error) + ")";
}

const char *const stat_names[FILTER_STAT_COUNT] = {
    "rx_packets",
    "rx_bytes",
    "ipv4_packets",
    "udp_packets",
    "protected_packets",
    "passed_packets",
    "whitelist_passes",
    "a2s_packets",
    "qconnect_packets",
    "large_packets",
    "dropped_packets",
    "drop_blacklist",
    "drop_whitelist_only",
    "drop_all_udp",
    "drop_banned",
    "drop_ipv4_fragment",
    "drop_packet_rate",
    "drop_byte_rate",
    "drop_large_packet_rate",
    "drop_a2s_global_rate",
    "drop_a2s_ip_rate",
    "drop_qconnect_gate",
    "drop_qconnect_rate",
    "drop_cache_budget",
    "drop_cache_challenge",
    "malformed_packets",
    "ban_insert_failed",
    "adaptive_activations",
    "cache_hits",
    "cache_hit_bytes",
    "cache_misses",
    "cache_expired",
    "cache_bypass_ineligible",
    "cache_bypass_no_endpoint",
    "cache_bypass_tx_disabled",
    "cache_challenges",
    "forward_in_packets",
    "forward_in_bytes",
    "forward_out_packets",
    "forward_out_bytes",
    "forward_new_connections",
    "forward_alloc_failures",
    "forward_fib_failures",
    "forward_invalid_packets",
    "drop_cache_only",
    "qconnect_granted",
    "qconnect_allow_hit",
    "drop_qconnect_default_deny",
    "drop_qconnect_too_fast",
    "drop_qconnect_too_slow",
    "dpi_matches",
    "drop_dpi_rate",
    "drop_dpi_gate",
    "dpi_gate_granted",
    "drop_geoip",
    "port_rate_matches",
    "drop_port_rate",
    "port_rate_bans",
    "trust_level1_grants",
    "trust_level2_grants",
    "trust_level3_grants",
    "drop_trust_level",
    "failsafe_activations",
    "drop_failsafe",
    "tc_forward_in_packets",
    "tc_forward_out_packets",
};

static_assert(sizeof(stat_names) / sizeof(stat_names[0]) == FILTER_STAT_COUNT);

struct BanMapValue {
    std::uint32_t lock;
    std::uint32_t reasons;
    std::uint64_t until_ns;
};
static_assert(sizeof(BanMapValue) == 16);

std::uint64_t map_entry_count(int fd, std::size_t key_size)
{
    if (fd < 0 || key_size == 0)
        return 0;
    std::vector<std::uint8_t> current(key_size);
    std::vector<std::uint8_t> next(key_size);
    if (bpf_map_get_next_key(fd, nullptr, current.data()) != 0)
        return 0;
    std::uint64_t count = 1;
    while (bpf_map_get_next_key(fd, current.data(), next.data()) == 0) {
        ++count;
        current.swap(next);
    }
    return count;
}

std::uint64_t counter_delta(std::uint64_t current, std::uint64_t previous)
{
    return current >= previous ? current - previous : current;
}

std::vector<std::string> ban_reason_names(std::uint32_t reasons)
{
    std::vector<std::string> names;
    if (reasons & FILTER_BAN_PACKET_RATE) names.emplace_back("数据包速率");
    if (reasons & FILTER_BAN_BYTE_RATE) names.emplace_back("字节速率");
    if (reasons & FILTER_BAN_LARGE_PACKET_RATE) names.emplace_back("大包速率");
    if (reasons & FILTER_BAN_A2S_RATE) names.emplace_back("A2S 单来源速率");
    if (reasons & FILTER_BAN_QCONNECT_RATE) names.emplace_back("QConnect 洪泛");
    if (reasons & FILTER_BAN_DPI_RULE) names.emplace_back("DPI 自定义规则");
    if (reasons & FILTER_BAN_PORT_RATE) names.emplace_back("端口速率");
    if (names.empty()) names.emplace_back("未知原因");
    return names;
}

} // namespace

BpfManager::BpfManager(std::filesystem::path object_path)
    : object_path_(std::move(object_path))
{
}

BpfManager::~BpfManager()
{
    stop();
}

bool BpfManager::detach_stale(const std::string &interface_name, std::string &error)
{
    const int interface_index = static_cast<int>(if_nametoindex(interface_name.c_str()));
    if (interface_index == 0) {
        error = "找不到网卡: " + interface_name;
        return false;
    }

    bool success = true;
    for (const std::uint32_t mode : {XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE}) {
        std::uint32_t program_id = 0;
        if (bpf_xdp_query_id(interface_index, static_cast<int>(mode), &program_id) != 0 || program_id == 0)
            continue;

        const int program_fd = bpf_prog_get_fd_by_id(program_id);
        if (program_fd < 0) {
            error = "无法检查已附加的 XDP 程序: " + std::string(std::strerror(errno));
            success = false;
            continue;
        }

        struct bpf_prog_info info {};
        std::uint32_t info_size = sizeof(info);
        const int info_result = bpf_obj_get_info_by_fd(program_fd, &info, &info_size);
        close(program_fd);
        if (info_result != 0) {
            error = "无法读取已附加 XDP 程序信息: " + std::string(std::strerror(errno));
            success = false;
            continue;
        }

        const std::string program_name(reinterpret_cast<const char *>(info.name));
        if (program_name != "filter_entry" && program_name != "filter_xdp")
            continue;

        const int detach_result = bpf_xdp_detach(interface_index, mode, nullptr);
        if (detach_result != 0) {
            error = libbpf_error("清理遗留 XDP 程序失败", detach_result);
            success = false;
        }
    }
    for (const auto point : {BPF_TC_INGRESS, BPF_TC_EGRESS}) {
        struct bpf_tc_hook hook {};
        hook.sz = sizeof(hook);
        hook.ifindex = interface_index;
        hook.attach_point = point;
        struct bpf_tc_opts options {};
        options.sz = sizeof(options);
        options.handle = 0x4c46U;
        options.priority = 50U;
        const int result = bpf_tc_detach(&hook, &options);
        if (result && result != -ENOENT) {
            error = libbpf_error("清理遗留 TC 程序失败", result);
            success = false;
        }
    }
    return success;
}

bool BpfManager::apply(const AppConfig &config, std::string &error)
{
    error.clear();
    {
        std::lock_guard lock(overview_mutex_);
        overview_enabled_ = config.overview_stats_enabled;
        overview_cache_time_ = {};
        overview_cache_ = {};
    }
    {
        std::lock_guard lock(capture_mutex_);
        capture_max_events_ = config.packet_capture.max_events;
        while (capture_records_.size() > capture_max_events_)
            capture_records_.pop_front();
    }

    if (!config.enabled) {
        stop();
        last_error_.clear();
        return true;
    }

    std::vector<std::string> desired{config.interface_name};
    if (config.port_forwarding.enabled)
        desired.insert(desired.end(), config.port_forwarding.interfaces.begin(),
                       config.port_forwarding.interfaces.end());
    bool mode_changed = false;
    if (config.xdp_mode != "auto") {
        for (const auto &attachment : attachments_)
            mode_changed = mode_changed || attachment.mode != config.xdp_mode;
    }
    const bool tc_needed = config.port_forwarding.enabled &&
        std::any_of(config.port_forwarding.rules.begin(), config.port_forwarding.rules.end(),
                    [](const PortForwardRule &rule) {
                        return rule.enabled && rule.dataplane == "tc_nat";
                    });
    const bool tc_changed = tc_needed != !tc_interface_indices_.empty();
    if (!attached_ || configured_interfaces_ != desired || mode_changed || tc_changed) {
        stop();
        return start(config, error);
    }

    if (!update_maps(config, error)) {
        last_error_ = error;
        stop();
        return false;
    }

    last_error_.clear();
    return true;
}

bool BpfManager::start(const AppConfig &config, std::string &error)
{
    struct bpf_program *program;
    struct bpf_program *core_program;
    struct bpf_program *post_program;
    struct bpf_program *cache_program;
    struct bpf_program *tc_ingress_program;
    struct bpf_program *tc_egress_program;
    int program_fd;
    int core_program_fd;
    int post_program_fd;
    int cache_program_fd;
    int tc_ingress_fd;
    int tc_egress_fd;
    long object_error;

    const bool requires_xdp_forwarding = config.port_forwarding.enabled &&
        std::any_of(config.port_forwarding.rules.begin(), config.port_forwarding.rules.end(),
                    [](const PortForwardRule &rule) {
                        return rule.enabled && rule.dataplane == "xdp_route";
                    });
    if (requires_xdp_forwarding) {
        std::ifstream ip_forward("/proc/sys/net/ipv4/ip_forward");
        int value = 0;
        if (!(ip_forward >> value) || value != 1) {
            error = "启用 XDP 端口转发前必须设置 net.ipv4.ip_forward=1";
            last_error_ = error;
            return false;
        }
    }

    if (!std::filesystem::exists(object_path_)) {
        error = "找不到 XDP 对象文件: " + object_path_.string();
        last_error_ = error;
        return false;
    }

    object_ = bpf_object__open_file(object_path_.c_str(), nullptr);
    object_error = libbpf_get_error(object_);
    if (object_error != 0) {
        object_ = nullptr;
        error = libbpf_error("打开 XDP 对象失败", static_cast<int>(object_error));
        last_error_ = error;
        return false;
    }

    int result = bpf_object__load(object_);
    if (result != 0) {
        error = libbpf_error("加载 XDP 对象失败", result);
        last_error_ = error;
        stop();
        return false;
    }

    program = bpf_object__find_program_by_name(object_, "filter_entry");
    core_program = bpf_object__find_program_by_name(object_, "filter_xdp");
    post_program = bpf_object__find_program_by_name(object_, "filter_post");
    cache_program = bpf_object__find_program_by_name(object_, "filter_cache");
    tc_ingress_program = bpf_object__find_program_by_name(object_, "filter_tc_ingress");
    tc_egress_program = bpf_object__find_program_by_name(object_, "filter_tc_egress");
    if (!program || !core_program || !post_program || !cache_program ||
        !tc_ingress_program || !tc_egress_program) {
        error = "BPF 对象中缺少 XDP/TC 数据面程序";
        last_error_ = error;
        stop();
        return false;
    }

    program_fd = bpf_program__fd(program);
    core_program_fd = bpf_program__fd(core_program);
    post_program_fd = bpf_program__fd(post_program);
    cache_program_fd = bpf_program__fd(cache_program);
    tc_ingress_fd = bpf_program__fd(tc_ingress_program);
    tc_egress_fd = bpf_program__fd(tc_egress_program);
    config_map_fd_ = bpf_object__find_map_fd_by_name(object_, "config_map");
    whitelist_map_fd_ = bpf_object__find_map_fd_by_name(object_, "whitelist_v4");
    blacklist_map_fd_ = bpf_object__find_map_fd_by_name(object_, "blacklist_v4");
    geoip_map_fd_ = bpf_object__find_map_fd_by_name(object_, "geoip_v4");
    dpi_rules_map_fd_ = bpf_object__find_map_fd_by_name(object_, "dpi_rules");
    dpi_source_rates_map_fd_ = bpf_object__find_map_fd_by_name(object_, "dpi_source_rates");
    dpi_global_rates_map_fd_ = bpf_object__find_map_fd_by_name(object_, "dpi_global_rates");
    dpi_allowlist_map_fd_ = bpf_object__find_map_fd_by_name(object_, "dpi_allowlist");
    port_rate_policies_map_fd_ = bpf_object__find_map_fd_by_name(object_, "port_rate_policies");
    port_rate_sources_map_fd_ = bpf_object__find_map_fd_by_name(object_, "port_rate_sources");
    trust_clients_map_fd_ = bpf_object__find_map_fd_by_name(object_, "trust_clients");
    failsafe_states_map_fd_ = bpf_object__find_map_fd_by_name(object_, "failsafe_states");
    core_programs_map_fd_ = bpf_object__find_map_fd_by_name(object_, "core_programs");
    endpoints_map_fd_ = bpf_object__find_map_fd_by_name(object_, "endpoints");
    query_cache_map_fd_ = bpf_object__find_map_fd_by_name(object_, "query_cache");
    forward_rules_map_fd_ = bpf_object__find_map_fd_by_name(object_, "forward_rules");
    forward_allocators_map_fd_ = bpf_object__find_map_fd_by_name(object_, "forward_allocators");
    capture_events_map_fd_ = bpf_object__find_map_fd_by_name(object_, "capture_events");
    stats_map_fd_ = bpf_object__find_map_fd_by_name(object_, "stats_map");
    qconnect_allowlist_map_fd_ = bpf_object__find_map_fd_by_name(object_, "qconnect_allowlist");
    overview_clients_map_fd_ = bpf_object__find_map_fd_by_name(object_, "overview_clients");
    bans_map_fd_ = bpf_object__find_map_fd_by_name(object_, "bans");
    client_states_map_fd_ = bpf_object__find_map_fd_by_name(object_, "client_states");
    adaptive_states_map_fd_ = bpf_object__find_map_fd_by_name(object_, "adaptive_states");
    forward_connections_map_fd_ = bpf_object__find_map_fd_by_name(object_, "forward_connections");
    tc_forward_reverse_map_fd_ = bpf_object__find_map_fd_by_name(object_, "tc_forward_reverse");

    if (program_fd < 0 || core_program_fd < 0 || post_program_fd < 0 || cache_program_fd < 0 ||
        tc_ingress_fd < 0 || tc_egress_fd < 0 ||
        config_map_fd_ < 0 || whitelist_map_fd_ < 0 ||
        blacklist_map_fd_ < 0 || geoip_map_fd_ < 0 || dpi_rules_map_fd_ < 0 ||
        dpi_source_rates_map_fd_ < 0 || dpi_global_rates_map_fd_ < 0 ||
        dpi_allowlist_map_fd_ < 0 || port_rate_policies_map_fd_ < 0 ||
        port_rate_sources_map_fd_ < 0 || trust_clients_map_fd_ < 0 ||
        failsafe_states_map_fd_ < 0 || core_programs_map_fd_ < 0 ||
        endpoints_map_fd_ < 0 || query_cache_map_fd_ < 0 ||
        forward_rules_map_fd_ < 0 || forward_allocators_map_fd_ < 0 ||
        capture_events_map_fd_ < 0 || stats_map_fd_ < 0 ||
        qconnect_allowlist_map_fd_ < 0 || overview_clients_map_fd_ < 0 ||
        bans_map_fd_ < 0 || client_states_map_fd_ < 0 || adaptive_states_map_fd_ < 0 ||
        forward_connections_map_fd_ < 0 || tc_forward_reverse_map_fd_ < 0) {
        error = "XDP 对象缺少必需的程序或 BPF map";
        last_error_ = error;
        stop();
        return false;
    }

    const std::uint32_t core_index = 0;
    const std::uint32_t post_index = 1;
    const std::uint32_t cache_index = 2;
    if (bpf_map_update_elem(core_programs_map_fd_, &core_index, &core_program_fd, BPF_ANY) != 0) {
        error = "配置 XDP 核心尾调用失败: " + std::string(std::strerror(errno));
        last_error_ = error;
        stop();
        return false;
    }
    if (bpf_map_update_elem(core_programs_map_fd_, &post_index, &post_program_fd, BPF_ANY) != 0) {
        error = "配置 XDP 后处理尾调用失败: " + std::string(std::strerror(errno));
        last_error_ = error;
        stop();
        return false;
    }
    if (bpf_map_update_elem(core_programs_map_fd_, &cache_index, &cache_program_fd, BPF_ANY) != 0) {
        error = "配置 XDP 缓存尾调用失败: " + std::string(std::strerror(errno));
        last_error_ = error;
        stop();
        return false;
    }

    if (!attach_program(config, program_fd, error)) {
        last_error_ = error;
        stop();
        return false;
    }

    if (!attach_tc_programs(config, tc_ingress_fd, tc_egress_fd, error)) {
        last_error_ = error;
        stop();
        return false;
    }

    if (!update_maps(config, error)) {
        last_error_ = error;
        stop();
        return false;
    }

    capture_max_events_ = config.packet_capture.max_events;
    if (!start_capture_reader(error)) {
        last_error_ = error;
        stop();
        return false;
    }

    configured_interfaces_.assign(1, config.interface_name);
    if (config.port_forwarding.enabled)
        configured_interfaces_.insert(configured_interfaces_.end(),
                                      config.port_forwarding.interfaces.begin(),
                                      config.port_forwarding.interfaces.end());
    last_error_.clear();
    have_previous_stats_ = false;
    return true;
}

bool BpfManager::attach_program(const AppConfig &config, int program_fd, std::string &error)
{
    struct bpf_prog_info program_info {};
    std::uint32_t program_info_size = sizeof(program_info);

    if (bpf_obj_get_info_by_fd(program_fd, &program_info, &program_info_size) != 0 || program_info.id == 0) {
        error = "无法读取待附加 XDP 程序的 ID: " + std::string(std::strerror(errno));
        return false;
    }
    program_id_ = program_info.id;

    auto attach_one = [&](const std::string &name) -> bool {
        const int interface_index = static_cast<int>(if_nametoindex(name.c_str()));
        if (interface_index == 0) {
            error = "找不到网卡: " + name;
            return false;
        }
        auto try_attach = [&](std::uint32_t mode, const char *mode_name) {
        const std::uint32_t flags = mode | XDP_FLAGS_UPDATE_IF_NOEXIST;
        const int result = bpf_xdp_attach(interface_index, program_fd, flags, nullptr);
        if (result == 0) {
            attachments_.push_back({name, interface_index, mode, mode_name});
        }
        return result;
        };

        int result;
        if (config.xdp_mode == "generic") result = try_attach(XDP_FLAGS_SKB_MODE, "generic");
        else if (config.xdp_mode == "native") result = try_attach(XDP_FLAGS_DRV_MODE, "native");
        else {
            result = try_attach(XDP_FLAGS_DRV_MODE, "native");
            if (result == -EOPNOTSUPP || result == -ENOTSUP || result == -EINVAL)
                result = try_attach(XDP_FLAGS_SKB_MODE, "generic");
        }

        if (result != 0) {
            error = libbpf_error("附加 XDP 程序到 " + name + " 失败", result);
            if (result == -EEXIST || result == -EBUSY)
                error += "；该网卡可能已经附加了其他 XDP 程序";
            return false;
        }
        return true;
    };

    if (!attach_one(config.interface_name))
        return false;
    if (config.port_forwarding.enabled) {
        for (const auto &name : config.port_forwarding.interfaces)
            if (!attach_one(name)) return false;
    }
    attached_ = !attachments_.empty();
    return true;
}

bool BpfManager::attach_tc_programs(const AppConfig &config, int ingress_fd, int egress_fd,
                                    std::string &error)
{
    constexpr std::uint32_t handle = 0x4c46U;
    constexpr std::uint32_t priority = 50U;
    const bool needed = config.port_forwarding.enabled &&
        std::any_of(config.port_forwarding.rules.begin(), config.port_forwarding.rules.end(),
                    [](const PortForwardRule &rule) {
                        return rule.enabled && rule.dataplane == "tc_nat";
                    });
    if (!needed)
        return true;

    std::vector<std::string> interfaces{config.interface_name};
    interfaces.insert(interfaces.end(), config.port_forwarding.interfaces.begin(),
                      config.port_forwarding.interfaces.end());
    for (const auto &name : interfaces) {
        const int ifindex = static_cast<int>(if_nametoindex(name.c_str()));
        if (!ifindex) {
            error = "找不到 TC 转发网卡: " + name;
            return false;
        }
        struct bpf_tc_hook create_hook {};
        create_hook.sz = sizeof(create_hook);
        create_hook.ifindex = ifindex;
        create_hook.attach_point = static_cast<enum bpf_tc_attach_point>(
            BPF_TC_INGRESS | BPF_TC_EGRESS);
        int result = bpf_tc_hook_create(&create_hook);
        if (result && result != -EEXIST) {
            error = libbpf_error("创建 TC clsact hook 失败 (" + name + ")", result);
            return false;
        }

        auto attach_one = [&](enum bpf_tc_attach_point point, int program_fd,
                              const char *direction) {
            struct bpf_tc_hook hook {};
            hook.sz = sizeof(hook);
            hook.ifindex = ifindex;
            hook.attach_point = point;
            struct bpf_tc_opts options {};
            options.sz = sizeof(options);
            options.prog_fd = program_fd;
            options.handle = handle;
            options.priority = priority;
            bpf_tc_detach(&hook, &options);
            const int attach_result = bpf_tc_attach(&hook, &options);
            if (attach_result) {
                error = libbpf_error(std::string("附加 TC ") + direction + " 程序失败 (" +
                                     name + ")", attach_result);
                return false;
            }
            return true;
        };
        if (!attach_one(BPF_TC_INGRESS, ingress_fd, "ingress") ||
            !attach_one(BPF_TC_EGRESS, egress_fd, "egress"))
            return false;
        tc_interface_indices_.push_back(ifindex);
    }
    return true;
}

bool BpfManager::replace_cidr_map(int map_fd, const std::vector<std::string> &cidrs, std::string &error)
{
    std::vector<struct filter_cidr_key> existing;
    struct filter_cidr_key current {};
    struct filter_cidr_key next {};

    if (bpf_map_get_next_key(map_fd, nullptr, &current) == 0) {
        existing.push_back(current);
        while (bpf_map_get_next_key(map_fd, &current, &next) == 0) {
            existing.push_back(next);
            current = next;
        }
    }

    for (const auto &key : existing) {
        if (bpf_map_delete_elem(map_fd, &key) != 0 && errno != ENOENT) {
            error = "清空 CIDR map 失败: " + std::string(std::strerror(errno));
            return false;
        }
    }

    const std::uint8_t value = 1;
    for (const auto &cidr : cidrs) {
        std::string parse_error;
        auto parsed = parse_ipv4_cidr(cidr, parse_error);
        if (!parsed) {
            error = parse_error;
            return false;
        }
        if (bpf_map_update_elem(map_fd, &parsed->key, &value, BPF_ANY) != 0) {
            error = "写入 CIDR map 失败 (" + cidr + "): " + std::strerror(errno);
            return false;
        }
    }

    return true;
}

bool BpfManager::replace_dpi_maps(const AppConfig &config, std::string &error)
{
    auto clear_hash = [&](int fd, std::size_t key_size, const char *name) {
        std::vector<std::vector<std::uint8_t>> keys;
        std::vector<std::uint8_t> current(key_size);
        std::vector<std::uint8_t> next(key_size);
        if (bpf_map_get_next_key(fd, nullptr, current.data()) == 0) {
            keys.push_back(current);
            while (bpf_map_get_next_key(fd, current.data(), next.data()) == 0) {
                keys.push_back(next);
                current = next;
            }
        }
        for (const auto &key : keys) {
            if (bpf_map_delete_elem(fd, key.data()) != 0 && errno != ENOENT) {
                error = std::string("清空 ") + name + " map 失败: " + std::strerror(errno);
                return false;
            }
        }
        return true;
    };
    if (!clear_hash(dpi_source_rates_map_fd_, sizeof(struct filter_dpi_source_key),
                    "DPI 来源状态") ||
        !clear_hash(dpi_allowlist_map_fd_, sizeof(struct filter_dpi_source_key),
                    "DPI 临时白名单"))
        return false;

    for (std::uint32_t index = 0; index < FILTER_MAX_DPI_RULES; ++index) {
        struct filter_dpi_rate_value rate {};
        if (bpf_map_update_elem(dpi_global_rates_map_fd_, &index, &rate, BPF_ANY) != 0) {
            error = "重置 DPI 全局速率 map 失败: " + std::string(std::strerror(errno));
            return false;
        }
        struct filter_dpi_rule value {};
        if (index < config.dpi_protection.rules.size()) {
            const auto &rule = config.dpi_protection.rules[index];
            std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> bytes {};
            std::array<std::uint8_t, FILTER_DPI_PATTERN_MAX> mask {};
            std::uint8_t length = 0;
            if (!compile_dpi_pattern(rule.pattern, bytes, mask, length, error))
                return false;
            value.generation = config.generation;
            value.per_ip_pps = rule.per_ip_pps;
            value.global_pps = rule.global_pps;
            value.ban_seconds = rule.ban_seconds;
            value.gate_min_ms = rule.gate_min_ms;
            value.gate_max_ms = rule.gate_max_ms;
            value.gate_allow_seconds = rule.gate_allow_seconds;
            value.length_value = rule.length_value;
            value.port = rule.port;
            value.enabled = rule.enabled;
            value.protocol = rule.protocol == "tcp" ? IPPROTO_TCP : IPPROTO_UDP;
            value.match_mode = rule.match_mode == "exact" ? FILTER_DPI_MATCH_EXACT :
                                                             FILTER_DPI_MATCH_CONTAINS;
            value.length_op = rule.length_op == "eq" ? FILTER_DPI_LENGTH_EQUAL :
                              rule.length_op == "lt" ? FILTER_DPI_LENGTH_LESS :
                              rule.length_op == "gt" ? FILTER_DPI_LENGTH_GREATER :
                                                        FILTER_DPI_LENGTH_ANY;
            value.action = rule.action == "ban" ? FILTER_DPI_ACTION_BAN :
                           rule.action == "gate" ? FILTER_DPI_ACTION_GATE :
                                                   FILTER_DPI_ACTION_DROP;
            value.gate_attempts = static_cast<std::uint8_t>(rule.gate_attempts);
            value.pattern_len = length;
            std::copy(bytes.begin(), bytes.end(), value.pattern);
            std::copy(mask.begin(), mask.end(), value.pattern_mask);
            for (std::uint8_t byte = 0; byte < length; ++byte) {
                if (mask[byte]) {
                    value.anchor_offset = byte;
                    value.anchor_byte = bytes[byte];
                    break;
                }
            }
        }
        if (bpf_map_update_elem(dpi_rules_map_fd_, &index, &value, BPF_ANY) != 0) {
            error = "写入 DPI 规则 map 失败 (#" + std::to_string(index + 1) + "): " +
                    std::strerror(errno);
            return false;
        }
    }
    return true;
}

bool BpfManager::replace_port_rate_map(const AppConfig &config, std::string &error)
{
    std::vector<struct filter_port_rate_key> keys;
    struct filter_port_rate_key current {};
    struct filter_port_rate_key next {};
    if (bpf_map_get_next_key(port_rate_sources_map_fd_, nullptr, &current) == 0) {
        keys.push_back(current);
        while (bpf_map_get_next_key(port_rate_sources_map_fd_, &current, &next) == 0) {
            keys.push_back(next);
            current = next;
        }
    }
    for (const auto &key : keys) {
        if (bpf_map_delete_elem(port_rate_sources_map_fd_, &key) != 0 && errno != ENOENT) {
            error = "清空端口速率来源 map 失败: " + std::string(std::strerror(errno));
            return false;
        }
    }
    for (std::size_t index = 0; index < config.port_rate_protection.rules.size(); ++index) {
        const auto &rule = config.port_rate_protection.rules[index];
        if (!rule.enabled)
            continue;
        struct filter_port_rate_policy policy {};
        policy.generation = config.generation;
        policy.max_packets = rule.max_packets;
        policy.window_seconds = rule.window_seconds;
        policy.ban_seconds = rule.ban_seconds;
        policy.enabled = 1;
        policy.action = rule.action == "ban" ? FILTER_PORT_RATE_ACTION_BAN :
                                                FILTER_PORT_RATE_ACTION_DROP;
        policy.rule_id = static_cast<std::uint16_t>(index);
        for (const auto &range : rule.ports) {
            for (std::uint32_t port = range.from; port <= range.to; ++port) {
                const std::uint32_t key = port;
                if (bpf_map_update_elem(port_rate_policies_map_fd_, &key, &policy, BPF_ANY) != 0) {
                    error = "写入端口速率策略 map 失败 (" + std::to_string(port) + "): " +
                            std::strerror(errno);
                    return false;
                }
            }
        }
    }
    return true;
}

bool BpfManager::replace_geoip_map(const AppConfig &config, std::string &error)
{
    if (!replace_cidr_map(geoip_map_fd_, {}, error))
        return false;
    geoip_prefix_count_ = 0;
    if (!config.geoip.enabled)
        return true;

    std::vector<struct filter_cidr_key> cidrs;
    GeoIpDatabaseInfo info;
    if (!load_geoip_cidrs(config.geoip.database_file, config.geoip.countries,
                          cidrs, info, error))
        return false;
    const std::uint8_t value = 1;
    for (const auto &cidr : cidrs) {
        if (bpf_map_update_elem(geoip_map_fd_, &cidr, &value, BPF_ANY) != 0) {
            error = "写入 GeoIP2 LPM map 失败: " + std::string(std::strerror(errno));
            return false;
        }
    }
    geoip_prefix_count_ = cidrs.size();
    return true;
}

bool BpfManager::update_maps(const AppConfig &config, std::string &error)
{
    const std::uint32_t zero = 0;

    if (!clear_query_cache(error) ||
        !replace_cidr_map(whitelist_map_fd_, config.whitelist, error) ||
        !replace_cidr_map(blacklist_map_fd_, config.blacklist, error) ||
        !replace_geoip_map(config, error) ||
        !replace_port_rate_map(config, error) ||
        !replace_dpi_maps(config, error) ||
        !replace_endpoint_map(config, error) ||
        !replace_forward_rule_maps(config, error))
        return false;

    const struct filter_config bpf_config = to_bpf_config(config);
    if (bpf_map_update_elem(config_map_fd_, &zero, &bpf_config, BPF_ANY) != 0) {
        error = "更新 XDP 配置失败: " + std::string(std::strerror(errno));
        return false;
    }

    return true;
}

bool BpfManager::write_query_cache(const QueryCacheEndpoint &endpoint,
                                   a2s::QueryType type,
                                   const std::vector<std::uint8_t> &payload,
                                   std::uint64_t hard_expiry_ns,
                                   std::uint32_t generation,
                                   std::string &error)
{
    error.clear();
    if (!attached_ || query_cache_map_fd_ < 0) {
        error = "XDP 尚未附加";
        return false;
    }
    if (payload.empty() || payload.size() > FILTER_MAX_CACHE_PAYLOAD) {
        error = "缓存 payload 长度无效";
        return false;
    }
    in_addr address {};
    if (inet_pton(AF_INET, endpoint.frontend_ip.c_str(), &address) != 1) {
        error = "无效 frontend IPv4 地址";
        return false;
    }
    struct filter_cache_key key {};
    struct filter_cache_value value {};
    key.frontend_addr = address.s_addr;
    key.frontend_port = endpoint.frontend_port;
    key.query_type = static_cast<std::uint8_t>(type);
    value.hard_expiry_ns = hard_expiry_ns;
    value.generation = generation;
    value.payload_len = static_cast<std::uint16_t>(payload.size());
    std::memcpy(value.payload, payload.data(), payload.size());
    if (bpf_map_update_elem(query_cache_map_fd_, &key, &value, BPF_ANY) != 0) {
        error = "写入 query_cache map 失败: " + std::string(std::strerror(errno));
        return false;
    }
    return true;
}

bool BpfManager::erase_query_cache(const QueryCacheEndpoint &endpoint,
                                   a2s::QueryType type, std::string &error)
{
    error.clear();
    if (query_cache_map_fd_ < 0)
        return true;
    in_addr address {};
    if (inet_pton(AF_INET, endpoint.frontend_ip.c_str(), &address) != 1) {
        error = "无效 frontend IPv4 地址";
        return false;
    }
    struct filter_cache_key key {};
    key.frontend_addr = address.s_addr;
    key.frontend_port = endpoint.frontend_port;
    key.query_type = static_cast<std::uint8_t>(type);
    if (bpf_map_delete_elem(query_cache_map_fd_, &key) != 0 && errno != ENOENT) {
        error = "删除 query_cache map 条目失败: " + std::string(std::strerror(errno));
        return false;
    }
    return true;
}

bool BpfManager::clear_query_cache(std::string &error)
{
    error.clear();
    if (query_cache_map_fd_ < 0)
        return true;
    std::vector<struct filter_cache_key> keys;
    struct filter_cache_key current {};
    struct filter_cache_key next {};
    if (bpf_map_get_next_key(query_cache_map_fd_, nullptr, &current) == 0) {
        keys.push_back(current);
        while (bpf_map_get_next_key(query_cache_map_fd_, &current, &next) == 0) {
            keys.push_back(next);
            current = next;
        }
    }
    for (const auto &key : keys) {
        if (bpf_map_delete_elem(query_cache_map_fd_, &key) != 0 && errno != ENOENT) {
            error = "清空 query_cache map 失败: " + std::string(std::strerror(errno));
            return false;
        }
    }
    return true;
}

nlohmann::json BpfManager::qconnect_allowlist_json() const
{
    nlohmann::json entries = nlohmann::json::array();
    if (!attached_ || qconnect_allowlist_map_fd_ < 0)
        return {{"entries", std::move(entries)}, {"count", 0}};

    struct timespec monotonic {};
    clock_gettime(CLOCK_MONOTONIC, &monotonic);
    const std::uint64_t now_ns = static_cast<std::uint64_t>(monotonic.tv_sec) * 1000000000ULL +
                                 static_cast<std::uint64_t>(monotonic.tv_nsec);
    const auto unix_now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::uint32_t key = 0;
    if (bpf_map_get_next_key(qconnect_allowlist_map_fd_, nullptr, &key) == 0) {
        while (true) {
            struct filter_qconnect_allow_value value {};
            if (bpf_map_lookup_elem(qconnect_allowlist_map_fd_, &key, &value) == 0 &&
                value.expires_ns > now_ns) {
                char address[INET_ADDRSTRLEN] {};
                inet_ntop(AF_INET, &key, address, sizeof(address));
                const std::uint64_t remaining = (value.expires_ns - now_ns) / 1000000000ULL;
                entries.push_back({{"ip", address}, {"remaining_seconds", remaining},
                                   {"expires_unix_ms", unix_now_ms + remaining * 1000ULL}});
            }
            std::uint32_t next = 0;
            if (bpf_map_get_next_key(qconnect_allowlist_map_fd_, &key, &next) != 0)
                break;
            key = next;
        }
    }
    std::sort(entries.begin(), entries.end(), [](const nlohmann::json &left,
                                                  const nlohmann::json &right) {
        return left.at("remaining_seconds").get<std::uint64_t>() <
               right.at("remaining_seconds").get<std::uint64_t>();
    });
    return {{"entries", entries}, {"count", entries.size()}};
}

bool BpfManager::revoke_qconnect_access(const std::string &ip, std::string &error)
{
    error.clear();
    if (qconnect_allowlist_map_fd_ < 0)
        return true;
    std::uint32_t address = 0;
    if (inet_pton(AF_INET, ip.c_str(), &address) != 1) {
        error = "无效 IPv4 地址: " + ip;
        return false;
    }
    if (bpf_map_delete_elem(qconnect_allowlist_map_fd_, &address) != 0 && errno != ENOENT) {
        error = "撤销 QConnect 临时白名单失败: " + std::string(std::strerror(errno));
        return false;
    }
    return true;
}

bool BpfManager::clear_qconnect_access(std::string &error)
{
    error.clear();
    if (qconnect_allowlist_map_fd_ < 0)
        return true;
    std::vector<std::uint32_t> keys;
    std::uint32_t current = 0;
    std::uint32_t next = 0;
    if (bpf_map_get_next_key(qconnect_allowlist_map_fd_, nullptr, &current) == 0) {
        keys.push_back(current);
        while (bpf_map_get_next_key(qconnect_allowlist_map_fd_, &current, &next) == 0) {
            keys.push_back(next);
            current = next;
        }
    }
    for (const auto key : keys) {
        if (bpf_map_delete_elem(qconnect_allowlist_map_fd_, &key) != 0 && errno != ENOENT) {
            error = "清空 QConnect 临时白名单失败: " + std::string(std::strerror(errno));
            return false;
        }
    }
    return true;
}

nlohmann::json BpfManager::bans_json() const
{
    nlohmann::json entries = nlohmann::json::array();
    std::set<std::uint32_t> banned_addresses;
    if (!attached_ || bans_map_fd_ < 0)
        return {{"entries", std::move(entries)}, {"count", 0}, {"ip_count", 0}};

    struct timespec monotonic {};
    clock_gettime(CLOCK_MONOTONIC, &monotonic);
    const std::uint64_t now_ns = static_cast<std::uint64_t>(monotonic.tv_sec) * 1000000000ULL +
                                 static_cast<std::uint64_t>(monotonic.tv_nsec);
    const auto unix_now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    struct filter_client_key key {};
    if (bpf_map_get_next_key(bans_map_fd_, nullptr, &key) == 0) {
        while (true) {
            BanMapValue value {};
            if (bpf_map_lookup_elem(bans_map_fd_, &key, &value) == 0 && value.until_ns > now_ns) {
                banned_addresses.insert(key.src_addr);
                char source[INET_ADDRSTRLEN] {};
                char destination[INET_ADDRSTRLEN] {};
                inet_ntop(AF_INET, &key.src_addr, source, sizeof(source));
                inet_ntop(AF_INET, &key.dst_addr, destination, sizeof(destination));
                const std::uint64_t remaining = (value.until_ns - now_ns) / 1000000000ULL;
                entries.push_back({{"ip", source}, {"destination_ip", destination},
                                   {"destination_port", key.dst_port},
                                   {"reason_bits", value.reasons},
                                   {"reasons", ban_reason_names(value.reasons)},
                                   {"remaining_seconds", remaining},
                                   {"expires_unix_ms", unix_now_ms + remaining * 1000ULL}});
            }
            struct filter_client_key next {};
            if (bpf_map_get_next_key(bans_map_fd_, &key, &next) != 0)
                break;
            key = next;
        }
    }
    std::sort(entries.begin(), entries.end(), [](const nlohmann::json &left,
                                                  const nlohmann::json &right) {
        return left.at("remaining_seconds").get<std::uint64_t>() <
               right.at("remaining_seconds").get<std::uint64_t>();
    });
    return {{"entries", entries}, {"count", entries.size()},
            {"ip_count", banned_addresses.size()}};
}

bool BpfManager::clear_bans(const std::string &ip, std::string &error)
{
    error.clear();
    if (bans_map_fd_ < 0)
        return true;
    std::uint32_t address = 0;
    if (!ip.empty() && inet_pton(AF_INET, ip.c_str(), &address) != 1) {
        error = "无效 IPv4 地址: " + ip;
        return false;
    }
    std::vector<struct filter_client_key> keys;
    struct filter_client_key current {};
    struct filter_client_key next {};
    if (bpf_map_get_next_key(bans_map_fd_, nullptr, &current) == 0) {
        if (ip.empty() || current.src_addr == address)
            keys.push_back(current);
        while (bpf_map_get_next_key(bans_map_fd_, &current, &next) == 0) {
            if (ip.empty() || next.src_addr == address)
                keys.push_back(next);
            current = next;
        }
    }
    for (const auto &key : keys) {
        if (bpf_map_delete_elem(bans_map_fd_, &key) != 0 && errno != ENOENT) {
            error = "清空临时黑名单失败: " + std::string(std::strerror(errno));
            return false;
        }
    }
    return true;
}

bool BpfManager::replace_endpoint_map(const AppConfig &config, std::string &error)
{
    std::vector<struct filter_endpoint_key> existing;
    struct filter_endpoint_key current {};
    struct filter_endpoint_key next {};

    if (bpf_map_get_next_key(endpoints_map_fd_, nullptr, &current) == 0) {
        existing.push_back(current);
        while (bpf_map_get_next_key(endpoints_map_fd_, &current, &next) == 0) {
            existing.push_back(next);
            current = next;
        }
    }
    for (const auto &key : existing) {
        if (bpf_map_delete_elem(endpoints_map_fd_, &key) != 0 && errno != ENOENT) {
            error = "清空 frontend endpoint map 失败: " + std::string(std::strerror(errno));
            return false;
        }
    }

    for (const auto &endpoint : config.query_cache.endpoints) {
        in_addr address {};
        if (inet_pton(AF_INET, endpoint.frontend_ip.c_str(), &address) != 1) {
            error = "无效 frontend IPv4 地址: " + endpoint.frontend_ip;
            return false;
        }
        struct filter_endpoint_key key {};
        struct filter_endpoint_value value {};
        key.addr = address.s_addr;
        key.port = endpoint.frontend_port;
        value.generation = config.generation;
        if (endpoint.cache_info)
            value.flags |= FILTER_ENDPOINT_CACHE_INFO;
        if (endpoint.cache_player)
            value.flags |= FILTER_ENDPOINT_CACHE_PLAYER;
        if (endpoint.cache_rules)
            value.flags |= FILTER_ENDPOINT_CACHE_RULES;
        if (bpf_map_update_elem(endpoints_map_fd_, &key, &value, BPF_ANY) != 0) {
            error = "写入 frontend endpoint map 失败 (" + endpoint.frontend_ip + ":" +
                    std::to_string(endpoint.frontend_port) + "): " + std::strerror(errno);
            return false;
        }
    }
    return true;
}

bool BpfManager::replace_forward_rule_maps(const AppConfig &config, std::string &error)
{
    std::vector<struct filter_forward_rule_key> keys;
    struct filter_forward_rule_key current {};
    struct filter_forward_rule_key next {};
    if (bpf_map_get_next_key(forward_rules_map_fd_, nullptr, &current) == 0) {
        keys.push_back(current);
        while (bpf_map_get_next_key(forward_rules_map_fd_, &current, &next) == 0) {
            keys.push_back(next);
            current = next;
        }
    }
    for (const auto &key : keys) {
        if ((bpf_map_delete_elem(forward_rules_map_fd_, &key) != 0 && errno != ENOENT) ||
            (bpf_map_delete_elem(forward_allocators_map_fd_, &key) != 0 && errno != ENOENT)) {
            error = "清空端口转发 map 失败: " + std::string(std::strerror(errno));
            return false;
        }
    }
    if (!config.port_forwarding.enabled)
        return true;

    for (const auto &rule : config.port_forwarding.rules) {
        if (!rule.enabled)
            continue;
        in_addr bind {};
        in_addr backend {};
        if (inet_pton(AF_INET, rule.bind_ip.c_str(), &bind) != 1 ||
            inet_pton(AF_INET, rule.backend_ip.c_str(), &backend) != 1) {
            error = "端口转发规则包含无效 IPv4 地址";
            return false;
        }
        struct filter_forward_rule_key key {};
        key.bind_addr = bind.s_addr;
        key.bind_port = rule.bind_port;
        key.protocol = rule.protocol == "tcp" ? IPPROTO_TCP : IPPROTO_UDP;
        struct filter_forward_rule_value value {};
        value.backend_addr = backend.s_addr;
        value.backend_port = rule.backend_port;
        value.generation = config.generation;
        value.dataplane = rule.dataplane == "tc_nat" ? FILTER_FORWARD_TC_NAT :
                                                       FILTER_FORWARD_XDP_ROUTE;
        struct filter_forward_allocator allocator {};
        allocator.cursor = static_cast<std::uint32_t>(rule.bind_port) ^ ntohl(bind.s_addr);
        if (bpf_map_update_elem(forward_rules_map_fd_, &key, &value, BPF_ANY) != 0 ||
            bpf_map_update_elem(forward_allocators_map_fd_, &key, &allocator, BPF_ANY) != 0) {
            error = "写入端口转发 map 失败 (" + rule.bind_ip + ":" +
                    std::to_string(rule.bind_port) + "/" + rule.protocol + "): " +
                    std::strerror(errno);
            return false;
        }
    }
    return true;
}

int BpfManager::handle_capture_event(void *context, void *data, std::size_t size)
{
    auto *manager = static_cast<BpfManager *>(context);
    if (!manager || size < sizeof(struct filter_capture_event))
        return 0;
    CaptureRecord record {};
    record.received_unix_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    std::memcpy(&record.event, data, sizeof(record.event));
    std::lock_guard lock(manager->capture_mutex_);
    record.id = manager->next_capture_id_++;
    manager->capture_records_.push_back(record);
    while (manager->capture_records_.size() > manager->capture_max_events_)
        manager->capture_records_.pop_front();
    return 0;
}

bool BpfManager::start_capture_reader(std::string &error)
{
    if (capture_ring_)
        return true;
    capture_ring_ = ring_buffer__new(capture_events_map_fd_, handle_capture_event, this, nullptr);
    if (!capture_ring_) {
        error = "创建抓包 ring buffer 读取器失败: " + std::string(std::strerror(errno));
        return false;
    }
    capture_reader_running_.store(true);
    capture_reader_thread_ = std::thread([this] {
        while (capture_reader_running_.load()) {
            const int result = ring_buffer__poll(capture_ring_, 100);
            if (result < 0 && result != -EINTR)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    });
    return true;
}

void BpfManager::stop_capture_reader()
{
    capture_reader_running_.store(false);
    if (capture_reader_thread_.joinable())
        capture_reader_thread_.join();
    if (capture_ring_)
        ring_buffer__free(capture_ring_);
    capture_ring_ = nullptr;
}

nlohmann::json BpfManager::capture_events_json(std::uint64_t after, std::size_t limit) const
{
    limit = std::clamp<std::size_t>(limit, 1, 500);
    nlohmann::json events = nlohmann::json::array();
    std::lock_guard lock(capture_mutex_);
    for (const auto &record : capture_records_) {
        if (record.id <= after)
            continue;
        char source[INET_ADDRSTRLEN] {};
        char destination[INET_ADDRSTRLEN] {};
        char interface_name[IF_NAMESIZE] {};
        inet_ntop(AF_INET, &record.event.src_addr, source, sizeof(source));
        inet_ntop(AF_INET, &record.event.dst_addr, destination, sizeof(destination));
        if_indextoname(record.event.ifindex, interface_name);
        std::ostringstream packet_hex;
        std::ostringstream packet_hex_compact;
        packet_hex << std::hex << std::setfill('0');
        packet_hex_compact << std::hex << std::setfill('0');
        const std::size_t captured = std::min<std::size_t>(
            record.event.captured_len, FILTER_CAPTURE_SNAPLEN);
        for (std::size_t index = 0; index < captured; ++index) {
            if (index) packet_hex << ' ';
            packet_hex << std::setw(2) << static_cast<unsigned>(record.event.packet_data[index]);
            packet_hex_compact << std::setw(2)
                               << static_cast<unsigned>(record.event.packet_data[index]);
        }
        events.push_back({
            {"id", record.id}, {"received_unix_ms", record.received_unix_ms},
            {"timestamp_ns", record.event.timestamp_ns}, {"ifindex", record.event.ifindex},
            {"interface", interface_name},
            {"protocol", record.event.protocol == IPPROTO_TCP ? "tcp" : "udp"},
            {"src_ip", source}, {"src_port", record.event.src_port},
            {"dst_ip", destination}, {"dst_port", record.event.dst_port},
            {"packet_len", record.event.packet_len},
            {"l4_len", record.event.l4_len},
            {"payload_len", record.event.payload_len},
            {"captured_len", captured}, {"truncated", record.event.truncated != 0},
            {"packet_hex", packet_hex.str()},
            {"packet_hex_compact", packet_hex_compact.str()},
            {"payload_hex", packet_hex.str()},
        });
        if (events.size() >= limit)
            break;
    }
    return {{"events", std::move(events)},
            {"latest_id", next_capture_id_ > 1 ? next_capture_id_ - 1 : 0}};
}

void BpfManager::clear_capture_events()
{
    std::lock_guard lock(capture_mutex_);
    capture_records_.clear();
}

void BpfManager::stop()
{
    stop_capture_reader();
    constexpr std::uint32_t tc_handle = 0x4c46U;
    constexpr std::uint32_t tc_priority = 50U;
    for (const int ifindex : tc_interface_indices_) {
        for (const auto point : {BPF_TC_INGRESS, BPF_TC_EGRESS}) {
            struct bpf_tc_hook hook {};
            hook.sz = sizeof(hook);
            hook.ifindex = ifindex;
            hook.attach_point = point;
            struct bpf_tc_opts options {};
            options.sz = sizeof(options);
            options.handle = tc_handle;
            options.priority = tc_priority;
            bpf_tc_detach(&hook, &options);
        }
    }
    tc_interface_indices_.clear();
    for (const auto &attachment : attachments_) {
        std::uint32_t current_id = 0;
        if (bpf_xdp_query_id(attachment.index, static_cast<int>(attachment.flags), &current_id) == 0 &&
            program_id_ != 0 && current_id == program_id_) {
            bpf_xdp_detach(attachment.index, attachment.flags, nullptr);
        }
    }

    if (object_)
        bpf_object__close(object_);

    object_ = nullptr;
    config_map_fd_ = -1;
    whitelist_map_fd_ = -1;
    blacklist_map_fd_ = -1;
    geoip_map_fd_ = -1;
    dpi_rules_map_fd_ = -1;
    dpi_source_rates_map_fd_ = -1;
    dpi_global_rates_map_fd_ = -1;
    dpi_allowlist_map_fd_ = -1;
    port_rate_policies_map_fd_ = -1;
    port_rate_sources_map_fd_ = -1;
    trust_clients_map_fd_ = -1;
    failsafe_states_map_fd_ = -1;
    core_programs_map_fd_ = -1;
    endpoints_map_fd_ = -1;
    query_cache_map_fd_ = -1;
    forward_rules_map_fd_ = -1;
    forward_allocators_map_fd_ = -1;
    capture_events_map_fd_ = -1;
    stats_map_fd_ = -1;
    qconnect_allowlist_map_fd_ = -1;
    overview_clients_map_fd_ = -1;
    bans_map_fd_ = -1;
    client_states_map_fd_ = -1;
    adaptive_states_map_fd_ = -1;
    forward_connections_map_fd_ = -1;
    tc_forward_reverse_map_fd_ = -1;
    attachments_.clear();
    program_id_ = 0;
    attached_ = false;
    geoip_prefix_count_ = 0;
    configured_interfaces_.clear();
    have_previous_stats_ = false;
    {
        std::lock_guard lock(overview_mutex_);
        overview_cache_time_ = {};
        overview_cache_ = {};
    }
}

bool BpfManager::read_stats(struct filter_stats &result, std::string &error) const
{
    result = {};
    if (!attached_ || stats_map_fd_ < 0)
        return true;

    const int cpu_count = libbpf_num_possible_cpus();
    if (cpu_count <= 0) {
        error = "无法读取 possible CPU 数量";
        return false;
    }

    const std::uint32_t zero = 0;
    std::vector<struct filter_stats> per_cpu(static_cast<std::size_t>(cpu_count));
    if (bpf_map_lookup_elem(stats_map_fd_, &zero, per_cpu.data()) != 0) {
        error = "读取统计 map 失败: " + std::string(std::strerror(errno));
        return false;
    }

    for (const auto &cpu_stats : per_cpu) {
        for (std::size_t index = 0; index < FILTER_STAT_COUNT; ++index)
            result.values[index] += cpu_stats.values[index];
    }
    return true;
}

nlohmann::json BpfManager::status_json() const
{
    nlohmann::json interfaces = nlohmann::json::array();
    for (const auto &attachment : attachments_)
        interfaces.push_back({{"name", attachment.name}, {"xdp_mode", attachment.mode}});
    return {
        {"attached", attached_},
        {"interface", attachments_.empty() ? "" : attachments_.front().name},
        {"xdp_mode", attachments_.empty() ? "" : attachments_.front().mode},
        {"interfaces", std::move(interfaces)},
        {"program_id", program_id_},
        {"geoip_prefixes", geoip_prefix_count_},
        {"error", last_error_},
    };
}

nlohmann::json BpfManager::overview_json()
{
    constexpr std::uint64_t active_window_ns = 60ULL * 1000000000ULL;
    constexpr std::size_t top_limit = 15;
    std::lock_guard lock(overview_mutex_);
    if (!overview_enabled_)
        return {{"enabled", false}, {"active_window_seconds", 60},
                {"qconnect_active_ips", 0}, {"a2s_active_ips", 0},
                {"qconnect_admitted_ips", 0},
                {"containers", {{"a2s", 0}, {"auto_protect", 0},
                                 {"qconnect", 0}, {"client_ip_packets", 0}}},
                {"top_query_ips", nlohmann::json::array()}};

    const auto steady_now = std::chrono::steady_clock::now();
    if (overview_cache_.is_object() && overview_cache_time_ != std::chrono::steady_clock::time_point{} &&
        steady_now - overview_cache_time_ < std::chrono::seconds(5))
        return overview_cache_;

    struct timespec clock_value {};
    clock_gettime(CLOCK_MONOTONIC, &clock_value);
    const std::uint64_t now_ns = static_cast<std::uint64_t>(clock_value.tv_sec) * 1000000000ULL +
                                 static_cast<std::uint64_t>(clock_value.tv_nsec);
    std::uint64_t qconnect_admitted = 0;
    std::uint64_t qconnect_active = 0;
    std::uint64_t a2s_active = 0;
    std::uint64_t a2s_sources = 0;
    std::uint64_t qconnect_sources = 0;

    if (attached_ && qconnect_allowlist_map_fd_ >= 0) {
        std::uint32_t key = 0;
        if (bpf_map_get_next_key(qconnect_allowlist_map_fd_, nullptr, &key) == 0) {
            while (true) {
                struct filter_qconnect_allow_value value {};
                if (bpf_map_lookup_elem(qconnect_allowlist_map_fd_, &key, &value) == 0 &&
                    value.expires_ns > now_ns)
                    ++qconnect_admitted;
                std::uint32_t next = 0;
                if (bpf_map_get_next_key(qconnect_allowlist_map_fd_, &key, &next) != 0)
                    break;
                key = next;
            }
        }
    }

    struct OverviewRow {
        std::uint32_t address;
        std::uint64_t a2s;
        std::uint64_t qconnect;
        std::uint64_t last_seen;
    };
    std::vector<OverviewRow> rows;
    if (attached_ && overview_clients_map_fd_ >= 0) {
        std::uint32_t key = 0;
        if (bpf_map_get_next_key(overview_clients_map_fd_, nullptr, &key) == 0) {
            while (true) {
                struct filter_overview_value value {};
                if (bpf_map_lookup_elem(overview_clients_map_fd_, &key, &value) == 0) {
                    if (value.a2s_queries) ++a2s_sources;
                    if (value.qconnect_queries) ++qconnect_sources;
                    if (value.last_a2s_ns && value.last_a2s_ns <= now_ns &&
                        now_ns - value.last_a2s_ns <= active_window_ns)
                        ++a2s_active;
                    if (value.last_qconnect_ns && value.last_qconnect_ns <= now_ns &&
                        now_ns - value.last_qconnect_ns <= active_window_ns)
                        ++qconnect_active;
                    rows.push_back({key, value.a2s_queries, value.qconnect_queries,
                                    value.last_seen_ns});
                }
                std::uint32_t next = 0;
                if (bpf_map_get_next_key(overview_clients_map_fd_, &key, &next) != 0)
                    break;
                key = next;
            }
        }
    }
    std::sort(rows.begin(), rows.end(), [](const OverviewRow &left, const OverviewRow &right) {
        const auto left_total = left.a2s + left.qconnect;
        const auto right_total = right.a2s + right.qconnect;
        return left_total != right_total ? left_total > right_total : left.address < right.address;
    });

    nlohmann::json top = nlohmann::json::array();
    for (std::size_t index = 0; index < std::min(top_limit, rows.size()); ++index) {
        char address[INET_ADDRSTRLEN] {};
        inet_ntop(AF_INET, &rows[index].address, address, sizeof(address));
        const std::uint64_t age = rows[index].last_seen && rows[index].last_seen <= now_ns
            ? (now_ns - rows[index].last_seen) / 1000000000ULL : 0;
        top.push_back({{"ip", address}, {"a2s_queries", rows[index].a2s},
                       {"qconnect_queries", rows[index].qconnect},
                       {"total_queries", rows[index].a2s + rows[index].qconnect},
                       {"last_seen_seconds_ago", age}});
    }
    overview_cache_ = {{"enabled", true}, {"active_window_seconds", 60},
                       {"qconnect_active_ips", qconnect_active},
                       {"qconnect_admitted_ips", qconnect_admitted},
                       {"a2s_active_ips", a2s_active},
                       {"containers", {
                           {"a2s", a2s_sources},
                           {"auto_protect", map_entry_count(adaptive_states_map_fd_,
                                                            sizeof(struct filter_endpoint_key))},
                           {"qconnect", qconnect_sources},
                           {"client_ip_packets", map_entry_count(client_states_map_fd_,
                                                                 sizeof(struct filter_client_key))},
                       }},
                       {"top_query_ips", std::move(top)}};
    overview_cache_time_ = steady_now;
    return overview_cache_;
}

nlohmann::json BpfManager::stats_json(std::uint64_t uptime_seconds, const AppConfig &config)
{
    struct filter_stats totals {};
    std::string error;
    nlohmann::json json = status_json();
    json["uptime_seconds"] = uptime_seconds;
    json["rate_calculation_mode"] = config.rate_calculation_mode;

    if (!read_stats(totals, error)) {
        json["stats_error"] = error;
        return json;
    }

    for (std::size_t index = 0; index < FILTER_STAT_COUNT; ++index)
        json[stat_names[index]] = totals.values[index];

    const auto now = std::chrono::steady_clock::now();
    double packets_per_second = 0.0;
    double bytes_per_second = 0.0;
    double large_packets_per_second = 0.0;
    double passed_per_second = 0.0;
    double dropped_per_second = 0.0;
    double a2s_per_second = 0.0;
    double a2s_dropped_per_second = 0.0;
    double qconnect_per_second = 0.0;
    double qconnect_dropped_per_second = 0.0;

    if (have_previous_stats_) {
        const double elapsed = std::chrono::duration<double>(now - previous_stats_time_).count();
        if (elapsed > 0.0) {
            packets_per_second = static_cast<double>(
                totals.values[FILTER_STAT_RX_PACKETS] - previous_stats_.values[FILTER_STAT_RX_PACKETS]) / elapsed;
            bytes_per_second = static_cast<double>(
                totals.values[FILTER_STAT_RX_BYTES] - previous_stats_.values[FILTER_STAT_RX_BYTES]) / elapsed;
            large_packets_per_second = static_cast<double>(
                counter_delta(totals.values[FILTER_STAT_LARGE_PACKETS],
                              previous_stats_.values[FILTER_STAT_LARGE_PACKETS])) / elapsed;
            passed_per_second = static_cast<double>(counter_delta(
                totals.values[FILTER_STAT_PASSED_PACKETS],
                previous_stats_.values[FILTER_STAT_PASSED_PACKETS])) / elapsed;
            dropped_per_second = static_cast<double>(counter_delta(
                totals.values[FILTER_STAT_DROPPED_PACKETS],
                previous_stats_.values[FILTER_STAT_DROPPED_PACKETS])) / elapsed;
            a2s_per_second = static_cast<double>(counter_delta(
                totals.values[FILTER_STAT_A2S_PACKETS],
                previous_stats_.values[FILTER_STAT_A2S_PACKETS])) / elapsed;
            const auto a2s_drops = totals.values[FILTER_STAT_DROP_A2S_GLOBAL_RATE] +
                                   totals.values[FILTER_STAT_DROP_A2S_IP_RATE] +
                                   totals.values[FILTER_STAT_DROP_CACHE_BUDGET] +
                                   totals.values[FILTER_STAT_DROP_CACHE_ONLY];
            const auto previous_a2s_drops = previous_stats_.values[FILTER_STAT_DROP_A2S_GLOBAL_RATE] +
                                            previous_stats_.values[FILTER_STAT_DROP_A2S_IP_RATE] +
                                            previous_stats_.values[FILTER_STAT_DROP_CACHE_BUDGET] +
                                            previous_stats_.values[FILTER_STAT_DROP_CACHE_ONLY];
            a2s_dropped_per_second = static_cast<double>(
                counter_delta(a2s_drops, previous_a2s_drops)) / elapsed;
            qconnect_per_second = static_cast<double>(counter_delta(
                totals.values[FILTER_STAT_QCONNECT_PACKETS],
                previous_stats_.values[FILTER_STAT_QCONNECT_PACKETS])) / elapsed;
            const auto qconnect_drops = totals.values[FILTER_STAT_DROP_QCONNECT_GATE] +
                totals.values[FILTER_STAT_DROP_QCONNECT_RATE] +
                totals.values[FILTER_STAT_DROP_QCONNECT_TOO_FAST] +
                totals.values[FILTER_STAT_DROP_QCONNECT_TOO_SLOW];
            const auto previous_qconnect_drops = previous_stats_.values[FILTER_STAT_DROP_QCONNECT_GATE] +
                previous_stats_.values[FILTER_STAT_DROP_QCONNECT_RATE] +
                previous_stats_.values[FILTER_STAT_DROP_QCONNECT_TOO_FAST] +
                previous_stats_.values[FILTER_STAT_DROP_QCONNECT_TOO_SLOW];
            qconnect_dropped_per_second = static_cast<double>(
                counter_delta(qconnect_drops, previous_qconnect_drops)) / elapsed;
        }
    }

    json["packets_per_sec"] = packets_per_second;
    json["bytes_per_sec"] = bytes_per_second;
    json["large_packets_per_sec"] = large_packets_per_second;
    json["total_packets"] = totals.values[FILTER_STAT_RX_PACKETS];
    json["passed_packets"] = totals.values[FILTER_STAT_PASSED_PACKETS];
    json["dropped_packets"] = totals.values[FILTER_STAT_DROPPED_PACKETS];
    const auto overview = overview_json();
    const auto bans = bans_json();
    json["overview"] = overview;
    json["active_bans"] = bans.value("ip_count", 0);
    const double drop_percent = packets_per_second > 0.0
        ? dropped_per_second * 100.0 / packets_per_second : 0.0;
    json["realtime"] = {
        {"a2s", {{"input_per_sec", a2s_per_second},
                  {"dropped_per_sec", a2s_dropped_per_second},
                  {"after_filter_per_sec", std::max(0.0, a2s_per_second - a2s_dropped_per_second)},
                  {"protection_enabled", config.a2s_enabled}}},
        {"qconnect", {{"input_per_sec", qconnect_per_second},
                       {"dropped_per_sec", qconnect_dropped_per_second},
                       {"after_filter_per_sec", std::max(0.0, qconnect_per_second - qconnect_dropped_per_second)},
                       {"protection_enabled", config.qconnect_enabled},
                       {"game_mode", config.qconnect_game_mode}}},
        {"pps", {{"input", packets_per_second}, {"dropped", dropped_per_second},
                  {"passed", passed_per_second}, {"drop_percent", drop_percent}}},
        {"static_whitelist_count", config.whitelist.size()},
        {"temporary_whitelist_count", overview.value("qconnect_admitted_ips", 0)},
        {"temporary_ban_count", bans.value("ip_count", 0)},
        {"containers", overview.value("containers", nlohmann::json::object())},
    };

    nlohmann::json forwarding_rules = nlohmann::json::array();
    std::size_t configured_rules = 0;
    std::size_t installed_rules = 0;
    for (const auto &rule : config.port_forwarding.rules) {
        if (!rule.enabled)
            continue;
        ++configured_rules;
        in_addr bind {};
        inet_pton(AF_INET, rule.bind_ip.c_str(), &bind);
        struct filter_forward_rule_key key {};
        key.bind_addr = bind.s_addr;
        key.bind_port = rule.bind_port;
        key.protocol = rule.protocol == "tcp" ? IPPROTO_TCP : IPPROTO_UDP;
        struct filter_forward_rule_value value {};
        const bool installed = forward_rules_map_fd_ >= 0 &&
            bpf_map_lookup_elem(forward_rules_map_fd_, &key, &value) == 0 &&
            value.generation == config.generation &&
            value.dataplane == (rule.dataplane == "tc_nat" ? FILTER_FORWARD_TC_NAT :
                                                               FILTER_FORWARD_XDP_ROUTE);
        if (installed) ++installed_rules;
        forwarding_rules.push_back({{"protocol", rule.protocol}, {"bind_ip", rule.bind_ip},
                                    {"dataplane", rule.dataplane},
                                    {"bind_port", rule.bind_port},
                                    {"backend_ip", rule.backend_ip},
                                    {"backend_port", rule.backend_port},
                                    {"wildcard", rule.bind_ip == "0.0.0.0"},
                                    {"installed", installed}});
    }
    std::string forwarding_state = "disabled";
    const bool tc_configured = std::any_of(config.port_forwarding.rules.begin(),
        config.port_forwarding.rules.end(), [](const PortForwardRule &rule) {
            return rule.enabled && rule.dataplane == "tc_nat";
        });
    const bool loopback_tc_backend = std::any_of(config.port_forwarding.rules.begin(),
        config.port_forwarding.rules.end(), [](const PortForwardRule &rule) {
            return rule.enabled && rule.dataplane == "tc_nat" &&
                   rule.backend_ip.rfind("127.", 0) == 0;
        });
    bool route_localnet_enabled = false;
    if (loopback_tc_backend) {
        std::ifstream route_localnet("/proc/sys/net/ipv4/conf/" + config.interface_name +
                                     "/route_localnet");
        int value = 0;
        route_localnet_enabled = (route_localnet >> value) && value == 1;
    }
    if (config.port_forwarding.enabled)
        forwarding_state = !attached_ ? "xdp_not_attached" :
            tc_configured && tc_interface_indices_.empty() ? "tc_not_attached" :
            configured_rules == 0 ? "no_enabled_rules" :
            installed_rules != configured_rules ? "map_incomplete" :
            totals.values[FILTER_STAT_FORWARD_FIB_FAILURES] ? "fib_failures_seen" : "ready";
    json["forwarding"] = {
        {"enabled", config.port_forwarding.enabled},
        {"state", forwarding_state},
        {"dataplane", tc_configured ? "xdp+tc" : "xdp"},
        {"creates_socket_listener", false},
        {"note", "XDP/TC 转发均在内核处理，不创建 socket，因此 ss/netstat 不会显示监听端口"},
        {"loopback_backend_configured", loopback_tc_backend},
        {"route_localnet_enabled", route_localnet_enabled},
        {"route_localnet_warning", loopback_tc_backend && !route_localnet_enabled ?
            "tc_nat 后端使用 127.0.0.1；请设置入口网卡 route_localnet=1，并确认本机服务监听该地址或通配地址" : ""},
        {"configured_rules", configured_rules},
        {"installed_rules", installed_rules},
        {"active_connections", map_entry_count(forward_connections_map_fd_,
                                                sizeof(struct filter_forward_conn_key)) +
                               map_entry_count(tc_forward_reverse_map_fd_,
                                               sizeof(struct filter_tc_reverse_key))},
        {"fib_failures", totals.values[FILTER_STAT_FORWARD_FIB_FAILURES]},
        {"allocation_failures", totals.values[FILTER_STAT_FORWARD_ALLOC_FAILURES]},
        {"invalid_packets", totals.values[FILTER_STAT_FORWARD_INVALID_PACKETS]},
        {"rules", std::move(forwarding_rules)},
    };

    json["port_rate"] = {
        {"enabled", config.port_rate_protection.enabled},
        {"configured_rules", config.port_rate_protection.rules.size()},
        {"active_source_windows", map_entry_count(port_rate_sources_map_fd_,
                                                   sizeof(struct filter_port_rate_key))},
        {"source_capacity", FILTER_MAX_PORT_RATE_SOURCES},
        {"matches", totals.values[FILTER_STAT_PORT_RATE_MATCHES]},
        {"drops", totals.values[FILTER_STAT_DROP_PORT_RATE]},
        {"bans", totals.values[FILTER_STAT_PORT_RATE_BANS]},
    };

    struct timespec monotonic_clock {};
    clock_gettime(CLOCK_MONOTONIC, &monotonic_clock);
    const std::uint64_t monotonic_ns =
        static_cast<std::uint64_t>(monotonic_clock.tv_sec) * 1000000000ULL +
        static_cast<std::uint64_t>(monotonic_clock.tv_nsec);
    const std::uint64_t unix_now_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    nlohmann::json failsafe_endpoints = nlohmann::json::array();
    if (failsafe_states_map_fd_ >= 0) {
        struct filter_endpoint_key key {};
        if (bpf_map_get_next_key(failsafe_states_map_fd_, nullptr, &key) == 0) {
            while (true) {
                struct filter_failsafe_state state {};
                if (bpf_map_lookup_elem(failsafe_states_map_fd_, &key, &state) == 0) {
                    char address[INET_ADDRSTRLEN] {};
                    inet_ntop(AF_INET, &key.addr, address, sizeof(address));
                    nlohmann::json reasons = nlohmann::json::array();
                    if (state.reason & FILTER_FAILSAFE_UDP) reasons.push_back("udp");
                    if (state.reason & FILTER_FAILSAFE_A2S) reasons.push_back("a2s");
                    if (state.reason & FILTER_FAILSAFE_QCONNECT) reasons.push_back("qconnect");
                    failsafe_endpoints.push_back({
                        {"frontend_ip", address}, {"frontend_port", key.port},
                        {"active", state.active != 0}, {"reasons", std::move(reasons)},
                        {"udp_pps", state.last_udp_pps}, {"a2s_pps", state.last_a2s_pps},
                        {"qconnect_pps", state.last_qconnect_pps},
                        {"active_for_seconds", state.active && monotonic_ns > state.active_since_ns
                            ? (monotonic_ns - state.active_since_ns) / 1000000000ULL : 0},
                        {"active_since_unix_ms", state.active && monotonic_ns > state.active_since_ns
                            ? unix_now_ms - (monotonic_ns - state.active_since_ns) / 1000000ULL : 0},
                        {"high_seconds", state.high_seconds}, {"low_seconds", state.low_seconds},
                        {"recovery_remaining_seconds", state.active &&
                            state.low_seconds < config.cs2_failsafe.exit_seconds
                                ? config.cs2_failsafe.exit_seconds - state.low_seconds : 0},
                    });
                }
                struct filter_endpoint_key next {};
                if (bpf_map_get_next_key(failsafe_states_map_fd_, &key, &next) != 0)
                    break;
                key = next;
            }
        }
    }
    json["failsafe"] = {{"enabled", config.cs2_failsafe.enabled},
                        {"trust_mode_enabled", config.cs2_failsafe.trust_mode_enabled},
                        {"endpoints", std::move(failsafe_endpoints)}};

    previous_stats_ = totals;
    previous_stats_time_ = now;
    have_previous_stats_ = true;
    return json;
}

} // namespace linux_filter
