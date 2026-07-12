#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <atomic>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "config.hpp"
#include "filter_shared.h"
#include "a2s_protocol.hpp"

struct bpf_object;
struct ring_buffer;

namespace linux_filter {

class BpfManager {
public:
    explicit BpfManager(std::filesystem::path object_path);
    ~BpfManager();

    BpfManager(const BpfManager &) = delete;
    BpfManager &operator=(const BpfManager &) = delete;

    bool apply(const AppConfig &config, std::string &error);
    void stop();

    [[nodiscard]] bool attached() const noexcept { return attached_; }
    static bool detach_stale(const std::string &interface_name, std::string &error);
    [[nodiscard]] nlohmann::json status_json() const;
    nlohmann::json stats_json(std::uint64_t uptime_seconds, const AppConfig &config);
    bool write_query_cache(const QueryCacheEndpoint &endpoint, a2s::QueryType type,
                           const std::vector<std::uint8_t> &payload,
                           std::uint64_t hard_expiry_ns, std::uint32_t generation,
                           std::string &error);
    bool erase_query_cache(const QueryCacheEndpoint &endpoint, a2s::QueryType type,
                           std::string &error);
    bool clear_query_cache(std::string &error);
    [[nodiscard]] nlohmann::json qconnect_allowlist_json() const;
    bool revoke_qconnect_access(const std::string &ip, std::string &error);
    bool clear_qconnect_access(std::string &error);
    [[nodiscard]] nlohmann::json bans_json() const;
    bool clear_bans(const std::string &ip, std::string &error);
    [[nodiscard]] nlohmann::json capture_events_json(std::uint64_t after,
                                                     std::size_t limit) const;
    void clear_capture_events();

private:
    bool start(const AppConfig &config, std::string &error);
    bool update_maps(const AppConfig &config, std::string &error);
    bool replace_cidr_map(int map_fd, const std::vector<std::string> &cidrs, std::string &error);
    bool replace_endpoint_map(const AppConfig &config, std::string &error);
    bool replace_forward_rule_maps(const AppConfig &config, std::string &error);
    bool replace_dpi_maps(const AppConfig &config, std::string &error);
    bool replace_port_rate_map(const AppConfig &config, std::string &error);
    bool replace_geoip_map(const AppConfig &config, std::string &error);
    bool attach_program(const AppConfig &config, int program_fd, std::string &error);
    bool attach_tc_programs(const AppConfig &config, int ingress_fd, int egress_fd,
                            std::string &error);
    bool read_stats(struct filter_stats &result, std::string &error) const;
    nlohmann::json overview_json();
    bool start_capture_reader(std::string &error);
    void stop_capture_reader();
    static int handle_capture_event(void *context, void *data, std::size_t size);

    std::filesystem::path object_path_;
    struct bpf_object *object_{nullptr};

    int config_map_fd_{-1};
    int whitelist_map_fd_{-1};
    int blacklist_map_fd_{-1};
    int geoip_map_fd_{-1};
    int dpi_rules_map_fd_{-1};
    int dpi_source_rates_map_fd_{-1};
    int dpi_global_rates_map_fd_{-1};
    int dpi_allowlist_map_fd_{-1};
    int port_rate_policies_map_fd_{-1};
    int port_rate_sources_map_fd_{-1};
    int trust_clients_map_fd_{-1};
    int failsafe_states_map_fd_{-1};
    int core_programs_map_fd_{-1};
    int endpoints_map_fd_{-1};
    int query_cache_map_fd_{-1};
    int forward_rules_map_fd_{-1};
    int forward_allocators_map_fd_{-1};
    int capture_events_map_fd_{-1};
    int stats_map_fd_{-1};
    int qconnect_allowlist_map_fd_{-1};
    int overview_clients_map_fd_{-1};
    int bans_map_fd_{-1};
    int client_states_map_fd_{-1};
    int adaptive_states_map_fd_{-1};
    int forward_connections_map_fd_{-1};
    int tc_forward_reverse_map_fd_{-1};

    struct Attachment {
        std::string name;
        int index{0};
        std::uint32_t flags{0};
        std::string mode;
    };
    std::vector<Attachment> attachments_;
    std::vector<int> tc_interface_indices_;
    std::uint32_t program_id_{0};
    bool attached_{false};
    std::size_t geoip_prefix_count_{0};

    std::vector<std::string> configured_interfaces_;
    std::string last_error_;

    bool have_previous_stats_{false};
    struct filter_stats previous_stats_ {};
    std::chrono::steady_clock::time_point previous_stats_time_ {};
    bool overview_enabled_{true};
    std::chrono::steady_clock::time_point overview_cache_time_ {};
    nlohmann::json overview_cache_;
    std::mutex overview_mutex_;

    struct CaptureRecord {
        std::uint64_t id;
        std::uint64_t received_unix_ms;
        struct filter_capture_event event;
    };
    struct ring_buffer *capture_ring_{nullptr};
    std::atomic<bool> capture_reader_running_{false};
    std::thread capture_reader_thread_;
    mutable std::mutex capture_mutex_;
    std::deque<CaptureRecord> capture_records_;
    std::uint64_t next_capture_id_{1};
    std::size_t capture_max_events_{1000};
};

} // namespace linux_filter
